//! Reference server port of Xray-core `proxy/vless/encryption/server.go`,
//! used by the loopback tests and by `svwin-bench` (`bench-server` feature).
//! Not compiled into shipped builds.
//!
//! It follows the Go server behaviour: relay recovery, the AES/ChaCha
//! auto-detect on the first encrypted length, the 1-RTT PFS exchange with its
//! ticket and padding, and the 0-RTT ticket replay. Replay detection and the
//! minute-granular ticket eviction of the real server are omitted: the tests
//! dial each ticket once.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use aws_lc_rs::agreement::PrivateKey;
use ctr::cipher::StreamCipher as _;
use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::aead::{
    Aead, Aes256Ctr, MLKEM768_CT_LEN, MLKEM768_EK_LEN, TAG_LEN, X25519_LEN, blake3_sum256,
    create_padding, decode_length, encode_length, new_ctr, parse_padding, random_array,
    random_fill, x25519_generate, x25519_public, x25519_shared,
};
use super::client::{EncryptedStream, RecordParts};
use super::{EncryptionError, XorMode};

/// A long-term server key with its public encoding cached alongside.
pub enum ServerKey {
    X25519(PrivateKey, [u8; X25519_LEN]),
    MlKem(Box<DecapsulationKey<MlKem768>>, Vec<u8>),
}

impl ServerKey {
    pub fn new_x25519() -> Self {
        let secret = x25519_generate().expect("OS random");
        let public = x25519_public(&secret);
        Self::X25519(secret, public)
    }

    pub fn new_mlkem() -> Self {
        let (dk, ek) = MlKem768::generate_keypair();
        Self::MlKem(Box::new(dk), ek.to_bytes().as_slice().to_vec())
    }

    pub fn public_bytes(&self) -> Vec<u8> {
        match self {
            Self::X25519(_, public) => public.to_vec(),
            Self::MlKem(_, public) => public.clone(),
        }
    }
}

/// A minimal reference `ServerInstance`.
pub struct ServerInstance {
    keys: Vec<ServerKey>,
    public_keys: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_length: usize,
    xor_mode: XorMode,
    /// Ticket lifetime handed to the client; `0` disables 0-RTT.
    seconds: u32,
    padding: super::aead::Padding,
    sessions: Mutex<HashMap<[u8; 16], Vec<u8>>>,
    zero_rtt: AtomicUsize,
}

impl ServerInstance {
    pub fn new(
        keys: Vec<ServerKey>,
        xor_mode: XorMode,
        seconds: u32,
        padding: &str,
    ) -> Result<Self, EncryptionError> {
        let mut public_keys = Vec::with_capacity(keys.len());
        let mut hash32s = Vec::with_capacity(keys.len());
        let mut relays_length = 0usize;
        for key in &keys {
            let public = key.public_bytes();
            relays_length += match key {
                ServerKey::X25519(..) => X25519_LEN + 32,
                ServerKey::MlKem(..) => MLKEM768_CT_LEN + 32,
            };
            hash32s.push(blake3_sum256(&public));
            public_keys.push(public);
        }
        relays_length -= 32;
        Ok(Self {
            keys,
            public_keys,
            hash32s,
            relays_length,
            xor_mode,
            seconds,
            padding: parse_padding(padding)?,
            sessions: Mutex::new(HashMap::new()),
            zero_rtt: AtomicUsize::new(0),
        })
    }

    pub fn zero_rtt_count(&self) -> usize {
        self.zero_rtt.load(Ordering::Relaxed)
    }

    /// Test-only: forget every issued ticket, as a restarted server (or the
    /// real server's minute-granular eviction) would: the next replay is
    /// answered with noise.
    #[cfg(test)]
    pub fn forget_sessions(&self) {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// Alias of [`forget_sessions`](Self::forget_sessions) kept for the
    /// T247 compatibility tests.
    #[cfg(test)]
    pub fn forget_tickets(&self) {
        self.forget_sessions();
    }

    /// Public keys a client puts into its `encryption` string.
    pub fn keys_public(&self) -> &[Vec<u8>] {
        &self.public_keys
    }

    pub async fn handshake<S>(&self, mut stream: S) -> Result<EncryptedStream<S>, EncryptionError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut use_aes = true;

        // ── iv + relays: recover the long-term shared key ────────────────────
        let mut iv_and_relays = vec![0u8; 16 + self.relays_length];
        stream.read_exact(&mut iv_and_relays).await?;
        let iv: [u8; 16] = iv_and_relays[..16].try_into().expect("16-byte iv");
        let mut relays = iv_and_relays[16..].to_vec();

        let mut nfs_key: Vec<u8> = Vec::new();
        let mut last_ctr: Option<Aes256Ctr> = None;
        let mut pos = 0usize;
        let key_count = self.keys.len();
        for (j, key) in self.keys.iter().enumerate() {
            if let Some(ctr) = last_ctr.as_mut() {
                ctr.apply_keystream(&mut relays[pos..pos + 32]);
            }
            let index = match key {
                ServerKey::X25519(..) => X25519_LEN,
                ServerKey::MlKem(..) => MLKEM768_CT_LEN,
            };
            if self.xor_mode != XorMode::Native {
                // Undo the client's xorpub/random masking of the relay.
                new_ctr(&self.public_keys[j], &iv).apply_keystream(&mut relays[pos..pos + index]);
            }
            match key {
                ServerKey::X25519(secret, _) => {
                    let peer: [u8; X25519_LEN] = relays[pos..pos + X25519_LEN]
                        .try_into()
                        .expect("32-byte X25519 key");
                    if peer[31] > 127 {
                        return Err(EncryptionError::Handshake(
                            "peer X25519 public key has the high bit set",
                        ));
                    }
                    nfs_key = x25519_shared(secret, &peer)?.to_vec();
                }
                ServerKey::MlKem(secret, _) => {
                    nfs_key = secret
                        .decapsulate_slice(&relays[pos..pos + MLKEM768_CT_LEN])
                        .map_err(|_| EncryptionError::Handshake("ML-KEM decapsulation failed"))?
                        .as_slice()
                        .to_vec();
                }
            }
            if j == key_count - 1 {
                break;
            }
            let hash_pos = pos + index;
            let mut ctr = new_ctr(&nfs_key, &iv);
            ctr.apply_keystream(&mut relays[hash_pos..hash_pos + 32]);
            if relays[hash_pos..hash_pos + 32] != self.hash32s[j + 1] {
                return Err(EncryptionError::Handshake("unexpected relay hash"));
            }
            last_ctr = Some(ctr);
            pos += index + 32;
        }

        let mut nfs_aead = Aead::new(&iv, &nfs_key, use_aes);

        // ── Client's first record: 0-RTT length (32) or PFS length ───────────
        let mut encrypted_length = vec![0u8; 18];
        stream.read_exact(&mut encrypted_length).await?;
        let decrypted = match nfs_aead.open(&encrypted_length) {
            Ok(decrypted) => decrypted,
            Err(_) => {
                // Xray's AES/ChaCha auto-detect: the flag is part of the
                // config, not the wire, so one guess flip is enough.
                use_aes = !use_aes;
                nfs_aead = Aead::new(&iv, &nfs_key, use_aes);
                nfs_aead.open(&encrypted_length)?
            }
        };
        let length = decode_length(&decrypted[..2]);

        if length == 32 {
            return self
                .handshake_0rtt(stream, iv, nfs_aead, nfs_key, use_aes)
                .await;
        }

        // ── 1-RTT: client's ephemeral ML-KEM-768 + X25519 public key ─────────
        if length < MLKEM768_EK_LEN + X25519_LEN + TAG_LEN {
            return Err(EncryptionError::Handshake("PFS key exchange too short"));
        }
        let mut encrypted_pfs = vec![0u8; length];
        stream.read_exact(&mut encrypted_pfs).await?;
        let client_pfs = nfs_aead.open(&encrypted_pfs)?;

        let client_ek =
            EncapsulationKey::<MlKem768>::new_from_slice(&client_pfs[..MLKEM768_EK_LEN])
                .map_err(|_| EncryptionError::Handshake("invalid client ML-KEM key"))?;
        let (ciphertext, mlkem_shared) = client_ek.encapsulate();
        let peer_x: [u8; X25519_LEN] = client_pfs[MLKEM768_EK_LEN..MLKEM768_EK_LEN + X25519_LEN]
            .try_into()
            .expect("32-byte X25519 key");
        let x_secret = x25519_generate()?;
        let x_shared = x25519_shared(&x_secret, &peer_x)?;

        let mut pfs_key = [0u8; 64];
        pfs_key[..32].copy_from_slice(mlkem_shared.as_slice());
        pfs_key[32..].copy_from_slice(&x_shared);
        let mut server_pfs_public = Vec::with_capacity(MLKEM768_CT_LEN + X25519_LEN);
        server_pfs_public.extend_from_slice(ciphertext.as_slice());
        server_pfs_public.extend_from_slice(&x25519_public(&x_secret));

        let mut united_key = [0u8; 96];
        united_key[..64].copy_from_slice(&pfs_key);
        united_key[64..].copy_from_slice(&nfs_key);
        let mut write_aead = Aead::new(&server_pfs_public, &united_key, use_aes);
        let read_aead = Aead::new(&client_pfs, &united_key, use_aes);

        // ── Ticket for a later 0-RTT dial ────────────────────────────────────
        let mut ticket: [u8; 16] = random_array()?;
        let seconds = self.seconds;
        ticket[..2].copy_from_slice(&encode_length(seconds as usize));
        if seconds > 0 {
            self.sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(ticket, pfs_key.to_vec());
        }

        // ── serverHello: PFS reply (MaxNonce), ticket, padding ───────────────
        let (padding_length, mut padding_lens, padding_gaps) = create_padding(&self.padding)?;
        if padding_length < 18 + TAG_LEN {
            return Err(EncryptionError::Handshake(
                "padding schedule sampled zero padding",
            ));
        }
        let mut server_hello = Vec::with_capacity(1136 + 32 + padding_length);
        server_hello.extend_from_slice(&nfs_aead.seal_max(&server_pfs_public)?);
        server_hello.extend_from_slice(&write_aead.seal(&ticket)?);
        server_hello.extend_from_slice(&write_aead.seal(&encode_length(padding_length - 18))?);
        server_hello
            .extend_from_slice(&write_aead.seal(&vec![0u8; padding_length - 18 - TAG_LEN])?);
        padding_lens[0] += MLKEM768_CT_LEN + X25519_LEN + TAG_LEN + 32;
        let mut rest = server_hello.as_slice();
        for (i, &l) in padding_lens.iter().enumerate() {
            if l > 0 {
                let take = l.min(rest.len());
                stream.write_all(&rest[..take]).await?;
                rest = &rest[take..];
            }
            if let Some(gap) = padding_gaps.get(i)
                && !gap.is_zero()
            {
                tokio::time::sleep(*gap).await;
            }
        }
        if !rest.is_empty() {
            stream.write_all(rest).await?;
        }
        stream.flush().await?;

        // ── Client's own padding (read and drop) ─────────────────────────────
        let mut encrypted_padding_length = vec![0u8; 18];
        stream.read_exact(&mut encrypted_padding_length).await?;
        let decrypted = nfs_aead.open(&encrypted_padding_length)?;
        let mut encrypted_padding = vec![0u8; decode_length(&decrypted[..2])];
        stream.read_exact(&mut encrypted_padding).await?;
        nfs_aead.open(&encrypted_padding)?;

        let xor_headers = self.xor_mode == XorMode::Random;
        let write_ctr = xor_headers.then(|| new_ctr(&united_key, &ticket));
        let read_ctr = xor_headers.then(|| new_ctr(&united_key, &iv));
        Ok(EncryptedStream::from_parts(
            stream,
            RecordParts {
                write_aead,
                read_aead: Some(read_aead),
                united_key,
                use_aes,
                write_ctr,
                read_ctr,
                pre_write: Vec::new(),
                peer_padding: 0,
                reset_cache: None,
                xor_record: xor_headers,
                write_tail: None,
            },
        ))
    }

    async fn handshake_0rtt<S>(
        &self,
        mut stream: S,
        iv: [u8; 16],
        mut nfs_aead: Aead,
        nfs_key: Vec<u8>,
        use_aes: bool,
    ) -> Result<EncryptedStream<S>, EncryptionError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut encrypted_ticket = vec![0u8; 32];
        stream.read_exact(&mut encrypted_ticket).await?;
        let ticket = nfs_aead.open(&encrypted_ticket)?;
        let ticket_id: [u8; 16] = ticket[..16].try_into().expect("16-byte ticket");
        let Some(pfs_key) = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&ticket_id)
            .cloned()
        else {
            // Xray answers with noise so the client cannot tell a rejected
            // ticket from a broken handshake, then demands a fresh dial.
            let mut noise = vec![0u8; 1279 + (rand_between(0, 1000)? as usize)];
            random_fill(&mut noise)?;
            stream.write_all(&noise).await?;
            stream.flush().await?;
            return Err(EncryptionError::Handshake("expired 0-RTT ticket"));
        };
        self.zero_rtt.fetch_add(1, Ordering::Relaxed);

        let mut united_key = [0u8; 96];
        united_key[..64].copy_from_slice(&pfs_key);
        united_key[64..].copy_from_slice(&nfs_key);
        let pre_write: [u8; 16] = random_array()?;
        let write_aead = Aead::new(&pre_write, &united_key, use_aes);
        let read_aead = Aead::new(&encrypted_ticket, &united_key, use_aes);

        let xor_headers = self.xor_mode == XorMode::Random;
        let write_ctr = xor_headers.then(|| new_ctr(&united_key, &pre_write));
        let read_ctr = xor_headers.then(|| new_ctr(&united_key, &iv));
        Ok(EncryptedStream::from_parts(
            stream,
            RecordParts {
                write_aead,
                read_aead: Some(read_aead),
                united_key,
                use_aes,
                write_ctr,
                read_ctr,
                pre_write: pre_write.to_vec(),
                peer_padding: 0,
                reset_cache: None,
                xor_record: xor_headers,
                write_tail: None,
            },
        ))
    }
}

fn rand_between(from: u64, to: u64) -> Result<u64, EncryptionError> {
    if to <= from {
        return Ok(from);
    }
    let mut raw = [0u8; 8];
    random_fill(&mut raw)?;
    Ok(from + u64::from_le_bytes(raw) % (to - from))
}
