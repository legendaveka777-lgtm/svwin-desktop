//! REALITY client authentication: X25519 shared secret, HKDF-SHA256 auth key
//! and the AES-256-GCM sealed session id.
//!
//! Protocol reference: `docs/design/reality.md` §1.2, §2.2.

use std::fmt;
use std::sync::Mutex;

use aes_gcm::aead::{Aead, AeadCore, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// Offset of `legacy_session_id` inside the encoded ClientHello handshake
/// message: 4-byte handshake header + legacy_version(2) + random(32) + len(1).
pub const SESSION_ID_OFFSET: usize = 39;
/// Length of the REALITY session id (16-byte plaintext + 16-byte GCM tag).
pub const SESSION_ID_LEN: usize = 32;
/// Xray's `shortIds` are at most 8 bytes.
pub const SHORT_ID_MAX: usize = 8;

/// Errors of the REALITY auth chain.
#[derive(Debug, thiserror::Error)]
pub enum RealityError {
    #[error("short id is longer than {SHORT_ID_MAX} bytes")]
    ShortIdTooLong,
    #[error("ClientHello is too short or has an unexpected session id length")]
    BadClientHello,
    #[error("AEAD failure while sealing the REALITY session id")]
    Aead,
    #[error("HKDF expansion failed")]
    Hkdf,
    #[error("zero X25519 shared secret")]
    ZeroSharedSecret,
    #[error("OS random generator failed")]
    Rng,
    #[error("system clock is before the Unix epoch or out of range")]
    Clock,
}

/// Auth key derived during ClientHello finalization, consumed by the
/// certificate verifier later in the same handshake.
#[derive(Clone)]
pub struct RealityAuthKey {
    inner: std::sync::Arc<Mutex<Option<Zeroizing<[u8; 32]>>>>,
}

impl RealityAuthKey {
    pub fn new() -> Self {
        Self {
            inner: std::sync::Arc::new(Mutex::new(None)),
        }
    }

    pub(crate) fn set(&self, key: [u8; 32]) {
        if let Ok(mut slot) = self.inner.lock() {
            *slot = Some(Zeroizing::new(key));
        }
    }

    pub(crate) fn get(&self) -> Option<Zeroizing<[u8; 32]>> {
        self.inner
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().cloned())
    }
}

impl Default for RealityAuthKey {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for RealityAuthKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RealityAuthKey(<redacted>)")
    }
}

/// `auth_key = HKDF-SHA256(ikm = X25519(priv, server_pub), salt = random[..20], info = "REALITY")`
pub fn derive_auth_key(
    shared_secret: &[u8; 32],
    hello_random: &[u8; 32],
) -> Result<[u8; 32], RealityError> {
    let hkdf = Hkdf::<Sha256>::new(Some(&hello_random[..20]), shared_secret);
    let mut auth_key = Zeroizing::new([0u8; 32]);
    hkdf.expand(b"REALITY", &mut auth_key[..])
        .map_err(|_| RealityError::Hkdf)?;
    Ok(*auth_key)
}

/// Seals `version || 0 || unix_time || shortId` into a 32-byte session id.
///
/// `hello_with_zero_session_id` is the encoded ClientHello with the session id
/// field zeroed; it is the AEAD associated data.
pub fn seal_session_id(
    auth_key: &[u8; 32],
    hello_random: &[u8; 32],
    version: [u8; 3],
    unix_time: u32,
    short_id: &[u8],
    hello_with_zero_session_id: &[u8],
) -> Result<[u8; SESSION_ID_LEN], RealityError> {
    if short_id.len() > SHORT_ID_MAX {
        return Err(RealityError::ShortIdTooLong);
    }
    let cipher = Aes256Gcm::new_from_slice(auth_key).map_err(|_| RealityError::Aead)?;
    let nonce = Nonce::<<Aes256Gcm as AeadCore>::NonceSize>::try_from(&hello_random[20..])
        .map_err(|_| RealityError::Aead)?;
    let mut plain = Zeroizing::new([0u8; 16]);
    plain[..3].copy_from_slice(&version);
    plain[4..8].copy_from_slice(&unix_time.to_be_bytes());
    plain[8..8 + short_id.len()].copy_from_slice(short_id);
    let sealed = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &plain[..],
                aad: hello_with_zero_session_id,
            },
        )
        .map_err(|_| RealityError::Aead)?;
    let mut session_id = [0u8; SESSION_ID_LEN];
    if sealed.len() != SESSION_ID_LEN {
        return Err(RealityError::Aead);
    }
    session_id.copy_from_slice(&sealed);
    Ok(session_id)
}

#[cfg(test)]
mod tests {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};

    use super::*;

    #[test]
    fn auth_key_matches_xray_vector() {
        // Derived independently with Go/Xray's hkdf.Key(sha256.New, ss, random[:20], "REALITY", 32).
        let shared = [0x07u8; 32];
        let mut random = [0u8; 32];
        for (i, byte) in random.iter_mut().enumerate() {
            *byte = i as u8;
        }
        let key = derive_auth_key(&shared, &random).expect("hkdf");
        // Independently computed with Python's hmac/hashlib (HKDF-SHA256,
        // salt = random[..20], info = b"REALITY").
        assert_eq!(
            hex_encode(&key),
            "7dc69c0364bb6d0f3ccdae822f39584ff10268e703fba3646bde5efd2a779015"
        );
    }

    #[test]
    fn short_id_is_bounded() {
        assert!(matches!(
            seal_session_id(&[0u8; 32], &[0u8; 32], [1, 2, 3], 0, &[0u8; 9], &[0u8; 64]),
            Err(RealityError::ShortIdTooLong)
        ));
    }

    #[test]
    fn sealed_session_id_roundtrips_and_binds_the_hello() {
        let auth_key = [0x11u8; 32];
        let mut random = [0u8; 32];
        for (i, byte) in random.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(3);
        }
        let mut hello = vec![0u8; 128];
        hello[0..4].copy_from_slice(&[1, 0, 0, 124]);
        let short_id = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let sealed = seal_session_id(
            &auth_key,
            &random,
            [26, 10, 31],
            1_796_980_955,
            &short_id,
            &hello,
        )
        .expect("seal");

        let cipher = Aes256Gcm::new_from_slice(&auth_key).expect("cipher");
        let nonce =
            Nonce::<<Aes256Gcm as AeadCore>::NonceSize>::try_from(&random[20..]).expect("nonce");
        let plain = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &sealed,
                    aad: &hello,
                },
            )
            .expect("open");
        assert_eq!(&plain[..3], &[26, 10, 31]);
        assert_eq!(plain[3], 0);
        assert_eq!(&plain[4..8], &1_796_980_955u32.to_be_bytes());
        assert_eq!(&plain[8..16], &short_id);

        // A different ClientHello (AAD) must not authenticate.
        hello[10] ^= 0xff;
        assert!(
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: &sealed,
                        aad: &hello,
                    },
                )
                .is_err()
        );
    }

    fn hex_encode(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }
}
