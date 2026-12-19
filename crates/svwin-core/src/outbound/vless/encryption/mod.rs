//! VLESS post-quantum encryption (`"encryption": "mlkem768x25519plus…"`).
//!
//! This is the client half of Xray 26.x VLESS Encryption. The encryption
//! layer sits *below* the VLESS header exchange: the transport stream is
//! authenticated with an ML-KEM-768 + X25519 hybrid, and every VLESS byte
//! afterwards travels in TLS-shaped AEAD records.
//!
//! ```text
//! TCP → TLS / REALITY / WS / … → [this record layer] → VLESS header → payload
//! ```
//!
//! Supported configuration grammar (`parseVLESSEncryption`):
//!
//! ```text
//! mlkem768x25519plus.<native|xorpub|random>.<1rtt|0rtt>[.<padding>…].<KEY>[.<KEY>…]
//! ```
//!
//! Each `KEY` is base64url (unpadded) of a 32-byte X25519 public key or a
//! 1184-byte ML-KEM-768 encapsulation key. An optional padding schedule is a
//! sequence of `<percent>-<min>-<max>` triples alternating lengths and gaps:
//! `100-111-1111.75-0-111.50-0-3333`.
//!
//! `1rtt` performs a full ephemeral key exchange per connection; `0rtt` also
//! caches the resumption ticket the server hands out and replays it on the
//! next dial. The ticket cache lives in [`ClientInstance`] and is shared by
//! clones and every [`ClientInstance::handshake`].
//!
//! Persistent instances ([`ClientInstance::new_persistent_for_server`],
//! used by the outbound factory) additionally keep the ticket in a
//! `0600` file under the user cache directory (see `ticket_store`), so
//! the first dial after a client restart is a 0-RTT replay instead of
//! a full 1-RTT exchange. [`ClientInstance::new`] stays memory-only.
//!
//! The wire format follows Xray-core `proxy/vless/encryption` (MPL-2.0) by
//! behaviour. No Xray source files were copied.

mod aead;
mod client;
mod ticket_store;

#[cfg(any(test, feature = "bench-server"))]
pub mod server;
#[cfg(test)]
mod tests;

pub use client::{ClientInstance, EncryptedStream};

use base64::Engine as _;

use aead::Padding;

/// The first record of a replayed 0-RTT session failed to authenticate.
///
/// The usual cause is a ticket the server no longer knows: Xray answers it
/// with random noise instead of a record. A corrupted first record of an
/// accepted session produces the same error, though, so this does **not**
/// prove the request was not processed. The ticket cache is already cleared
/// when this is returned; whether the caller may redial 1-RTT is decided by
/// the request semantics (see `vless::RequestSemantics`), not by this type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZeroRttRejected;

impl std::fmt::Display for ZeroRttRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VLESS encryption: server rejected the 0-RTT ticket")
    }
}

impl std::error::Error for ZeroRttRejected {}

/// Payload obfuscation mode of the handshake and record headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum XorMode {
    /// `native`: relays are opaque to the client config; record headers are
    /// plaintext TLS headers.
    #[default]
    Native,
    /// `xorpub`: the client's X25519 public key / ML-KEM ciphertext is XORed
    /// with a key-derived stream so it does not stand out from the rest of
    /// the relay chain. Record headers stay plaintext.
    XorPub,
    /// `random`: everything `xorpub` does, plus every record header is XORed
    /// with an AES-256-CTR keystream, making the stream look fully random.
    Random,
}

/// Round-trip mode from the `encryption` string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Rtt {
    /// `1rtt`: a fresh ML-KEM-768 + X25519 exchange on every connection.
    #[default]
    One,
    /// `0rtt`: try the cached resumption ticket before doing a full exchange.
    Zero,
}

impl Rtt {
    pub(crate) fn cache_seconds(self) -> u32 {
        match self {
            Self::One => 0,
            Self::Zero => 1,
        }
    }
}

/// A parsed `encryption` value, ready to build a [`ClientInstance`].
#[derive(Clone, Debug)]
pub struct EncryptionConfig {
    keys: Vec<Vec<u8>>,
    xor_mode: XorMode,
    rtt: Rtt,
    padding: Padding,
}

impl EncryptionConfig {
    /// Parses the VLESS `encryption` string.
    ///
    /// Returns `Ok(None)` for `""` and `"none"` (plain VLESS) and an error for
    /// anything that is not a well-formed `mlkem768x25519plus` value.
    pub fn parse(value: &str) -> Result<Option<Self>, EncryptionError> {
        match value {
            "" | "none" => return Ok(None),
            _ => {}
        }
        let parts: Vec<&str> = value.split('.').collect();
        if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
            return Err(EncryptionError::Config(format!(
                "unsupported encryption value: {value}"
            )));
        }
        let xor_mode = match parts[1] {
            "native" => XorMode::Native,
            "xorpub" => XorMode::XorPub,
            "random" => XorMode::Random,
            other => {
                return Err(EncryptionError::Config(format!(
                    "unsupported encryption mode: {other}"
                )));
            }
        };
        let rtt = match parts[2] {
            "1rtt" => Rtt::One,
            "0rtt" => Rtt::Zero,
            other => {
                return Err(EncryptionError::Config(format!(
                    "unsupported encryption rtt: {other}"
                )));
            }
        };

        // Xray treats sub-20-character tokens before the first key as padding
        // parameters, then requires every remaining token to be a key.
        let mut keys = Vec::new();
        let mut padding_tokens = Vec::new();
        let mut keys_started = false;
        for token in &parts[3..] {
            if !keys_started && token.len() < 20 {
                padding_tokens.push(*token);
                continue;
            }
            keys_started = true;
            let bytes = key_decoder()
                .decode(token)
                .map_err(|_| EncryptionError::Config("invalid encryption key segment".into()))?;
            if bytes.len() != aead::X25519_LEN && bytes.len() != aead::MLKEM768_EK_LEN {
                return Err(EncryptionError::Config(
                    "encryption key must be 32 bytes (X25519) or 1184 bytes (ML-KEM-768)".into(),
                ));
            }
            keys.push(bytes);
        }
        if keys.is_empty() {
            return Err(EncryptionError::Config(
                "missing encryption key segment".into(),
            ));
        }
        Self::from_parts(keys, xor_mode, rtt, &padding_tokens.join(".")).map(Some)
    }

    /// Builds a configuration from already-decoded parts.
    pub fn from_parts(
        keys: Vec<Vec<u8>>,
        xor_mode: XorMode,
        rtt: Rtt,
        padding: &str,
    ) -> Result<Self, EncryptionError> {
        if keys.is_empty() {
            return Err(EncryptionError::Config("empty key list".into()));
        }
        for key in &keys {
            if key.len() != aead::X25519_LEN && key.len() != aead::MLKEM768_EK_LEN {
                return Err(EncryptionError::Config(
                    "encryption key must be 32 bytes (X25519) or 1184 bytes (ML-KEM-768)".into(),
                ));
            }
        }
        Ok(Self {
            keys,
            xor_mode,
            rtt,
            padding: aead::parse_padding(padding)?,
        })
    }

    /// XOR/obfuscation mode.
    pub fn xor_mode(&self) -> XorMode {
        self.xor_mode
    }

    /// Round-trip mode.
    pub fn rtt(&self) -> Rtt {
        self.rtt
    }

    /// Long-term public keys, in relay order.
    pub fn keys(&self) -> &[Vec<u8>] {
        &self.keys
    }

    /// Converts the config parsed by `svwin-proto` (T150).
    ///
    /// Every field maps one to one: `mode` and `rtt` are the same enums under
    /// different names, `padding` is the raw segment string (empty when the
    /// proto value has none) and `keys` are the already-decoded relay keys, so
    /// nothing is lost between the two representations.
    pub fn from_proto(
        value: &svwin_proto::config::VlessEncryption,
    ) -> Result<Self, EncryptionError> {
        use svwin_proto::config::{Rtt as ProtoRtt, XorMode as ProtoXorMode};
        let xor_mode = match value.mode {
            ProtoXorMode::Native => XorMode::Native,
            ProtoXorMode::XorPub => XorMode::XorPub,
            ProtoXorMode::Random => XorMode::Random,
        };
        let rtt = match value.rtt {
            ProtoRtt::OneRtt => Rtt::One,
            ProtoRtt::ZeroRtt => Rtt::Zero,
        };
        Self::from_parts(
            value.keys.clone(),
            xor_mode,
            rtt,
            value.padding.as_deref().unwrap_or_default(),
        )
    }
}

/// Base64url (unpadded) decoder matching Go's `base64.RawURLEncoding`, which
/// is lenient about unused trailing bits. The strict default decoder rejects
/// keys that Go accepts, so trailing bits are allowed here too.
fn key_decoder() -> base64::engine::GeneralPurpose {
    use base64::engine::{DecodePaddingMode, GeneralPurposeConfig};
    base64::engine::GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::RequireNone)
            .with_decode_allow_trailing_bits(true),
    )
}

/// Errors from parsing, the handshake, and the record layer.
#[derive(Debug, thiserror::Error)]
pub enum EncryptionError {
    /// The `encryption` string or padding schedule is invalid.
    #[error("invalid VLESS encryption config: {0}")]
    Config(String),
    /// The connection failed before or during the handshake.
    #[error("VLESS encryption handshake failed: {0}")]
    Handshake(&'static str),
    /// A record had an invalid header or did not authenticate.
    #[error("VLESS encryption record error: {0}")]
    Record(&'static str),
    /// AEAD failure (wrong key, tampered record, ...).
    #[error("VLESS encryption failure: {0}")]
    Crypto(&'static str),
    /// OS random generator failure.
    #[error("VLESS encryption random generator failure: {0}")]
    Random(#[from] getrandom::Error),
    /// Underlying transport error.
    #[error("VLESS encryption I/O error: {0}")]
    Io(#[from] std::io::Error),
}
