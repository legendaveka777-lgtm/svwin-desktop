//! VLESS outbound `encryption`: the `mlkem768x25519plus` post-quantum
//! encryption string (Xray-core 26.10.31, `parseVLESSEncryption` in
//! `infra/conf/vless.go`).
//!
//! Grammar (`<sep>` is `.`):
//!
//! ```text
//! encryption := "none" | ""
//!             | "mlkem768x25519plus" <sep> mode <sep> rtt [<sep> padding] <sep> key [<sep> key ...]
//! mode       := "native" | "xorpub" | "random"
//! rtt        := "1rtt" | "0rtt"
//! padding    := segment [<sep> segment ...]   ; every segment shorter than 20 chars
//! key        := base64url (no padding) of a 32-byte X25519 key
//!            | base64url (no padding) of a 1184-byte ML-KEM-768 encapsulation key
//! ```
//!
//! Several keys form the relay chain (each hop re-encrypts for the next one).
//! The server-side `decryption` string has a different shape and is not
//! modeled here.

use std::fmt;

use base64::Engine as _;

/// Prefix of every `mlkem768x25519plus` encryption string.
pub const VLESS_ENCRYPTION_PREFIX: &str = "mlkem768x25519plus";

/// Length of an X25519 key in bytes.
pub const X25519_KEY_LEN: usize = 32;

/// Length of an ML-KEM-768 encapsulation key in bytes.
pub const MLKEM768_ENCAP_KEY_LEN: usize = 1184;

/// Xray padding segments are shorter than this many bytes; the first longer
/// segment starts the key list.
const PADDING_SEGMENT_MAX_LEN: usize = 20;

/// XOR mode of the VLESS encryption (`xorMode` in the Xray config).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum XorMode {
    /// `native`: XOR the padding with zeros, i.e. keep it as is.
    #[default]
    Native,
    /// `xorpub`: XOR the padding with the client public key.
    XorPub,
    /// `random`: XOR the padding with fresh random bytes.
    Random,
}

impl XorMode {
    /// Parses the mode segment.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "native" => Some(Self::Native),
            "xorpub" => Some(Self::XorPub),
            "random" => Some(Self::Random),
            _ => None,
        }
    }

    /// Mode name as written in the config.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::XorPub => "xorpub",
            Self::Random => "random",
        }
    }

    /// Numeric value of Xray's `xorMode` field.
    pub fn xor_mode(self) -> u32 {
        match self {
            Self::Native => 0,
            Self::XorPub => 1,
            Self::Random => 2,
        }
    }
}

/// Round-trip time hint of the outbound encryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Rtt {
    /// `1rtt`: the client waits for a full handshake before sending data.
    #[default]
    OneRtt,
    /// `0rtt`: the client may send data in the first flight.
    ZeroRtt,
}

impl Rtt {
    /// Parses the rtt segment.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "1rtt" => Some(Self::OneRtt),
            "0rtt" => Some(Self::ZeroRtt),
            _ => None,
        }
    }

    /// Rtt name as written in the config.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OneRtt => "1rtt",
            Self::ZeroRtt => "0rtt",
        }
    }

    /// Numeric value of Xray's `seconds` field.
    pub fn seconds(self) -> u64 {
        match self {
            Self::OneRtt => 0,
            Self::ZeroRtt => 1,
        }
    }
}

/// Why a VLESS encryption string was rejected.
///
/// Neither variant carries the offending text: the value holds relay keys, and
/// an error message reaches logs and the diagnostics report, where config
/// contents are forbidden (docs/design/security.md SEC-PRIV-10).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VlessEncryptionError {
    /// The string does not start with [`VLESS_ENCRYPTION_PREFIX`].
    #[error("expected \"mlkem768x25519plus.<mode>.<rtt>[.<padding>].<key>\" or \"none\"")]
    Unsupported,
    /// One dot-separated segment is invalid; `segment` is its 0-based index.
    #[error("segment {segment}: {message}")]
    Segment { segment: usize, message: String },
}

impl VlessEncryptionError {
    /// The 0-based index of the offending segment, when the string split into
    /// segments at all.
    pub fn segment(&self) -> Option<usize> {
        match self {
            Self::Unsupported => None,
            Self::Segment { segment, .. } => Some(*segment),
        }
    }

    fn segment_error(segment: usize, message: impl Into<String>) -> Self {
        Self::Segment {
            segment,
            message: message.into(),
        }
    }
}

/// Parsed outbound `mlkem768x25519plus` encryption string.
///
/// Absence of encryption is modeled as `Option<VlessEncryption>`: `"none"`
/// and the empty string parse to `None`.
#[derive(Clone, PartialEq, Eq)]
pub struct VlessEncryption {
    /// `native`, `xorpub` or `random`.
    pub mode: XorMode,
    /// `1rtt` or `0rtt`.
    pub rtt: Rtt,
    /// Padding segments joined with `.`, exactly as written before the keys.
    pub padding: Option<String>,
    /// Base64url-decoded keys: 32-byte X25519 or 1184-byte ML-KEM-768, one per
    /// relay hop.
    pub keys: Vec<Vec<u8>>,
}

impl fmt::Debug for VlessEncryption {
    /// The relay keys never appear in `Debug`; the canonical string is
    /// available explicitly through [`Display`](Self::to_xray_string).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct Keys(usize);
        impl fmt::Debug for Keys {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "[redacted; {} keys]", self.0)
            }
        }
        f.debug_struct("VlessEncryption")
            .field("mode", &self.mode)
            .field("rtt", &self.rtt)
            .field("padding", &self.padding)
            .field("keys", &Keys(self.keys.len()))
            .finish()
    }
}

impl VlessEncryption {
    /// Parses an outbound `encryption` value.
    ///
    /// Returns `Ok(None)` for `"none"` and the empty string, which SvWin
    /// accepts as synonyms although Xray rejects the empty outbound value.
    pub fn parse(value: &str) -> Result<Option<Self>, VlessEncryptionError> {
        if value.is_empty() || value == "none" {
            return Ok(None);
        }
        let segments: Vec<&str> = value.split('.').collect();
        if segments.len() < 4 || segments[0] != VLESS_ENCRYPTION_PREFIX {
            return Err(VlessEncryptionError::Unsupported);
        }
        let mode = XorMode::parse(segments[1]).ok_or_else(|| {
            VlessEncryptionError::segment_error(1, "expected mode native, xorpub or random")
        })?;
        let rtt = Rtt::parse(segments[2])
            .ok_or_else(|| VlessEncryptionError::segment_error(2, "expected rtt 1rtt or 0rtt"))?;

        // Padding segments precede the keys and are all shorter than 20 bytes;
        // key segments are at least 43 base64url characters, so the first long
        // segment marks the start of the key list.
        let keys_start = segments[3..]
            .iter()
            .position(|segment| segment.len() >= PADDING_SEGMENT_MAX_LEN)
            .map(|offset| offset + 3)
            .ok_or_else(|| {
                let segment = segments.len();
                VlessEncryptionError::segment_error(
                    segment,
                    format!(
                        "missing key segment: expected base64url of a {X25519_KEY_LEN}-byte \
                         X25519 key or a {MLKEM768_ENCAP_KEY_LEN}-byte ML-KEM-768 key"
                    ),
                )
            })?;

        let padding = if keys_start > 3 {
            Some(segments[3..keys_start].join("."))
        } else {
            None
        };

        let mut keys = Vec::with_capacity(segments.len() - keys_start);
        for (offset, segment) in segments[keys_start..].iter().enumerate() {
            let index = keys_start + offset;
            let key = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(segment)
                .map_err(|_| {
                    VlessEncryptionError::segment_error(index, "expected unpadded base64url")
                })?;
            if key.len() != X25519_KEY_LEN && key.len() != MLKEM768_ENCAP_KEY_LEN {
                return Err(VlessEncryptionError::segment_error(
                    index,
                    format!(
                        "expected a {X25519_KEY_LEN}-byte X25519 key or a \
                         {MLKEM768_ENCAP_KEY_LEN}-byte ML-KEM-768 key, got {} bytes",
                        key.len()
                    ),
                ));
            }
            keys.push(key);
        }

        Ok(Some(Self {
            mode,
            rtt,
            padding,
            keys,
        }))
    }

    /// Numeric value of Xray's `xorMode` field.
    pub fn xor_mode(&self) -> u32 {
        self.mode.xor_mode()
    }

    /// Rtt hint.
    pub fn rtt(&self) -> Rtt {
        self.rtt
    }

    /// Renders the canonical `mlkem768x25519plus` string.
    ///
    /// Re-parsing the result yields an equal value; for any string accepted by
    /// [`parse`](Self::parse) the result is byte-identical to the input.
    pub fn to_xray_string(&self) -> String {
        let mut value = format!(
            "{VLESS_ENCRYPTION_PREFIX}.{}.{}",
            self.mode.as_str(),
            self.rtt.as_str()
        );
        if let Some(padding) = &self.padding {
            value.push('.');
            value.push_str(padding);
        }
        for key in &self.keys {
            value.push('.');
            value.push_str(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key));
        }
        value
    }
}

impl fmt::Display for VlessEncryption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_xray_string())
    }
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    use super::*;

    fn encode(len: usize, seed: u8) -> String {
        URL_SAFE_NO_PAD.encode(vec![seed; len])
    }

    fn parse(value: &str) -> VlessEncryption {
        VlessEncryption::parse(value)
            .unwrap_or_else(|error| panic!("parse {value}: {error}"))
            .unwrap_or_else(|| panic!("{value} should enable encryption"))
    }

    #[test]
    fn parses_every_mode_and_rtt() {
        let key = encode(X25519_KEY_LEN, 0x11);
        for (mode_name, mode) in [
            ("native", XorMode::Native),
            ("xorpub", XorMode::XorPub),
            ("random", XorMode::Random),
        ] {
            for (rtt_name, rtt, seconds) in [("1rtt", Rtt::OneRtt, 0), ("0rtt", Rtt::ZeroRtt, 1)] {
                let value = format!("mlkem768x25519plus.{mode_name}.{rtt_name}.{key}");
                let encryption = parse(&value);
                assert_eq!(encryption.mode, mode);
                assert_eq!(encryption.mode.as_str(), mode_name);
                assert_eq!(encryption.rtt, rtt);
                assert_eq!(encryption.rtt(), rtt);
                assert_eq!(encryption.rtt().seconds(), seconds);
                assert_eq!(encryption.xor_mode(), mode.xor_mode());
                assert_eq!(encryption.padding, None);
                assert_eq!(encryption.keys, vec![vec![0x11; X25519_KEY_LEN]]);
                assert_eq!(encryption.to_string(), value, "round trip");
            }
        }
    }

    #[test]
    fn parses_padding_before_the_key() {
        let key = encode(X25519_KEY_LEN, 0x22);
        let value = format!("mlkem768x25519plus.native.0rtt.100-111-1111.75-0-111.{key}");
        let encryption = parse(&value);
        assert_eq!(encryption.padding.as_deref(), Some("100-111-1111.75-0-111"));
        assert_eq!(encryption.keys, vec![vec![0x22; X25519_KEY_LEN]]);
        assert_eq!(encryption.to_string(), value);
    }

    #[test]
    fn parses_a_relay_chain_of_keys() {
        let first = encode(X25519_KEY_LEN, 0x33);
        let second = encode(MLKEM768_ENCAP_KEY_LEN, 0x44);
        let third = encode(X25519_KEY_LEN, 0x55);
        let value = format!("mlkem768x25519plus.random.1rtt.{first}.{second}.{third}");
        let encryption = parse(&value);
        assert_eq!(encryption.padding, None);
        assert_eq!(encryption.keys.len(), 3);
        assert_eq!(encryption.keys[0], vec![0x33; X25519_KEY_LEN]);
        assert_eq!(encryption.keys[1], vec![0x44; MLKEM768_ENCAP_KEY_LEN]);
        assert_eq!(encryption.keys[2], vec![0x55; X25519_KEY_LEN]);
        assert_eq!(encryption.to_string(), value);
    }

    #[test]
    fn accepts_the_mlkem_key_length_used_by_providers() {
        let key = encode(MLKEM768_ENCAP_KEY_LEN, 0x66);
        let value = format!("mlkem768x25519plus.native.0rtt.{key}");
        let encryption = parse(&value);
        assert_eq!(encryption.keys, vec![vec![0x66; MLKEM768_ENCAP_KEY_LEN]]);
        assert_eq!(encryption.to_string(), value);
        assert_eq!(encryption, parse(&encryption.to_string()));
    }

    #[test]
    fn none_and_empty_mean_no_encryption() {
        assert_eq!(VlessEncryption::parse("none"), Ok(None));
        assert_eq!(VlessEncryption::parse(""), Ok(None));
    }

    #[test]
    fn rejects_unknown_prefix() {
        let error = VlessEncryption::parse("mlkem768x25519plusx.native.0rtt.AAAA").unwrap_err();
        assert!(matches!(error, VlessEncryptionError::Unsupported));
        assert_eq!(
            error.to_string(),
            "expected \"mlkem768x25519plus.<mode>.<rtt>[.<padding>].<key>\" or \"none\""
        );
        assert!(!error.to_string().contains("AAAA"), "{error}");
    }

    #[test]
    fn rejects_unknown_mode_and_rtt() {
        let key = encode(X25519_KEY_LEN, 0x77);
        let error = VlessEncryption::parse(&format!("mlkem768x25519plus.xor.native.0rtt.{key}"))
            .unwrap_err();
        assert_eq!(error.segment(), Some(1));
        assert!(error.to_string().contains("expected mode"), "{error}");

        let error =
            VlessEncryption::parse(&format!("mlkem768x25519plus.native.2rtt.{key}")).unwrap_err();
        assert_eq!(error.segment(), Some(2));
        assert!(error.to_string().contains("expected rtt"), "{error}");
    }

    #[test]
    fn rejects_a_key_of_the_wrong_length() {
        let short = encode(X25519_KEY_LEN - 1, 0x88);
        let error =
            VlessEncryption::parse(&format!("mlkem768x25519plus.native.0rtt.{short}")).unwrap_err();
        assert_eq!(error.segment(), Some(3));
        assert!(error.to_string().contains("got 31 bytes"), "{error}");
    }

    #[test]
    fn rejects_padded_base64() {
        let padded = format!("{}=", encode(X25519_KEY_LEN, 0x99));
        let error = VlessEncryption::parse(&format!("mlkem768x25519plus.native.0rtt.{padded}"))
            .unwrap_err();
        assert_eq!(error.segment(), Some(3));
        assert!(error.to_string().contains("unpadded base64url"), "{error}");
    }

    #[test]
    fn rejects_a_string_without_a_key() {
        let error = VlessEncryption::parse("mlkem768x25519plus.native.0rtt.100-11").unwrap_err();
        assert_eq!(error.segment(), Some(4));
        assert!(error.to_string().contains("missing key segment"), "{error}");
    }

    #[test]
    fn key_material_never_reaches_errors_or_debug() {
        // 0xAB is distinctive: its base64url text and its decimal form cannot
        // appear in a message by accident.
        let marker = encode(X25519_KEY_LEN, 0xAB);
        let inputs = [
            format!("mlkem768x25519plus.native.0rtt.{marker}="), // padded base64
            format!("mlkem768x25519plusx.native.0rtt.{marker}"), // unknown prefix
            format!("mlkem768x25519plus.native.2rtt.{marker}"),  // bad rtt
            format!("mlkem768x25519plus.native.0rtt.{}", &marker[..20]), // short key
        ];
        for input in inputs {
            let error = VlessEncryption::parse(&input).unwrap_err();
            let text = format!("{error} {error:?}");
            assert!(!text.contains(&marker), "key text leaked: {text}");
            assert!(!text.contains("171"), "key bytes leaked: {text}");
        }

        let parsed = VlessEncryption::parse(&format!("mlkem768x25519plus.native.0rtt.{marker}"))
            .expect("valid")
            .expect("encryption enabled");
        let debug = format!("{parsed:?}");
        assert!(!debug.contains("171"), "key bytes leaked: {debug}");
        assert!(debug.contains("[redacted"), "{debug}");
        // The canonical string stays available explicitly (to_json needs it).
        assert!(parsed.to_xray_string().contains(&marker));
    }
}
