//! HWID wire channels: HTTP headers, Cookie mode and the HS256 credential JWT.
//!
//! Mirrors the Happ 4.13.0 behaviour documented in the HWID sweep report and
//! `docs/design/identity-subscriptions.md` §3.1–§3.3:
//!
//! - header mode sends `X-HWID` together with the device metadata headers;
//! - Cookie mode replaces `X-HWID` with `Cookie: <hwid>` (Happ `ju1`);
//! - the credential JWT is HS256 with the `hwid`, `iss`, `sub` and `iat`
//!   claims.
//!
//! DNSTT (hex envelope) is a separate channel from the design matrix and is
//! not built here.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{KeyInit as _, Mac as _};
use sha2::Sha256;

use svwin_identity::Hwid;
pub use svwin_proto::config::SecretString;

/// JWT header of the credential token: compact JWS, HS256.
const JWT_HEADER: &str = r#"{"alg":"HS256","typ":"JWT"}"#;

/// Device metadata sent next to the HWID (Happ `x89.k`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceMeta {
    /// `X-Device-OS`: `Android` or `AndroidTV`.
    pub os: String,
    /// `X-Ver-OS`: `Build.VERSION.RELEASE`.
    pub os_version: String,
    /// `X-Device-model`: `Build.MODEL`.
    pub model: String,
    /// `X-Bundle-ID`: application package (`su.svwin`).
    pub bundle_id: String,
    /// `X-API-Version`.
    pub api_version: u32,
}

/// How the HWID travels on an HTTP request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HwidChannelMode {
    /// `X-HWID: <hwid>` plus the metadata headers.
    #[default]
    Header,
    /// `Cookie: <hwid>` instead of `X-HWID` (Happ `ju1`).
    Cookie,
    /// The HWID is not sent at all; only the metadata headers remain.
    Omit,
}

impl HwidChannelMode {
    /// Stable name used by the JNI `hwid.mode` field.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Header => "header",
            Self::Cookie => "cookie",
            Self::Omit => "omit",
        }
    }
}

/// User settings that decide whether and how the HWID is sent.
///
/// [`master_enabled`](Self::master_enabled) is a hard kill switch (design
/// §3.6): when it is off, nothing is sent and neither a provider meta nor a
/// per-subscription override can turn sending back on. With the master on,
/// the effective value is, highest priority first:
///
/// 1. [`per_subscription_override`](Self::per_subscription_override) and
///    [`cookie_mode`](Self::cookie_mode) — explicit per-subscription choice;
/// 2. provider meta (`subscription-send-hwid-enabled`,
///    `subscription-hwid-in-cookie-enable`);
/// 3. sending is on by default, Cookie mode off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HwidSendSettings {
    /// Global master switch: when off, the HWID is never sent.
    pub master_enabled: bool,
    /// Per-subscription user override; `None` inherits.
    pub per_subscription_override: Option<bool>,
    /// Per-subscription Cookie-mode override; `None` inherits.
    pub cookie_mode: Option<bool>,
}

impl Default for HwidSendSettings {
    fn default() -> Self {
        Self {
            master_enabled: true,
            per_subscription_override: None,
            cookie_mode: None,
        }
    }
}

/// Effective HWID channel after applying [`HwidSendSettings`] and meta.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HwidSendPolicy {
    /// Whether the HWID is sent at all.
    pub send: bool,
    /// Whether it travels in `Cookie` instead of `X-HWID`.
    pub cookie: bool,
}

impl HwidSendPolicy {
    /// Channel mode for header building.
    pub fn mode(self) -> HwidChannelMode {
        if !self.send {
            HwidChannelMode::Omit
        } else if self.cookie {
            HwidChannelMode::Cookie
        } else {
            HwidChannelMode::Header
        }
    }
}

impl HwidSendSettings {
    /// Resolves the effective policy from the settings and provider meta.
    ///
    /// A disabled master wins over everything (see [`HwidSendSettings`]);
    /// otherwise priority is per-subscription override, provider meta, then
    /// send by default.
    pub fn resolve(self, meta_send: Option<bool>, meta_cookie: Option<bool>) -> HwidSendPolicy {
        if !self.master_enabled {
            return HwidSendPolicy {
                send: false,
                cookie: false,
            };
        }
        let send = self.per_subscription_override.or(meta_send).unwrap_or(true);
        let cookie = send && self.cookie_mode.or(meta_cookie).unwrap_or(false);
        HwidSendPolicy { send, cookie }
    }
}

/// HWID cannot be sent on the wire as requested (design §2.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HwidWireError {
    /// Longer than [`MAX_HWID_BYTES`].
    #[error("HWID is longer than {MAX_HWID_BYTES} bytes")]
    TooLong,
    /// Contains a control character (CR, LF, other `< 0x20`, `0x7F`).
    #[error("HWID contains control characters")]
    ControlCharacters,
    /// Contains a non-ASCII byte or the space character.
    #[error("HWID contains non-ASCII or non-visible characters")]
    NonAscii,
    /// Not a cookie-octet (RFC 6265): `"`, `,`, `;`, `\` or space.
    #[error("HWID is not a valid cookie value")]
    InvalidCookie,
}

/// Longest HWID accepted on the wire, in bytes (design §2.6).
///
/// Real HWIDs are short (an `android_id` is 16 hex chars, Remnawave accepts
/// 10..=64); anything longer only inflates the request headers and the JWT.
/// The cap is the design's, not a protocol limit.
pub const MAX_HWID_BYTES: usize = 256;

/// Validates a HWID or metadata value used as an HTTP header field value.
///
/// Only visible ASCII (`0x21..=0x7E`) is accepted: control characters
/// (including CR/LF, which would allow header injection) are rejected as
/// [`HwidWireError::ControlCharacters`], the space and non-ASCII bytes as
/// [`HwidWireError::NonAscii`].
///
/// # Errors
///
/// See above.
pub fn validate_header_value(value: &str) -> Result<(), HwidWireError> {
    if value.len() > MAX_HWID_BYTES {
        return Err(HwidWireError::TooLong);
    }
    for byte in value.bytes() {
        match byte {
            0x21..=0x7E => {}
            0x00..=0x1F | 0x7F => return Err(HwidWireError::ControlCharacters),
            _ => return Err(HwidWireError::NonAscii),
        }
    }
    Ok(())
}

/// Validates a HWID used as a `Cookie` value (RFC 6265 cookie-octet).
///
/// Allowed: `0x21`, `0x23..=0x2B`, `0x2D..=0x3A`, `0x3C..=0x5B`,
/// `0x5D..=0x7E`. Control characters are [`HwidWireError::ControlCharacters`],
/// non-ASCII bytes [`HwidWireError::NonAscii`], and `"`, `,`, `;`, `\` or
/// space [`HwidWireError::InvalidCookie`].
///
/// # Errors
///
/// See above.
pub fn validate_cookie_value(value: &str) -> Result<(), HwidWireError> {
    if value.len() > MAX_HWID_BYTES {
        return Err(HwidWireError::TooLong);
    }
    for byte in value.bytes() {
        match byte {
            0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E => {}
            0x00..=0x1F | 0x7F => return Err(HwidWireError::ControlCharacters),
            0x80..=0xFF => return Err(HwidWireError::NonAscii),
            _ => return Err(HwidWireError::InvalidCookie),
        }
    }
    Ok(())
}

/// Rejects CR/LF and other control characters in a metadata header value.
///
/// Device models and OS versions may contain spaces or non-ASCII text, so
/// only control characters are rejected here.
fn validate_meta_value(value: &str) -> Result<(), HwidWireError> {
    if value.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
        return Err(HwidWireError::ControlCharacters);
    }
    Ok(())
}

/// Builds the HWID headers for one request.
///
/// Header mode returns `X-HWID`, `X-Ver-OS`, `X-Device-model`,
/// `X-Device-OS`, `X-Bundle-ID` and `X-API-Version` in that order. Cookie mode
/// replaces `X-HWID` with `Cookie: <hwid>` and keeps the metadata headers.
/// [`HwidChannelMode::Omit`] sends the metadata headers without any HWID.
///
/// # Errors
///
/// - [`HwidWireError`] when the HWID is not valid for the selected mode
///   (header value or cookie-octet);
/// - [`HwidWireError::ControlCharacters`] when a metadata value contains a
///   control character (header injection).
pub fn hwid_headers(
    hwid: &Hwid,
    meta: &DeviceMeta,
    mode: HwidChannelMode,
) -> Result<Vec<(String, String)>, HwidWireError> {
    match mode {
        HwidChannelMode::Header => validate_header_value(hwid.as_str())?,
        HwidChannelMode::Cookie => validate_cookie_value(hwid.as_str())?,
        HwidChannelMode::Omit => {}
    }
    for value in [&meta.os_version, &meta.model, &meta.os, &meta.bundle_id] {
        validate_meta_value(value)?;
    }

    let mut headers = Vec::with_capacity(6);
    match mode {
        HwidChannelMode::Header => {
            headers.push(("X-HWID".to_owned(), hwid.as_str().to_owned()));
        }
        HwidChannelMode::Cookie => {
            headers.push(("Cookie".to_owned(), hwid.as_str().to_owned()));
        }
        HwidChannelMode::Omit => {}
    }
    headers.push(("X-Ver-OS".to_owned(), meta.os_version.clone()));
    headers.push(("X-Device-model".to_owned(), meta.model.clone()));
    headers.push(("X-Device-OS".to_owned(), meta.os.clone()));
    headers.push(("X-Bundle-ID".to_owned(), meta.bundle_id.clone()));
    headers.push(("X-API-Version".to_owned(), meta.api_version.to_string()));
    Ok(headers)
}

/// Returns the single HWID channel header for `mode`, if any.
///
/// `Header` yields `("X-HWID", hwid)`, `Cookie` yields `("Cookie", hwid)` and
/// `Omit` yields nothing. This is the subscription-request subset of
/// [`hwid_headers`]: device metadata headers are not added.
///
/// # Errors
///
/// [`HwidWireError`] when the HWID is not valid for the selected channel.
pub fn hwid_channel_header(
    hwid: &Hwid,
    mode: HwidChannelMode,
) -> Result<Option<(String, String)>, HwidWireError> {
    match mode {
        HwidChannelMode::Header => {
            validate_header_value(hwid.as_str())?;
            Ok(Some(("X-HWID".to_owned(), hwid.as_str().to_owned())))
        }
        HwidChannelMode::Cookie => {
            validate_cookie_value(hwid.as_str())?;
            Ok(Some(("Cookie".to_owned(), hwid.as_str().to_owned())))
        }
        HwidChannelMode::Omit => Ok(None),
    }
}

/// Errors of [`credential_jwt`].
#[derive(Debug, thiserror::Error)]
pub enum JwtError {
    /// The HWID is empty; an empty claim identifies nothing.
    #[error("HWID is empty")]
    EmptyHwid,
    /// The payload could not be serialized.
    #[error("JWT payload serialization failed: {0}")]
    Payload(#[source] serde_json::Error),
    /// The HMAC key was rejected.
    #[error("HMAC key is invalid")]
    HmacKey,
}

/// Claims of the HS256 credential JWT (`X-Credential`).
///
/// The HWID is stored as [`SecretString`], so `Debug` prints `[redacted]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialClaims {
    /// `hwid` claim.
    pub hwid: SecretString,
    /// `iss` claim.
    pub issuer: String,
    /// `sub` claim.
    pub subject: String,
    /// `iat` claim, unix seconds.
    pub issued_at_unix: u64,
}

impl CredentialClaims {
    /// Collects the claims for one credential token.
    pub fn new(hwid: &Hwid, sub: &str, issuer: &str, issued_at_unix: u64) -> Self {
        Self {
            hwid: SecretString::new(hwid.as_str()),
            issuer: issuer.to_owned(),
            subject: sub.to_owned(),
            issued_at_unix,
        }
    }

    /// Encodes and signs the claims as a compact JWS (HS256).
    ///
    /// # Errors
    ///
    /// - [`JwtError::EmptyHwid`] when the HWID claim is empty;
    /// - [`JwtError::Payload`] when the claims cannot be serialized;
    /// - [`JwtError::HmacKey`] when the HMAC key is rejected.
    pub fn encode(&self, secret: &[u8]) -> Result<String, JwtError> {
        if self.hwid.expose().is_empty() {
            return Err(JwtError::EmptyHwid);
        }

        let payload = serde_json::json!({
            "hwid": self.hwid.expose(),
            "iss": self.issuer,
            "sub": self.subject,
            "iat": self.issued_at_unix,
        });
        let payload = serde_json::to_vec(&payload).map_err(JwtError::Payload)?;

        let mut token = String::new();
        token.push_str(&URL_SAFE_NO_PAD.encode(JWT_HEADER));
        token.push('.');
        token.push_str(&URL_SAFE_NO_PAD.encode(payload));

        let mut mac =
            hmac::Hmac::<Sha256>::new_from_slice(secret).map_err(|_| JwtError::HmacKey)?;
        mac.update(token.as_bytes());
        token.push('.');
        token.push_str(&URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()));
        Ok(token)
    }
}

/// Builds the HS256 credential JWT for `hwid`.
///
/// Deterministic for a fixed `issued_at_unix`, `secret`, `sub` and `issuer`.
///
/// # Errors
///
/// See [`CredentialClaims::encode`].
pub fn credential_jwt(
    hwid: &Hwid,
    sub: &str,
    issuer: &str,
    issued_at_unix: u64,
    secret: &[u8],
) -> Result<String, JwtError> {
    CredentialClaims::new(hwid, sub, issuer, issued_at_unix).encode(secret)
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use hmac::{Hmac, KeyInit, Mac};
    use serde_json::{Value, json};
    use sha2::Sha256;

    use super::*;
    use svwin_identity::{HwidMode, IdentityConfig, resolve};

    /// Builds an `Hwid` through the public identity API.
    fn hwid(value: &str) -> Hwid {
        resolve(
            &IdentityConfig {
                mode: HwidMode::Custom,
                custom_value: Some(value.to_owned()),
                preset_value: None,
            },
            None,
        )
        .expect("test HWID resolves")
    }

    fn meta() -> DeviceMeta {
        DeviceMeta {
            os: "Android".to_owned(),
            os_version: "14".to_owned(),
            model: "Pixel 8".to_owned(),
            bundle_id: "su.svwin".to_owned(),
            api_version: 1,
        }
    }

    fn decode(part: &str) -> Vec<u8> {
        URL_SAFE_NO_PAD.decode(part).expect("valid base64url")
    }

    fn parts(token: &str) -> (&str, &str, &str) {
        let mut parts = token.split('.');
        let header = parts.next().expect("header");
        let payload = parts.next().expect("payload");
        let signature = parts.next().expect("signature");
        assert!(parts.next().is_none(), "JWT has exactly three parts");
        (header, payload, signature)
    }

    fn payload(token: &str) -> Value {
        serde_json::from_slice(&decode(parts(token).1)).expect("payload is JSON")
    }

    #[test]
    fn header_mode_emits_full_header_set() {
        let headers = hwid_headers(&hwid("9774d56d682e549c"), &meta(), HwidChannelMode::Header)
            .expect("valid headers");
        assert_eq!(
            headers,
            vec![
                ("X-HWID".to_owned(), "9774d56d682e549c".to_owned()),
                ("X-Ver-OS".to_owned(), "14".to_owned()),
                ("X-Device-model".to_owned(), "Pixel 8".to_owned()),
                ("X-Device-OS".to_owned(), "Android".to_owned()),
                ("X-Bundle-ID".to_owned(), "su.svwin".to_owned()),
                ("X-API-Version".to_owned(), "1".to_owned()),
            ]
        );
    }

    #[test]
    fn header_mode_api_version_is_decimal() {
        let meta = DeviceMeta {
            api_version: 34,
            ..meta()
        };
        let headers =
            hwid_headers(&hwid("x"), &meta, HwidChannelMode::Header).expect("valid headers");
        assert_eq!(
            headers
                .iter()
                .find(|(name, _)| name == "X-API-Version")
                .map(|(_, value)| value.as_str()),
            Some("34")
        );
    }

    #[test]
    fn header_mode_has_no_cookie() {
        let headers =
            hwid_headers(&hwid("x"), &meta(), HwidChannelMode::Header).expect("valid headers");
        assert!(!headers.iter().any(|(name, _)| name == "Cookie"));
    }

    #[test]
    fn cookie_mode_replaces_x_hwid() {
        let headers = hwid_headers(&hwid("abc-123"), &meta(), HwidChannelMode::Cookie)
            .expect("valid headers");
        assert!(
            !headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("X-HWID"))
        );
        assert_eq!(
            headers
                .iter()
                .find(|(name, _)| name == "Cookie")
                .map(|(_, value)| value.as_str()),
            Some("abc-123")
        );
    }

    #[test]
    fn cookie_mode_keeps_metadata_headers() {
        let headers =
            hwid_headers(&hwid("abc"), &meta(), HwidChannelMode::Cookie).expect("valid headers");
        assert_eq!(headers.len(), 6);
        for name in [
            "X-Ver-OS",
            "X-Device-model",
            "X-Device-OS",
            "X-Bundle-ID",
            "X-API-Version",
        ] {
            assert!(
                headers.iter().any(|(header, _)| header == name),
                "missing {name}"
            );
        }
    }

    #[test]
    fn valid_32_hex_hwid_is_accepted() {
        let value = "9774d56d682e549c9774d56d682e549c";
        assert!(validate_header_value(value).is_ok());
        assert!(validate_cookie_value(value).is_ok());
        assert!(hwid_headers(&hwid(value), &meta(), HwidChannelMode::Header).is_ok());
    }

    #[test]
    fn default_hwid_one_is_accepted() {
        assert!(validate_header_value("1").is_ok());
        assert!(validate_cookie_value("1").is_ok());
        assert!(hwid_headers(&hwid("1"), &meta(), HwidChannelMode::Header).is_ok());
        assert!(hwid_headers(&hwid("1"), &meta(), HwidChannelMode::Cookie).is_ok());
    }

    #[test]
    fn crlf_is_rejected_as_control_characters() {
        let value = "abc\r\nX-Evil: 1";
        assert_eq!(
            validate_header_value(value),
            Err(HwidWireError::ControlCharacters)
        );
        assert_eq!(
            validate_cookie_value(value),
            Err(HwidWireError::ControlCharacters)
        );
        assert_eq!(
            hwid_headers(&hwid(value), &meta(), HwidChannelMode::Header),
            Err(HwidWireError::ControlCharacters)
        );
    }

    #[test]
    fn unicode_is_rejected_as_non_ascii() {
        let value = "устройство";
        assert_eq!(validate_header_value(value), Err(HwidWireError::NonAscii));
        assert_eq!(validate_cookie_value(value), Err(HwidWireError::NonAscii));
        assert_eq!(
            hwid_headers(&hwid(value), &meta(), HwidChannelMode::Cookie),
            Err(HwidWireError::NonAscii)
        );
    }

    #[test]
    fn space_is_rejected_in_header_and_cookie() {
        assert_eq!(validate_header_value("a b"), Err(HwidWireError::NonAscii));
        assert_eq!(
            validate_cookie_value("a b"),
            Err(HwidWireError::InvalidCookie)
        );
    }

    #[test]
    fn cookie_rejects_quotes_comma_semicolon_backslash() {
        for value in ["a\"b", "a,b", "a;b", "a\\b"] {
            assert_eq!(
                validate_cookie_value(value),
                Err(HwidWireError::InvalidCookie),
                "{value:?}"
            );
            assert_eq!(
                hwid_headers(&hwid(value), &meta(), HwidChannelMode::Cookie),
                Err(HwidWireError::InvalidCookie),
                "{value:?}"
            );
        }
    }

    #[test]
    fn cookie_accepts_rfc6265_octets() {
        let value = "!#'()*+-./0:9<=>?@AZ[[]]^_`az{|}~";
        assert!(validate_cookie_value(value).is_ok());
        assert!(hwid_headers(&hwid(value), &meta(), HwidChannelMode::Cookie).is_ok());
    }

    #[test]
    fn metadata_with_crlf_is_rejected() {
        let meta = DeviceMeta {
            model: "Pixel\r\nX-Evil: 1".to_owned(),
            ..meta()
        };
        assert_eq!(
            hwid_headers(&hwid("1"), &meta, HwidChannelMode::Header),
            Err(HwidWireError::ControlCharacters)
        );
        assert_eq!(
            hwid_headers(&hwid("1"), &meta, HwidChannelMode::Cookie),
            Err(HwidWireError::ControlCharacters)
        );
    }

    #[test]
    fn metadata_with_space_is_allowed() {
        let meta = DeviceMeta {
            model: "Pixel 8 Pro".to_owned(),
            ..meta()
        };
        assert!(hwid_headers(&hwid("1"), &meta, HwidChannelMode::Header).is_ok());
    }

    #[test]
    fn wire_errors_have_display_messages() {
        for error in [
            HwidWireError::TooLong,
            HwidWireError::ControlCharacters,
            HwidWireError::NonAscii,
            HwidWireError::InvalidCookie,
        ] {
            assert!(!error.to_string().is_empty());
        }
    }

    #[test]
    fn hwid_length_is_bounded_on_both_channels() {
        let max = "a".repeat(MAX_HWID_BYTES);
        assert!(validate_header_value(&max).is_ok());
        assert!(validate_cookie_value(&max).is_ok());
        assert!(hwid_headers(&hwid(&max), &meta(), HwidChannelMode::Header).is_ok());

        let over = "a".repeat(MAX_HWID_BYTES + 1);
        assert_eq!(validate_header_value(&over), Err(HwidWireError::TooLong));
        assert_eq!(validate_cookie_value(&over), Err(HwidWireError::TooLong));
        assert_eq!(
            hwid_headers(&hwid(&over), &meta(), HwidChannelMode::Header),
            Err(HwidWireError::TooLong)
        );
        assert_eq!(
            hwid_channel_header(&hwid(&over), HwidChannelMode::Cookie),
            Err(HwidWireError::TooLong)
        );

        // The cap counts bytes, not characters.
        let multibyte = "é".repeat(MAX_HWID_BYTES / 2 + 1);
        assert!(multibyte.chars().count() <= MAX_HWID_BYTES);
        assert_eq!(
            validate_header_value(&multibyte),
            Err(HwidWireError::TooLong)
        );
    }

    #[test]
    fn jwt_header_is_hs256() {
        let token = credential_jwt(&hwid("h"), "sub", "iss", 1, b"secret").expect("JWT");
        let header: Value =
            serde_json::from_slice(&decode(parts(&token).0)).expect("header is JSON");
        assert_eq!(header, json!({"alg": "HS256", "typ": "JWT"}));
    }

    #[test]
    fn jwt_payload_contains_claims() {
        let token = credential_jwt(
            &hwid("hwid-42"),
            "install-1",
            "su.svwin",
            1_765_338_000,
            b"secret",
        )
        .expect("JWT");
        let payload = payload(&token);
        assert_eq!(payload["hwid"], "hwid-42");
        assert_eq!(payload["iss"], "su.svwin");
        assert_eq!(payload["sub"], "install-1");
        assert_eq!(payload["iat"], 1_765_338_000u64);
    }

    #[test]
    fn jwt_signature_is_valid_hmac() {
        let secret = b"unit-test-secret";
        let token = credential_jwt(&hwid("hwid-42"), "s", "i", 7, secret).expect("JWT");
        let (header, payload, signature) = parts(&token);
        let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC key");
        mac.update(format!("{header}.{payload}").as_bytes());
        mac.verify_slice(&decode(signature))
            .expect("signature verifies");
    }

    #[test]
    fn jwt_with_wrong_secret_fails_verification() {
        let token = credential_jwt(&hwid("h"), "s", "i", 7, b"right").expect("JWT");
        let (header, payload, signature) = parts(&token);
        let mut mac = Hmac::<Sha256>::new_from_slice(b"wrong").expect("HMAC key");
        mac.update(format!("{header}.{payload}").as_bytes());
        assert!(mac.verify_slice(&decode(signature)).is_err());
    }

    #[test]
    fn jwt_is_deterministic_for_fixed_iat() {
        let first = credential_jwt(&hwid("h"), "s", "i", 100, b"k").expect("JWT");
        let second = credential_jwt(&hwid("h"), "s", "i", 100, b"k").expect("JWT");
        let later = credential_jwt(&hwid("h"), "s", "i", 101, b"k").expect("JWT");
        assert_eq!(first, second);
        assert_ne!(first, later);
    }

    #[test]
    fn jwt_matches_golden_token() {
        let token = credential_jwt(
            &hwid("hwid-42"),
            "install-1",
            "su.svwin",
            1_765_338_000,
            b"unit-test-secret",
        )
        .expect("JWT");
        assert_eq!(
            token,
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJod2lkIjoiaHdpZC00MiIsImlhdCI6MTc2NTMzODAwMCwiaXNzIjoic3Uuc3Z3aW4iLCJzdWIiOiJpbnN0YWxsLTEifQ.VrUd8iNVkfdJrZ4KM3kmfJMweEObFtUMw9yQcvqkHEQ"
        );
    }

    #[test]
    fn empty_hwid_is_rejected() {
        let claims = CredentialClaims {
            hwid: SecretString::new(String::new()),
            issuer: "su.svwin".to_owned(),
            subject: "sub".to_owned(),
            issued_at_unix: 0,
        };
        assert!(matches!(claims.encode(b"secret"), Err(JwtError::EmptyHwid)));
    }

    #[test]
    fn unicode_hwid_is_preserved_in_claims() {
        let value = "устройство-₽-日本語";
        let token = credential_jwt(&hwid(value), "s", "i", 0, b"k").expect("JWT");
        assert_eq!(payload(&token)["hwid"], value);
    }

    #[test]
    fn jwt_uses_unpadded_base64url() {
        let token = credential_jwt(&hwid("h"), "s", "i", 0, b"k").expect("JWT");
        for part in token.split('.') {
            assert!(!part.contains('='), "padding in {part}");
            assert!(!part.contains('+'), "standard alphabet in {part}");
            assert!(!part.contains('/'), "standard alphabet in {part}");
            assert!(URL_SAFE_NO_PAD.decode(part).is_ok());
        }
    }

    #[test]
    fn debug_does_not_print_hwid() {
        let claims = CredentialClaims::new(&hwid("super-secret-hwid"), "s", "i", 0);
        let debug = format!("{claims:?}");
        assert!(!debug.contains("super-secret-hwid"), "{debug}");
        assert!(debug.contains("[redacted]"), "{debug}");
    }

    #[test]
    fn secret_string_debug_is_redacted() {
        let secret = SecretString::new("super-secret-hwid");
        assert_eq!(format!("{secret:?}"), "[redacted]");
    }

    #[test]
    fn omit_mode_sends_no_hwid() {
        let headers =
            hwid_headers(&hwid("1"), &meta(), HwidChannelMode::Omit).expect("valid headers");
        assert!(
            !headers
                .iter()
                .any(|(name, _)| name == "X-HWID" || name == "Cookie")
        );
        assert_eq!(headers.len(), 5, "metadata headers stay");
    }

    #[test]
    fn channel_header_matches_mode() {
        assert_eq!(
            hwid_channel_header(&hwid("abc"), HwidChannelMode::Header).expect("valid"),
            Some(("X-HWID".to_owned(), "abc".to_owned()))
        );
        assert_eq!(
            hwid_channel_header(&hwid("abc"), HwidChannelMode::Cookie).expect("valid"),
            Some(("Cookie".to_owned(), "abc".to_owned()))
        );
        assert_eq!(
            hwid_channel_header(&hwid("abc"), HwidChannelMode::Omit).expect("valid"),
            None
        );
    }

    #[test]
    fn channel_header_validates_hwid() {
        assert_eq!(
            hwid_channel_header(&hwid("a b"), HwidChannelMode::Header),
            Err(HwidWireError::NonAscii)
        );
        assert_eq!(
            hwid_channel_header(&hwid("a;b"), HwidChannelMode::Cookie),
            Err(HwidWireError::InvalidCookie)
        );
    }

    #[test]
    fn send_settings_default_to_header() {
        let policy = HwidSendSettings::default().resolve(None, None);
        assert_eq!(
            policy,
            HwidSendPolicy {
                send: true,
                cookie: false
            }
        );
        assert_eq!(policy.mode(), HwidChannelMode::Header);
    }

    #[test]
    fn master_disabled_omits_hwid() {
        let settings = HwidSendSettings {
            master_enabled: false,
            ..HwidSendSettings::default()
        };
        let policy = settings.resolve(None, None);
        assert!(!policy.send);
        assert_eq!(policy.mode(), HwidChannelMode::Omit);
    }

    #[test]
    fn provider_meta_is_ignored_when_master_disabled() {
        let settings = HwidSendSettings {
            master_enabled: false,
            ..HwidSendSettings::default()
        };
        let policy = settings.resolve(Some(true), Some(true));
        assert!(!policy.send, "meta cannot re-enable a disabled master");
        assert!(!policy.cookie);
        assert_eq!(policy.mode(), HwidChannelMode::Omit);
    }

    #[test]
    fn per_subscription_override_does_not_bypass_master_off() {
        let settings = HwidSendSettings {
            master_enabled: false,
            per_subscription_override: Some(true),
            cookie_mode: Some(true),
        };
        let policy = settings.resolve(None, None);
        assert!(!policy.send, "the per-sub override cannot re-enable HWID");
        assert!(!policy.cookie);
        assert_eq!(policy.mode(), HwidChannelMode::Omit);
    }

    #[test]
    fn per_subscription_override_beats_meta() {
        let settings = HwidSendSettings {
            master_enabled: true,
            per_subscription_override: Some(false),
            cookie_mode: None,
        };
        assert!(!settings.resolve(Some(true), None).send);
    }

    #[test]
    fn cookie_mode_comes_from_meta_or_setting() {
        let settings = HwidSendSettings::default();
        assert_eq!(
            settings.resolve(None, Some(true)).mode(),
            HwidChannelMode::Cookie
        );
        let settings = HwidSendSettings {
            cookie_mode: Some(true),
            ..HwidSendSettings::default()
        };
        assert_eq!(settings.resolve(None, None).mode(), HwidChannelMode::Cookie);
    }

    #[test]
    fn explicit_cookie_override_beats_meta() {
        let settings = HwidSendSettings {
            cookie_mode: Some(false),
            ..HwidSendSettings::default()
        };
        assert!(!settings.resolve(None, Some(true)).cookie);
    }

    #[test]
    fn cookie_is_false_when_not_sending() {
        let settings = HwidSendSettings {
            master_enabled: false,
            cookie_mode: Some(true),
            ..HwidSendSettings::default()
        };
        let policy = settings.resolve(None, None);
        assert!(!policy.send);
        assert!(!policy.cookie);
    }

    #[test]
    fn channel_mode_names_are_stable() {
        assert_eq!(HwidChannelMode::Header.as_str(), "header");
        assert_eq!(HwidChannelMode::Cookie.as_str(), "cookie");
        assert_eq!(HwidChannelMode::Omit.as_str(), "omit");
    }
}
