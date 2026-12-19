//! ClientHello shaping for REALITY: the uTLS browser profiles Xray names,
//! a fixed random and X25519 key share, then a finalizer that seals the auth
//! payload into `legacy_session_id`.
//!
//! The profiles reproduce `HelloChrome_133`, `HelloFirefox_148`,
//! `HelloSafari_26_3`, `HelloIOS_14`, `HelloAndroid_11_OkHttp`,
//! `HelloEdge_106`, `Hello360_11_0` and `HelloQQ_11_1` (`u_parrots.go`) from
//! the uTLS revision pinned by Xray 26.10.31, plus Xray's `random` (one of the
//! modern profiles) and an approximation of `randomized`
//! (`HelloRandomizedALPN`). Chrome shuffles most extensions per connection,
//! so the emitted order is one valid Chrome order (the declaration order) and
//! JA4, which hashes the sorted extension set, is the stable fingerprint to
//! compare.
//!
//! Known deviations from uTLS, forced by the pinned shaped-rustls build or by
//! REALITY's TLS 1.3 requirement:
//! - the `X25519MLKEM768` key share is sent for REALITY authentication but the
//!   group is not advertised in `supported_groups`, so TLS negotiates X25519
//!   (the pinned fork cannot put our fixed X25519 key inside a hybrid share;
//!   a server selecting the hybrid would reject the placeholder ML-KEM key);
//! - Firefox offers only zlib+brotli certificate compression (no zstd
//!   decompressor is available);
//! - Android 11 OkHttp, a TLS 1.2 profile, gets the TLS 1.3 cipher suites and
//!   extensions REALITY needs;
//! - the GREASE ECH payload uses BoringSSL's candidate set for Firefox too.
//!
//! Protocol reference: `docs/design/reality.md` §1.2, §2.2.

use std::fmt;
use std::sync::{Arc, Mutex, OnceLock};

use aws_lc_rs::agreement;
use shaped_rustls::client::{
    ClientHelloAdvertisedCipherSuites, ClientHelloAdvertisedSupportedGroups,
    ClientHelloAdvertisedSupportedVersions, ClientHelloAlpnProtocols,
    ClientHelloCertificateCompressionAlgorithms, ClientHelloCustomizer, ClientHelloExactExtension,
    ClientHelloExactExtensions, ClientHelloExtensionOrder, ClientHelloExtensionPlan,
    ClientHelloForcedExtensions, ClientHelloGreaseExtension, ClientHelloGreasePlan,
    ClientHelloKeySharePlan, ClientHelloPlan, ClientHelloRawExtension, ClientHelloRawExtensions,
    ClientHelloRawKeyShare, ClientHelloRawKeyShares, ClientHelloSessionId,
    ClientHelloSignatureAlgorithms, FinalizesClientHello, FixedX25519KeyShare,
};
use shaped_rustls::{
    CertificateCompressionAlgorithm, CipherSuite, Error as RustlsError, NamedGroup,
    ProtocolVersion, SignatureScheme,
};
use zeroize::{Zeroize, Zeroizing};

use super::auth::{
    RealityAuthKey, RealityError, SESSION_ID_LEN, SESSION_ID_OFFSET, derive_auth_key,
    seal_session_id,
};
use super::verifier::HandshakeTranscript;

/// Cipher suites of Chrome 133 in order (uTLS `HelloChrome_133`); GREASE is
/// prepended by the GREASE plan.
const CHROME_CIPHER_SUITES: [u16; 15] = [
    0x1301, // TLS_AES_128_GCM_SHA256
    0x1302, // TLS_AES_256_GCM_SHA384
    0x1303, // TLS_CHACHA20_POLY1305_SHA256
    0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    0xcca9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305
    0xcca8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305
    0xc013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
    0xc014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
    0x009c, // TLS_RSA_WITH_AES_128_GCM_SHA256
    0x009d, // TLS_RSA_WITH_AES_256_GCM_SHA384
    0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
    0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
];

/// Cipher suites of Firefox 148 in order (uTLS `HelloFirefox_148`); Firefox
/// sends no GREASE.
const FIREFOX_CIPHER_SUITES: [u16; 17] = [
    0x1301, // TLS_AES_128_GCM_SHA256
    0x1303, // TLS_CHACHA20_POLY1305_SHA256
    0x1302, // TLS_AES_256_GCM_SHA384
    0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    0xcca9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305
    0xcca8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305
    0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    0xc00a, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
    0xc009, // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
    0xc013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
    0xc014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
    0x009c, // TLS_RSA_WITH_AES_128_GCM_SHA256
    0x009d, // TLS_RSA_WITH_AES_256_GCM_SHA384
    0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
    0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
];

/// Cipher suites of Safari 26.3 in order (uTLS `HelloSafari_26_3`); GREASE is
/// prepended by the GREASE plan. The 3DES suites are the ones Safari still
/// advertises.
const SAFARI_CIPHER_SUITES: [u16; 20] = [
    0x1302, // TLS_AES_256_GCM_SHA384
    0x1303, // TLS_CHACHA20_POLY1305_SHA256
    0x1301, // TLS_AES_128_GCM_SHA256
    0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    0xcca9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305
    0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    0xcca8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305
    0xc00a, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
    0xc009, // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
    0xc014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
    0xc013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
    0x009d, // TLS_RSA_WITH_AES_256_GCM_SHA384
    0x009c, // TLS_RSA_WITH_AES_128_GCM_SHA256
    0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
    0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
    0xc008, // TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA (fake, as uTLS)
    0xc012, // TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA
    0x000a, // TLS_RSA_WITH_3DES_EDE_CBC_SHA
];

/// Cipher suites of iOS 14 in order (uTLS `HelloIOS_14`); the GREASE suite is
/// prepended by the GREASE plan. Includes the suites uTLS marks disabled and
/// the fake 3DES suite, exactly as the profile sends them.
const IOS_CIPHER_SUITES: [u16; 26] = [
    0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc024, 0xc023, 0xc00a,
    0xc009, 0xc028, 0xc027, 0xc014, 0xc013, 0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f, 0xc008,
    0xc012, 0x000a,
];

/// Cipher suites of Android 11 OkHttp in order (uTLS
/// `HelloAndroid_11_OkHttp`); no GREASE. The profile is a TLS 1.2 list, so the
/// TLS 1.3 suites REALITY needs are prepended (see [`ANDROID_SPEC`]).
const ANDROID_CIPHER_SUITES: [u16; 15] = [
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02c, 0xcca9, 0xc02f, 0xc030, 0xcca8, 0xc013, 0xc014, 0x009c,
    0x009d, 0x002f, 0x0035,
];

/// Cipher suites of Edge 106 in order (uTLS `HelloEdge_106`); the GREASE
/// suite is prepended by the GREASE plan.
const EDGE_CIPHER_SUITES: [u16; 15] = [
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c,
    0x009d, 0x002f, 0x0035,
];

/// Cipher suites of 360 Browser 11 in order (uTLS `Hello360_11_0`): the Edge
/// list plus RSA 3DES.
const THREE_SIXTY_CIPHER_SUITES: [u16; 16] = [
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c,
    0x009d, 0x002f, 0x0035, 0x000a,
];

/// Cipher suites of QQ Browser 11 in order (uTLS `HelloQQ_11_1`): the Edge
/// list.
const QQ_CIPHER_SUITES: [u16; 15] = EDGE_CIPHER_SUITES;

/// Supported groups of iOS 14 in order; the GREASE group is prepended by the
/// GREASE plan.
const IOS_SUPPORTED_GROUPS: [NamedGroup; 4] = [
    NamedGroup::X25519,
    NamedGroup::secp256r1,
    NamedGroup::secp384r1,
    NamedGroup::secp521r1,
];

/// Supported groups of Android 11 OkHttp in order.
const ANDROID_SUPPORTED_GROUPS: [NamedGroup; 3] = [
    NamedGroup::X25519,
    NamedGroup::secp256r1,
    NamedGroup::secp384r1,
];

/// Supported groups of Edge 106, 360 11 and QQ 11 in order; the GREASE group
/// is prepended by the GREASE plan.
const EDGE_SUPPORTED_GROUPS: [NamedGroup; 3] = [
    NamedGroup::X25519,
    NamedGroup::secp256r1,
    NamedGroup::secp384r1,
];

/// Signature algorithms of iOS 14 in order; the duplicate
/// `rsa_pss_rsae_sha384` is sent by uTLS and reproduced for byte fidelity.
const IOS_SIGNATURE_ALGORITHMS: [SignatureScheme; 11] = [
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_SHA1_Legacy,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA1,
];

/// Signature algorithms of Android 11 OkHttp in order.
const ANDROID_SIGNATURE_ALGORITHMS: [SignatureScheme; 9] = [
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA1,
];

/// Signature algorithms of 360 11 in order (Edge's list plus SHA-1 RSA).
const THREE_SIXTY_SIGNATURE_ALGORITHMS: [SignatureScheme; 9] = [
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA1,
];

/// Extension order of iOS 14 without the GREASE extensions and the final
/// padding: SNI, extended_master_secret, renegotiation_info, supported_groups,
/// ec_point_formats, ALPN, status_request, signature_algorithms, SCT,
/// key_share, psk_key_exchange_modes, supported_versions.
const IOS_EXTENSION_ORDER: [u16; 13] = [
    0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0010, 0x0005, 0x000d, 0x0012, 0x0033, 0x002d, 0x002b,
    0x0015,
];

/// Extension order of Android 11 OkHttp, followed by the TLS 1.3 extensions
/// REALITY cannot work without (supported_versions, key_share,
/// psk_key_exchange_modes).
const ANDROID_EXTENSION_ORDER: [u16; 10] = [
    0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0005, 0x000d, 0x002b, 0x0033, 0x002d,
];

/// Extension order of Edge 106 without the GREASE extensions and padding.
const EDGE_EXTENSION_ORDER: [u16; 16] = [
    0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005, 0x000d, 0x0012, 0x0033, 0x002d,
    0x002b, 0x001b, 0x4469, 0x0015,
];

/// Extension order of 360 11 without the GREASE extensions and padding; the
/// fake channel id (0x7550, not IANA assigned) sits after SCT.
const THREE_SIXTY_EXTENSION_ORDER: [u16; 16] = [
    0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005, 0x000d, 0x0012, 0x7550, 0x0033,
    0x002d, 0x002b, 0x001b, 0x0015,
];

/// Extension order of QQ 11 without the GREASE extensions and padding.
const QQ_EXTENSION_ORDER: [u16; 16] = [
    0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005, 0x000d, 0x0012, 0x0033, 0x002d,
    0x002b, 0x001b, 0x4469, 0x0015,
];

/// Supported versions of most profiles (without GREASE).
const VERSIONS_13_12: [ProtocolVersion; 2] = [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2];

/// Supported versions of iOS, 360 and QQ (without GREASE): the profiles still
/// advertise TLS 1.0/1.1.
const VERSIONS_13_TO_10: [ProtocolVersion; 4] = [
    ProtocolVersion::TLSv1_3,
    ProtocolVersion::TLSv1_2,
    ProtocolVersion::TLSv1_1,
    ProtocolVersion::TLSv1_0,
];

/// Supported groups of Chrome 133 in order; the GREASE group is prepended by
/// the GREASE plan. The hybrid group must stay before plain X25519 for the
/// current Xray REALITY server.
const CHROME_SUPPORTED_GROUPS: [NamedGroup; 4] = [
    NamedGroup::X25519MLKEM768,
    NamedGroup::X25519,
    NamedGroup::secp256r1,
    NamedGroup::secp384r1,
];

/// Supported groups of Firefox 148 in order; Firefox sends no GREASE and
/// advertises the finite-field groups too (without key shares for them).
const FIREFOX_SUPPORTED_GROUPS: [NamedGroup; 7] = [
    NamedGroup::X25519MLKEM768,
    NamedGroup::X25519,
    NamedGroup::secp256r1,
    NamedGroup::secp384r1,
    NamedGroup::secp521r1,
    NamedGroup::FFDHE2048,
    NamedGroup::FFDHE3072,
];

/// Supported groups of Safari 26.3 in order; the GREASE group is prepended by
/// the GREASE plan.
const SAFARI_SUPPORTED_GROUPS: [NamedGroup; 5] = [
    NamedGroup::X25519MLKEM768,
    NamedGroup::X25519,
    NamedGroup::secp256r1,
    NamedGroup::secp384r1,
    NamedGroup::secp521r1,
];

/// Signature algorithms of Chrome 133 in order.
const CHROME_SIGNATURE_ALGORITHMS: [SignatureScheme; 8] = [
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PKCS1_SHA512,
];

/// Signature algorithms of Firefox 148 in order.
const FIREFOX_SIGNATURE_ALGORITHMS: [SignatureScheme; 11] = [
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP521_SHA512,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::ECDSA_SHA1_Legacy,
    SignatureScheme::RSA_PKCS1_SHA1,
];

/// Signature algorithms of Safari 26.3 in order. The duplicate
/// `rsa_pss_rsae_sha384` is sent by Safari (and by uTLS `HelloSafari_26_3`) and
/// is reproduced for byte fidelity.
const SAFARI_SIGNATURE_ALGORITHMS: [SignatureScheme; 10] = [
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA1,
];

/// Extension order of Chrome 133 as declared in uTLS (before Chrome shuffles
/// it): SNI, extended_master_secret, renegotiation_info, supported_groups,
/// ec_point_formats, session_ticket, ALPN, status_request,
/// signature_algorithms, SCT, key_share, psk_key_exchange_modes,
/// supported_versions, compress_certificate, application_settings, ECH.
const CHROME_EXTENSION_ORDER: [u16; 16] = [
    0x0000, // server_name
    0x0017, // extended_master_secret
    0xff01, // renegotiation_info
    0x000a, // supported_groups
    0x000b, // ec_point_formats
    0x0023, // session_ticket
    0x0010, // ALPN
    0x0005, // status_request
    0x000d, // signature_algorithms
    0x0012, // signed_certificate_timestamp
    0x0033, // key_share
    0x002d, // psk_key_exchange_modes
    0x002b, // supported_versions
    0x001b, // compress_certificate
    0x44cd, // application_settings
    0xfe0d, // encrypted_client_hello (GREASE)
];

/// Extension order of Firefox 148 as declared in uTLS: SNI,
/// extended_master_secret, renegotiation_info, supported_groups,
/// ec_point_formats, ALPN, status_request, delegated_credentials,
/// SCT, key_share, supported_versions, signature_algorithms,
/// record_size_limit, compress_certificate, ECH GREASE. Firefox sends no
/// GREASE extensions.
const FIREFOX_EXTENSION_ORDER: [u16; 15] = [
    0x0000, // server_name
    0x0017, // extended_master_secret
    0xff01, // renegotiation_info
    0x000a, // supported_groups
    0x000b, // ec_point_formats
    0x0010, // ALPN
    0x0005, // status_request
    0x0016, // delegated_credentials
    0x0012, // signed_certificate_timestamp
    0x0033, // key_share
    0x002b, // supported_versions
    0x000d, // signature_algorithms
    0x001c, // record_size_limit
    0x001b, // compress_certificate
    0xfe0d, // encrypted_client_hello (GREASE)
];

/// Extension order of Safari 26.3 as declared in uTLS: GREASE, SNI,
/// extended_master_secret, renegotiation_info, supported_groups,
/// ec_point_formats, ALPN, status_request, signature_algorithms, SCT,
/// key_share, psk_key_exchange_modes, supported_versions,
/// compress_certificate, GREASE.
const SAFARI_EXTENSION_ORDER: [u16; 13] = [
    0x0000, // server_name
    0x0017, // extended_master_secret
    0xff01, // renegotiation_info
    0x000a, // supported_groups
    0x000b, // ec_point_formats
    0x0010, // ALPN
    0x0005, // status_request
    0x000d, // signature_algorithms
    0x0012, // signed_certificate_timestamp
    0x0033, // key_share
    0x002d, // psk_key_exchange_modes
    0x002b, // supported_versions
    0x001b, // compress_certificate
];

/// Chrome's `application_settings` extension: only h2.
const CHROME_APPLICATION_SETTINGS: [u8; 5] = [0x00, 0x03, 0x02, b'h', b'2'];

/// Firefox's `delegated_credentials` extension: ECDSA P-256/P-384/P-521 and
/// ECDSA-SHA1, as uTLS sends them.
const FIREFOX_DELEGATED_CREDENTIALS: [u8; 10] = [
    0x00, 0x08, // signature scheme list length
    0x04, 0x03, // ecdsa_secp256r1_sha256
    0x05, 0x03, // ecdsa_secp384r1_sha384
    0x06, 0x03, // ecdsa_secp521r1_sha512
    0x02, 0x03, // ecdsa_sha1
];

/// Firefox's `record_size_limit`: 16385 bytes.
const FIREFOX_RECORD_SIZE_LIMIT: [u8; 2] = [0x40, 0x01];

/// RFC 8701 GREASE values.
const GREASE_VALUES: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

/// Length of the placeholder `X25519MLKEM768` key share: the 1184-byte ML-KEM
/// public key plus the 32-byte X25519 public key.
const HYBRID_KEY_SHARE_LEN: usize = 1184 + 32;

/// Endpoint parameters shared by the customizer and the finalizer.
#[derive(Clone)]
pub struct RealityParams {
    pub server_name: String,
    pub server_public_key: [u8; 32],
    pub short_id: Vec<u8>,
    pub client_version: [u8; 3],
    pub unix_time: u32,
}

impl fmt::Debug for RealityParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityParams")
            .field("server_name", &self.server_name)
            .field("server_public_key", &"<redacted>")
            .field("short_id", &"<redacted>")
            .field("client_version", &self.client_version)
            .field("unix_time", &self.unix_time)
            .finish()
    }
}

/// Per-connection secret material: a fresh X25519 ephemeral key and the
/// ClientHello random that the whole auth chain is salted with.
pub struct RealitySecrets {
    pub hello_random: [u8; 32],
    pub ephemeral_private_key: [u8; 32],
}

impl RealitySecrets {
    pub fn generate() -> Result<Self, RealityError> {
        // One RNG fill for both secrets: two 32-byte draws cost two calls
        // into the OS generator on every connection.
        let mut bytes = [0u8; 64];
        getrandom::fill(&mut bytes).map_err(|_| RealityError::Rng)?;
        let mut hello_random = [0u8; 32];
        let mut ephemeral_private_key = [0u8; 32];
        hello_random.copy_from_slice(&bytes[..32]);
        ephemeral_private_key.copy_from_slice(&bytes[32..]);
        bytes.fill(0);
        Ok(Self {
            hello_random,
            ephemeral_private_key,
        })
    }
}

impl Drop for RealitySecrets {
    fn drop(&mut self) {
        self.ephemeral_private_key.zeroize();
        self.hello_random.zeroize();
    }
}

/// Shapes the ClientHello as the selected [`FingerprintProfile`]: fixed
/// random, 32-byte zero session id (sealed by the finalizer), fixed X25519 key
/// share, a hybrid placeholder and the profile's cipher suites, groups,
/// signature algorithms, ALPN and GREASE.
pub struct RealityCustomizer {
    params: Arc<RealityParams>,
    secrets: RealitySecrets,
    auth_key: RealityAuthKey,
    include_mlkem_share: bool,
    fingerprint: FingerprintProfile,
    /// Captured hellos for the ML-DSA-65 check; `None` when `mldsa65Verify`
    /// is not configured (the capture would copy every hello for nothing).
    transcript: Option<HandshakeTranscript>,
}

impl RealityCustomizer {
    pub fn new(
        params: RealityParams,
        secrets: RealitySecrets,
        auth_key: RealityAuthKey,
        include_mlkem_share: bool,
        fingerprint: FingerprintProfile,
        transcript: Option<HandshakeTranscript>,
    ) -> Self {
        Self {
            params: Arc::new(params),
            secrets,
            auth_key,
            include_mlkem_share,
            fingerprint,
            transcript,
        }
    }

    /// The precomputed template for this connection's endpoint and
    /// fingerprint. `random` spreads over the modern profiles as before
    /// (the draw picks the concrete profile, which is the cache key);
    /// `randomized` draws a fresh spec per connection and bypasses the
    /// cache, since no two of its specs are alike.
    fn hello_template(&self) -> Result<Arc<HelloTemplate>, RustlsError> {
        match self.fingerprint.concrete().map_err(tls_err)? {
            Some(concrete) => cached_hello_template(
                &self.params.server_name,
                concrete,
                self.include_mlkem_share,
                || {
                    let profile = concrete.resolve_static().map_err(tls_err)?;
                    Ok(Arc::new(HelloTemplate::build(
                        &profile,
                        self.include_mlkem_share,
                    )?))
                },
            ),
            None => {
                let profile = randomized_profile().map_err(tls_err)?;
                Ok(Arc::new(HelloTemplate::build(
                    &profile,
                    self.include_mlkem_share,
                )?))
            }
        }
    }
}

/// Browser ClientHello profile reproduced from uTLS (the library Xray uses
/// for `fingerprint`).
///
/// The profile decides cipher suites, groups, signature algorithms, extension
/// set and order, GREASE usage, ALPN, certificate compression and padding.
/// Every name is shaped from the uTLS revision pinned by Xray 26.10.31
/// (`HelloChrome_133`, `HelloFirefox_148`, `HelloSafari_26_3`,
/// `HelloIOS_14`, `HelloAndroid_11_OkHttp`, `HelloEdge_106`, `Hello360_11_0`,
/// `HelloQQ_11_1`); `random` and `randomized` follow Xray's presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FingerprintProfile {
    Chrome,
    Firefox,
    Safari,
    Ios,
    Android,
    Edge,
    ThreeSixty,
    Qq,
    /// Xray picks one modern fingerprint at startup; SvWin picks one per
    /// connection so parallel connections spread over the set.
    Random,
    /// uTLS `HelloRandomizedALPN`: a random spec, approximated (see
    /// [`randomized_profile`]).
    Randomized,
}

/// Profiles `random` chooses from: Xray's `ModernFingerprints` set.
const MODERN_PROFILES: [FingerprintProfile; 8] = [
    FingerprintProfile::Chrome,
    FingerprintProfile::Firefox,
    FingerprintProfile::Safari,
    FingerprintProfile::Ios,
    FingerprintProfile::Android,
    FingerprintProfile::Edge,
    FingerprintProfile::ThreeSixty,
    FingerprintProfile::Qq,
];

impl FingerprintProfile {
    /// Maps an Xray `fingerprint` value onto a shaped profile.
    ///
    /// `None` and the empty string mean Chrome, which is Xray's default.
    pub fn from_name(name: Option<&str>) -> Result<Self, crate::tls::TlsError> {
        let name = name.map(str::trim).filter(|name| !name.is_empty());
        let is = |candidate: &str| name.is_some_and(|name| name.eq_ignore_ascii_case(candidate));
        match name {
            None => Ok(Self::Chrome),
            Some(_) if is("chrome") => Ok(Self::Chrome),
            Some(_) if is("firefox") => Ok(Self::Firefox),
            Some(_) if is("safari") => Ok(Self::Safari),
            Some(_) if is("ios") => Ok(Self::Ios),
            Some(_) if is("android") => Ok(Self::Android),
            Some(_) if is("edge") => Ok(Self::Edge),
            Some(_) if is("360") => Ok(Self::ThreeSixty),
            Some(_) if is("qq") => Ok(Self::Qq),
            Some(_) if is("random") => Ok(Self::Random),
            Some(_) if is("randomized") => Ok(Self::Randomized),
            Some(other) => Err(crate::tls::TlsError::UnsupportedFingerprint(
                other.to_owned(),
            )),
        }
    }

    fn spec(self) -> Option<&'static ProfileSpec> {
        match self {
            Self::Chrome => Some(&CHROME_SPEC),
            Self::Firefox => Some(&FIREFOX_SPEC),
            Self::Safari => Some(&SAFARI_SPEC),
            Self::Ios => Some(&IOS_SPEC),
            Self::Android => Some(&ANDROID_SPEC),
            Self::Edge => Some(&EDGE_SPEC),
            Self::ThreeSixty => Some(&THREE_SIXTY_SPEC),
            Self::Qq => Some(&QQ_SPEC),
            Self::Random | Self::Randomized => None,
        }
    }

    /// The concrete profile shaping this connection: `random` draws one of
    /// the modern profiles (one random byte, as before), the other named
    /// profiles are already concrete, and `randomized` has no concrete
    /// identity (`None`): its spec is drawn fresh per connection and is
    /// never cached.
    fn concrete(self) -> Result<Option<Self>, RealityError> {
        match self {
            Self::Random => {
                let mut index = [0u8; 1];
                getrandom::fill(&mut index).map_err(|_| RealityError::Rng)?;
                Ok(Some(
                    MODERN_PROFILES[usize::from(index[0]) % MODERN_PROFILES.len()],
                ))
            }
            Self::Randomized => Ok(None),
            other => Ok(Some(other)),
        }
    }

    fn resolve_static(self) -> Result<ResolvedProfile, RealityError> {
        let spec = self.spec().ok_or(RealityError::Rng)?;
        Ok(ResolvedProfile {
            ciphers: spec.ciphers.to_vec(),
            groups: spec.groups.to_vec(),
            signature_algorithms: spec.signature_algorithms.to_vec(),
            extension_order: spec.extension_order.to_vec(),
            versions: spec.versions.to_vec(),
            certificate_compression: spec.certificate_compression.to_vec(),
            generated_key_share_groups: spec.generated_key_share_groups.to_vec(),
            alpn: spec.alpn.iter().map(|name| name.to_vec()).collect(),
            raw_extensions: spec
                .raw_extensions
                .iter()
                .map(|(typ, payload)| (*typ, payload.to_vec()))
                .collect(),
            grease: spec.grease,
            ech_grease: spec.ech_grease,
            session_ticket: spec.session_ticket,
            signed_certificate_timestamp: spec.signed_certificate_timestamp,
            psk_key_exchange_modes: spec.psk_key_exchange_modes,
            padding: spec.padding,
            trailing_grease_body: spec.trailing_grease_body.to_vec(),
        })
    }
}

/// Static description of one uTLS profile.
struct ProfileSpec {
    ciphers: &'static [u16],
    groups: &'static [NamedGroup],
    signature_algorithms: &'static [SignatureScheme],
    /// Extension order without GREASE and without the final padding.
    extension_order: &'static [u16],
    /// Supported versions without GREASE.
    versions: &'static [ProtocolVersion],
    certificate_compression: &'static [CertificateCompressionAlgorithm],
    generated_key_share_groups: &'static [NamedGroup],
    alpn: &'static [&'static [u8]],
    raw_extensions: &'static [(u16, &'static [u8])],
    grease: bool,
    ech_grease: bool,
    session_ticket: bool,
    signed_certificate_timestamp: bool,
    psk_key_exchange_modes: bool,
    padding: bool,
    /// Body of the final GREASE extension: Chrome sends one zero byte, the
    /// other profiles an empty extension.
    trailing_grease_body: &'static [u8],
}

/// Fully resolved hello parameters of one connection.
struct ResolvedProfile {
    ciphers: Vec<u16>,
    groups: Vec<NamedGroup>,
    signature_algorithms: Vec<SignatureScheme>,
    extension_order: Vec<u16>,
    versions: Vec<ProtocolVersion>,
    certificate_compression: Vec<CertificateCompressionAlgorithm>,
    generated_key_share_groups: Vec<NamedGroup>,
    alpn: Vec<Vec<u8>>,
    raw_extensions: Vec<(u16, Vec<u8>)>,
    grease: bool,
    ech_grease: bool,
    session_ticket: bool,
    signed_certificate_timestamp: bool,
    psk_key_exchange_modes: bool,
    padding: bool,
    trailing_grease_body: Vec<u8>,
}

const DEFAULT_ALPN: [&[u8]; 2] = [b"h2", b"http/1.1"];
const NO_ALPN: [&[u8]; 0] = [];
const NO_RAW_EXTENSIONS: [(u16, &[u8]); 0] = [];
const X25519_SHARE: [NamedGroup; 1] = [NamedGroup::X25519];
const X25519_P256_SHARES: [NamedGroup; 2] = [NamedGroup::X25519, NamedGroup::secp256r1];
const BROTLI: [CertificateCompressionAlgorithm; 1] = [CertificateCompressionAlgorithm::Brotli];
const ZLIB: [CertificateCompressionAlgorithm; 1] = [CertificateCompressionAlgorithm::Zlib];
const ZLIB_BROTLI: [CertificateCompressionAlgorithm; 2] = [
    CertificateCompressionAlgorithm::Zlib,
    CertificateCompressionAlgorithm::Brotli,
];
const NO_COMPRESSION: [CertificateCompressionAlgorithm; 0] = [];
const CHROME_RAW_EXTENSIONS: [(u16, &[u8]); 1] = [(0x44cd, &CHROME_APPLICATION_SETTINGS)];
const EDGE_RAW_EXTENSIONS: [(u16, &[u8]); 1] = [(0x4469, &CHROME_APPLICATION_SETTINGS)];
const THREE_SIXTY_RAW_EXTENSIONS: [(u16, &[u8]); 1] = [(0x7550, &[])];
const FIREFOX_RAW_EXTENSIONS: [(u16, &[u8]); 2] = [
    (0x0016, &FIREFOX_DELEGATED_CREDENTIALS),
    (0x001c, &FIREFOX_RECORD_SIZE_LIMIT),
];

const CHROME_SPEC: ProfileSpec = ProfileSpec {
    ciphers: &CHROME_CIPHER_SUITES,
    groups: &CHROME_SUPPORTED_GROUPS,
    signature_algorithms: &CHROME_SIGNATURE_ALGORITHMS,
    extension_order: &CHROME_EXTENSION_ORDER,
    versions: &VERSIONS_13_12,
    certificate_compression: &BROTLI,
    generated_key_share_groups: &X25519_SHARE,
    alpn: &DEFAULT_ALPN,
    raw_extensions: &CHROME_RAW_EXTENSIONS,
    grease: true,
    ech_grease: true,
    session_ticket: true,
    signed_certificate_timestamp: true,
    psk_key_exchange_modes: true,
    padding: false,
    trailing_grease_body: &[0],
};

const FIREFOX_SPEC: ProfileSpec = ProfileSpec {
    ciphers: &FIREFOX_CIPHER_SUITES,
    groups: &FIREFOX_SUPPORTED_GROUPS,
    signature_algorithms: &FIREFOX_SIGNATURE_ALGORITHMS,
    extension_order: &FIREFOX_EXTENSION_ORDER,
    versions: &VERSIONS_13_12,
    // uTLS offers zstd too; this build has no zstd decompressor.
    certificate_compression: &ZLIB_BROTLI,
    generated_key_share_groups: &X25519_P256_SHARES,
    alpn: &DEFAULT_ALPN,
    raw_extensions: &FIREFOX_RAW_EXTENSIONS,
    grease: false,
    ech_grease: true,
    session_ticket: false,
    signed_certificate_timestamp: true,
    psk_key_exchange_modes: false,
    padding: false,
    trailing_grease_body: &[],
};

const SAFARI_SPEC: ProfileSpec = ProfileSpec {
    ciphers: &SAFARI_CIPHER_SUITES,
    groups: &SAFARI_SUPPORTED_GROUPS,
    signature_algorithms: &SAFARI_SIGNATURE_ALGORITHMS,
    extension_order: &SAFARI_EXTENSION_ORDER,
    versions: &VERSIONS_13_12,
    certificate_compression: &ZLIB,
    generated_key_share_groups: &X25519_SHARE,
    alpn: &DEFAULT_ALPN,
    raw_extensions: &NO_RAW_EXTENSIONS,
    grease: true,
    ech_grease: false,
    session_ticket: false,
    signed_certificate_timestamp: true,
    psk_key_exchange_modes: true,
    padding: false,
    trailing_grease_body: &[],
};

const IOS_SPEC: ProfileSpec = ProfileSpec {
    ciphers: &IOS_CIPHER_SUITES,
    groups: &IOS_SUPPORTED_GROUPS,
    signature_algorithms: &IOS_SIGNATURE_ALGORITHMS,
    extension_order: &IOS_EXTENSION_ORDER,
    versions: &VERSIONS_13_TO_10,
    certificate_compression: &NO_COMPRESSION,
    generated_key_share_groups: &X25519_SHARE,
    alpn: &DEFAULT_ALPN,
    raw_extensions: &NO_RAW_EXTENSIONS,
    grease: true,
    ech_grease: false,
    session_ticket: false,
    signed_certificate_timestamp: true,
    psk_key_exchange_modes: true,
    padding: true,
    trailing_grease_body: &[],
};

/// Android 11 OkHttp is a TLS 1.2 hello (no TLS 1.3 suites,
/// supported_versions, key_share, psk modes or ALPN). REALITY authenticates
/// and encrypts over TLS 1.3, so the TLS 1.3 cipher suites are prepended, the
/// mandatory TLS 1.3 extensions are appended and the versions are TLS 1.3/1.2;
/// everything else is the uTLS profile. Xray itself fails such a fingerprint
/// with "does not support TLS 1.3".
const ANDROID_SPEC: ProfileSpec = ProfileSpec {
    ciphers: &ANDROID_CIPHER_SUITES,
    groups: &ANDROID_SUPPORTED_GROUPS,
    signature_algorithms: &ANDROID_SIGNATURE_ALGORITHMS,
    extension_order: &ANDROID_EXTENSION_ORDER,
    versions: &VERSIONS_13_12,
    certificate_compression: &NO_COMPRESSION,
    generated_key_share_groups: &X25519_SHARE,
    alpn: &NO_ALPN,
    raw_extensions: &NO_RAW_EXTENSIONS,
    grease: false,
    ech_grease: false,
    session_ticket: false,
    signed_certificate_timestamp: false,
    psk_key_exchange_modes: true,
    padding: false,
    trailing_grease_body: &[],
};

const EDGE_SPEC: ProfileSpec = ProfileSpec {
    ciphers: &EDGE_CIPHER_SUITES,
    groups: &EDGE_SUPPORTED_GROUPS,
    signature_algorithms: &CHROME_SIGNATURE_ALGORITHMS,
    extension_order: &EDGE_EXTENSION_ORDER,
    versions: &VERSIONS_13_12,
    certificate_compression: &BROTLI,
    generated_key_share_groups: &X25519_SHARE,
    alpn: &DEFAULT_ALPN,
    raw_extensions: &EDGE_RAW_EXTENSIONS,
    grease: true,
    ech_grease: false,
    session_ticket: true,
    signed_certificate_timestamp: true,
    psk_key_exchange_modes: true,
    padding: true,
    trailing_grease_body: &[],
};

const THREE_SIXTY_SPEC: ProfileSpec = ProfileSpec {
    ciphers: &THREE_SIXTY_CIPHER_SUITES,
    groups: &EDGE_SUPPORTED_GROUPS,
    signature_algorithms: &THREE_SIXTY_SIGNATURE_ALGORITHMS,
    extension_order: &THREE_SIXTY_EXTENSION_ORDER,
    versions: &VERSIONS_13_TO_10,
    certificate_compression: &BROTLI,
    generated_key_share_groups: &X25519_SHARE,
    alpn: &DEFAULT_ALPN,
    raw_extensions: &THREE_SIXTY_RAW_EXTENSIONS,
    grease: true,
    ech_grease: false,
    session_ticket: true,
    signed_certificate_timestamp: true,
    psk_key_exchange_modes: true,
    padding: true,
    trailing_grease_body: &[],
};

const QQ_SPEC: ProfileSpec = ProfileSpec {
    ciphers: &QQ_CIPHER_SUITES,
    groups: &EDGE_SUPPORTED_GROUPS,
    signature_algorithms: &CHROME_SIGNATURE_ALGORITHMS,
    extension_order: &QQ_EXTENSION_ORDER,
    versions: &VERSIONS_13_TO_10,
    certificate_compression: &BROTLI,
    generated_key_share_groups: &X25519_SHARE,
    alpn: &DEFAULT_ALPN,
    raw_extensions: &EDGE_RAW_EXTENSIONS,
    grease: true,
    ech_grease: false,
    session_ticket: true,
    signed_certificate_timestamp: true,
    psk_key_exchange_modes: true,
    padding: true,
    trailing_grease_body: &[],
};

/// A small xorshift PRNG for `randomized`, seeded from the OS.
struct HelloRng(u64);

impl HelloRng {
    fn new() -> Result<Self, RealityError> {
        let mut seed = [0u8; 8];
        getrandom::fill(&mut seed).map_err(|_| RealityError::Rng)?;
        Ok(Self(u64::from_le_bytes(seed) | 1))
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % bound as u64).expect("bounded by usize")
    }

    fn coin(&mut self) -> bool {
        self.next() & 1 == 1
    }

    fn shuffle<T>(&mut self, values: &mut [T]) {
        for index in (1..values.len()).rev() {
            values.swap(index, self.below(index + 1));
        }
    }
}

/// Approximates uTLS `HelloRandomizedALPN` (`generateRandomizedSpec` in
/// `u_parrots.go`): random TLS 1.2 cipher subset behind shuffled TLS 1.3
/// suites, random supported groups, random extension order and optional ALPN
/// and ALPS. TLS 1.3 is mandatory for REALITY, so the version range is always
/// TLS 1.3/1.2 and key_share/psk modes/supported_versions are always included.
fn randomized_profile() -> Result<ResolvedProfile, RealityError> {
    let mut rng = HelloRng::new()?;

    let mut tls13 = vec![0x1301u16, 0x1302, 0x1303];
    rng.shuffle(&mut tls13);
    let mut tls12 = vec![
        0xc02b, 0xc02f, 0xcca9, 0xc030, 0xc02c, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f,
        0x0035,
    ];
    rng.shuffle(&mut tls12);
    // uTLS removes further ciphers with a probability growing along the list;
    // a uniform coin is the approximation used here.
    tls12.retain(|_| !rng.coin());
    let mut ciphers = tls13;
    ciphers.extend(tls12);

    let mut groups = vec![NamedGroup::X25519];
    if rng.coin() {
        groups.push(NamedGroup::secp256r1);
    }
    groups.push(NamedGroup::secp384r1);
    if rng.coin() {
        groups.push(NamedGroup::secp521r1);
    }
    let mut generated_key_share_groups = vec![NamedGroup::X25519];
    if rng.coin() && groups.contains(&NamedGroup::secp256r1) {
        generated_key_share_groups.push(NamedGroup::secp256r1);
    }

    let with_alpn = rng.coin();
    let mut raw_extensions = Vec::new();
    if with_alpn && rng.coin() {
        raw_extensions.push((0x4469, CHROME_APPLICATION_SETTINGS.to_vec()));
    }

    // The extension set of the randomized spec; padding stays last.
    let mut extension_order = vec![
        0x0000u16, // server_name
        0x0017,    // extended_master_secret
        0xff01,    // renegotiation_info
        0x000a,    // supported_groups
        0x000b,    // ec_point_formats
        0x000d,    // signature_algorithms
        0x0033,    // key_share
        0x002d,    // psk_key_exchange_modes
        0x002b,    // supported_versions
    ];
    if with_alpn {
        extension_order.push(0x0010);
    }
    // rustls always emits status_request, so it always has an order slot.
    extension_order.push(0x0005);
    if rng.coin() {
        extension_order.push(0x0012); // SCT
    }
    if rng.coin() {
        extension_order.push(0x0023); // session_ticket
    }
    if !raw_extensions.is_empty() {
        extension_order.push(0x4469);
    }
    rng.shuffle(&mut extension_order);
    // Padding is emitted last, as uTLS's BoringPaddingStyle is.
    extension_order.push(0x0015);

    let mut signature_algorithms = vec![
        SignatureScheme::ECDSA_NISTP256_SHA256,
        SignatureScheme::RSA_PSS_SHA256,
        SignatureScheme::RSA_PKCS1_SHA256,
    ];
    if rng.coin() {
        signature_algorithms.push(SignatureScheme::ECDSA_NISTP384_SHA384);
    }
    if rng.coin() {
        signature_algorithms.push(SignatureScheme::RSA_PSS_SHA384);
    }
    if rng.coin() {
        signature_algorithms.push(SignatureScheme::RSA_PSS_SHA512);
    }
    signature_algorithms.push(SignatureScheme::RSA_PKCS1_SHA512);
    rng.shuffle(&mut signature_algorithms);

    Ok(ResolvedProfile {
        ciphers,
        groups,
        signature_algorithms,
        extension_order,
        versions: VERSIONS_13_12.to_vec(),
        certificate_compression: NO_COMPRESSION.to_vec(),
        generated_key_share_groups,
        alpn: if with_alpn {
            DEFAULT_ALPN.iter().map(|name| name.to_vec()).collect()
        } else {
            Vec::new()
        },
        raw_extensions,
        grease: false,
        ech_grease: false,
        session_ticket: false,
        signed_certificate_timestamp: false,
        psk_key_exchange_modes: true,
        padding: true,
        trailing_grease_body: Vec::new(),
    })
}

/// GREASE values of one ClientHello.
struct GreaseValues {
    cipher: u16,
    group: u16,
    version: u16,
    extension: u16,
    trailing_extension: u16,
}

impl fmt::Debug for RealityCustomizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityCustomizer")
            .field("params", &self.params)
            .finish_non_exhaustive()
    }
}

/// Draws all GREASE slot values of one hello with a single RNG fill.
///
/// Each slot is an independent uniform byte reduced modulo 16 (256 is a
/// multiple of 16, so the distribution is unchanged). The two GREASE
/// extension values must differ, as before.
fn random_grease_values() -> Result<GreaseValues, RealityError> {
    let mut bytes = [0u8; 4];
    getrandom::fill(&mut bytes).map_err(|_| RealityError::Rng)?;
    let pick = |byte: u8| GREASE_VALUES[usize::from(byte) % GREASE_VALUES.len()];
    let extension = pick(bytes[3]);
    let trailing_extension = GREASE_VALUES
        .iter()
        .copied()
        .find(|value| *value != extension)
        .ok_or(RealityError::Rng)?;
    Ok(GreaseValues {
        cipher: pick(bytes[0]),
        group: pick(bytes[1]),
        version: pick(bytes[2]),
        extension,
        trailing_extension,
    })
}

/// BoringSSL-style GREASE ECH payload (uTLS `BoringGREASEECH`): outer
/// ClientHello type, a randomly chosen HPKE suite, a random config id, a
/// 32-byte X25519 encapsulated key and a random payload with the AEAD tag.
fn ech_grease_payload() -> Result<Vec<u8>, RealityError> {
    // Candidate pre-encryption payload lengths from uTLS (`BoringGREASEECH`).
    const CANDIDATE_PAYLOAD_LENS: [usize; 4] = [128, 160, 192, 224];
    // (KDF id, AEAD id): HKDF-SHA256/384, AES-128/256-GCM, ChaCha20-Poly1305.
    const CANDIDATE_SUITES: [(u16, u16); 6] = [
        (0x0001, 0x0001),
        (0x0001, 0x0002),
        (0x0001, 0x0003),
        (0x0002, 0x0002),
        (0x0002, 0x0003),
        (0x0003, 0x0003),
    ];
    let mut choice = [0u8; 2];
    getrandom::fill(&mut choice).map_err(|_| RealityError::Rng)?;
    let (kdf, aead) = CANDIDATE_SUITES[usize::from(choice[0]) % CANDIDATE_SUITES.len()];
    // AEAD tag is 16 bytes for all GCM/ChaCha20-Poly1305 suites.
    let payload_len =
        CANDIDATE_PAYLOAD_LENS[usize::from(choice[1]) % CANDIDATE_PAYLOAD_LENS.len()] + 16;
    let mut random = vec![0u8; 1 + 32 + payload_len];
    getrandom::fill(&mut random).map_err(|_| RealityError::Rng)?;
    let mut payload = Vec::with_capacity(1 + 4 + 1 + 2 + 32 + 2 + payload_len);
    payload.push(0); // outer ClientHello
    payload.extend_from_slice(&kdf.to_be_bytes());
    payload.extend_from_slice(&aead.to_be_bytes());
    payload.push(random[0]); // config id
    payload.extend_from_slice(&32u16.to_be_bytes());
    payload.extend_from_slice(&random[1..33]); // encapsulated key
    payload.extend_from_slice(&(payload_len as u16).to_be_bytes());
    payload.extend_from_slice(&random[33..]); // payload incl. AEAD tag
    Ok(payload)
}

/// Encodes a `signature_algorithms` extension body: the u16 list length
/// followed by the schemes.
fn signature_algorithms_payload(schemes: &[SignatureScheme]) -> Result<Vec<u8>, RustlsError> {
    let byte_len = u16::try_from(schemes.len() * 2)
        .map_err(|_| RustlsError::General("REALITY: signature algorithm list too long".into()))?;
    let mut payload = Vec::with_capacity(2 + schemes.len() * 2);
    payload.extend_from_slice(&byte_len.to_be_bytes());
    for scheme in schemes {
        payload.extend_from_slice(&u16::from(*scheme).to_be_bytes());
    }
    Ok(payload)
}

fn hybrid_placeholder(ephemeral_private_key: &[u8; 32]) -> Result<Vec<u8>, RealityError> {
    // The X25519 component inside X25519MLKEM768 cannot be fixed in
    // shaped-rustls 0.23.4600 (`ptr::eq` on trait objects, see
    // docs/design/reality-poc.md §5), so the ML-KEM component is random.
    // The X25519 component is our real key share: servers that authenticate
    // against the hybrid X25519 part (instead of the plain X25519 share) then
    // derive the same secret we did. The ML-KEM part stays unusable, so a
    // server that negotiates X25519MLKEM768 for TLS cannot finish the
    // handshake; callers fall back to a hello without the hybrid share.
    let mut share = vec![0u8; HYBRID_KEY_SHARE_LEN];
    getrandom::fill(&mut share).map_err(|_| RealityError::Rng)?;
    let private =
        agreement::PrivateKey::from_private_key(&agreement::X25519, ephemeral_private_key)
            .map_err(|_| RealityError::Rng)?;
    let public = private
        .compute_public_key()
        .map_err(|_| RealityError::Rng)?;
    share[HYBRID_KEY_SHARE_LEN - 32..].copy_from_slice(public.as_ref());
    Ok(share)
}

fn tls_err(err: RealityError) -> RustlsError {
    RustlsError::General(format!("REALITY: {err}"))
}

/// Precomputed, connection-independent pieces of a shaped ClientHello.
///
/// Everything here depends only on the resolved fingerprint profile and on
/// whether the hybrid key share is offered — never on the per-connection
/// secrets: the hello random, the sealed session id, the fixed X25519 share,
/// the hybrid placeholder, the GREASE values and the GREASE ECH payload are
/// still produced fresh for every connection in
/// [`RealityCustomizer::build_client_hello_plan`]. The endpoint public key,
/// short id, ML-DSA key and clock live in the finalizer/verifier, not in the
/// template, so a template stays valid when only they change; a settings
/// change that alters the server name, the fingerprint or the hybrid mode
/// simply selects (or builds) a different template.
struct HelloTemplate {
    cipher_suites: ClientHelloAdvertisedCipherSuites,
    /// Advertised supported versions without GREASE (inserted per connection).
    base_versions: Vec<ProtocolVersion>,
    /// Advertised supported groups without GREASE and without the hybrid
    /// group (inserted per connection).
    base_supported_groups: Vec<NamedGroup>,
    signature_algorithms: ClientHelloSignatureAlgorithms,
    /// `ec_point_formats`, plus the exact `signature_algorithms` body for
    /// profiles whose list is not Chrome's. The GREASE ECH body is random
    /// per connection and is inserted after the first entry, as before.
    exact_extensions: Vec<ClientHelloExactExtension>,
    raw_extensions: Vec<ClientHelloRawExtension>,
    extension_order: ClientHelloExtensionOrder,
    key_share_plan: ClientHelloKeySharePlan,
    certificate_compression: Option<ClientHelloCertificateCompressionAlgorithms>,
    alpn_protocols: ClientHelloAlpnProtocols,
    forced_extensions: ClientHelloForcedExtensions,
    disabled_extensions: Option<ClientHelloExtensionPlan>,
    padding: bool,
    grease: bool,
    ech_grease: bool,
    /// Position of the trailing GREASE extension in the extension order.
    trailing_grease_position: usize,
    trailing_grease_body: Vec<u8>,
}

impl HelloTemplate {
    fn build(profile: &ResolvedProfile, include_mlkem_share: bool) -> Result<Self, RustlsError> {
        let cipher_suites = ClientHelloAdvertisedCipherSuites::try_from(
            profile
                .ciphers
                .iter()
                .map(|suite| CipherSuite::from(*suite))
                .collect::<Vec<_>>(),
        )?;

        // A group is advertised only if this hello can complete a key
        // exchange with it. The first hello keeps the full uTLS list: its
        // key shares come first (hybrid, then X25519), so a server that
        // supports one of them picks it before any shareless group. The
        // X25519-only fallback narrows the list to the groups it really
        // shares: a server preferring a shareless group would otherwise
        // answer with a HelloRetryRequest, which shaped-rustls refuses while
        // a fixed X25519 share is set ("fixed X25519 key share cannot be
        // retried with a different X25519 group") and the fallback could
        // never connect.
        let generated_groups = &profile.generated_key_share_groups;
        // The hybrid key share is still sent (Xray's REALITY auth requires
        // X25519MLKEM768 before plain X25519 to authenticate the session id),
        // but the group itself is not advertised: the pinned shaped-rustls
        // cannot put our fixed X25519 key inside a generated hybrid share
        // (`ptr::eq` on trait objects, see docs/design/reality-poc.md §5), so a
        // server that selects X25519MLKEM768 for TLS would reject our
        // placeholder ML-KEM key. Without the group in supported_groups the
        // server selects plain X25519, whose share is real.
        let base_supported_groups: Vec<NamedGroup> = profile
            .groups
            .iter()
            .copied()
            .filter(|group| *group != NamedGroup::X25519MLKEM768)
            .filter(|group| include_mlkem_share || generated_groups.contains(group))
            .collect();

        let mut exact_extensions = vec![
            // ec_point_formats: uncompressed only.
            ClientHelloExactExtension::new(0x000b, vec![0x01, 0x00])?,
        ];
        // rustls validates the structured signature_algorithms list against
        // the crypto provider, and the Firefox/Safari/iOS/Android/360 lists
        // carry legacy SHA1 schemes aws-lc-rs cannot verify. The structured
        // list therefore stays the Chrome one (valid) and the exact extension
        // carries the profile bytes; the offered list does not drive
        // verification.
        let structured_signature_algorithms =
            if profile.signature_algorithms == CHROME_SIGNATURE_ALGORITHMS {
                profile.signature_algorithms.clone()
            } else {
                exact_extensions.push(ClientHelloExactExtension::new(
                    0x000d,
                    signature_algorithms_payload(&profile.signature_algorithms)?,
                )?);
                CHROME_SIGNATURE_ALGORITHMS.to_vec()
            };

        // Extensions rustls does not know are added as raw bytes.
        let raw_extensions: Vec<ClientHelloRawExtension> = profile
            .raw_extensions
            .iter()
            .map(|(typ, payload)| ClientHelloRawExtension::new(*typ, payload.clone()))
            .collect::<Result<_, _>>()?;

        let mut forced_extensions =
            ClientHelloForcedExtensions::new().with_renegotiation_info_empty();
        if profile.signed_certificate_timestamp {
            forced_extensions = forced_extensions.with_signed_certificate_timestamp_empty();
        }
        if profile.session_ticket {
            forced_extensions = forced_extensions.with_session_ticket_request();
        }

        let mut disabled: Vec<u16> = Vec::new();
        if !profile.psk_key_exchange_modes {
            // Firefox and Android send no psk_key_exchange_modes; rustls
            // emits it for every TLS 1.3 hello, so it is disabled explicitly.
            disabled.push(0x002d);
        }
        if profile.certificate_compression.is_empty() {
            // rustls offers the configured compressors by default; a profile
            // without the extension must not advertise any.
            disabled.push(0x001b);
        }
        let disabled_extensions = if disabled.is_empty() {
            None
        } else {
            Some(ClientHelloExtensionPlan::try_from(disabled)?)
        };

        let trailing_grease_position = profile
            .extension_order
            .iter()
            .position(|extension| *extension == 0x0015)
            .unwrap_or(profile.extension_order.len());

        Ok(Self {
            cipher_suites,
            base_versions: profile.versions.clone(),
            base_supported_groups,
            signature_algorithms: ClientHelloSignatureAlgorithms::try_from(
                structured_signature_algorithms,
            )?,
            exact_extensions,
            raw_extensions,
            extension_order: ClientHelloExtensionOrder::try_from(profile.extension_order.clone())?,
            key_share_plan: ClientHelloKeySharePlan::try_from(
                profile.generated_key_share_groups.clone(),
            )?,
            certificate_compression: if profile.certificate_compression.is_empty() {
                None
            } else {
                Some(ClientHelloCertificateCompressionAlgorithms::try_from(
                    profile.certificate_compression.clone(),
                )?)
            },
            alpn_protocols: ClientHelloAlpnProtocols::try_from(profile.alpn.clone())?,
            forced_extensions,
            disabled_extensions,
            padding: profile.padding,
            grease: profile.grease,
            ech_grease: profile.ech_grease,
            trailing_grease_position,
            trailing_grease_body: profile.trailing_grease_body.clone(),
        })
    }
}

/// One cached template: built once per (server name, concrete fingerprint,
/// hybrid mode) and shared by every later connection to that endpoint.
#[derive(PartialEq, Eq)]
struct HelloTemplateKey {
    server_name: String,
    profile: FingerprintProfile,
    include_mlkem_share: bool,
}

/// Bound on the template cache: one endpoint+fingerprint is typical, a few
/// endpoints in parallel stay cached, anything older is rebuilt on demand.
const HELLO_TEMPLATE_CACHE_MAX: usize = 8;

struct HelloTemplateCache {
    /// Oldest first; a hit moves its entry to the back (most recently used).
    entries: Vec<(HelloTemplateKey, Arc<HelloTemplate>)>,
    /// Templates built since process start (tests observe reuse through it).
    builds: u64,
}

fn hello_template_cache() -> &'static Mutex<HelloTemplateCache> {
    static CACHE: OnceLock<Mutex<HelloTemplateCache>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(HelloTemplateCache {
            entries: Vec::new(),
            builds: 0,
        })
    })
}

impl HelloTemplateCache {
    /// Returns the cached template for `key`, building and caching it on a
    /// miss. The build runs under the caller's lock: a miss is rare (once
    /// per endpoint+fingerprint) and the static build does not draw RNG.
    fn get_or_build(
        &mut self,
        server_name: &str,
        profile: FingerprintProfile,
        include_mlkem_share: bool,
        build: impl FnOnce() -> Result<Arc<HelloTemplate>, RustlsError>,
    ) -> Result<Arc<HelloTemplate>, RustlsError> {
        if let Some(position) = self.entries.iter().position(|(cached, _)| {
            cached.server_name == server_name
                && cached.profile == profile
                && cached.include_mlkem_share == include_mlkem_share
        }) {
            let (key, template) = self.entries.remove(position);
            self.entries.push((key, Arc::clone(&template)));
            return Ok(template);
        }
        self.builds += 1;
        let template = build()?;
        if self.entries.len() >= HELLO_TEMPLATE_CACHE_MAX {
            self.entries.remove(0);
        }
        self.entries.push((
            HelloTemplateKey {
                server_name: server_name.to_owned(),
                profile,
                include_mlkem_share,
            },
            Arc::clone(&template),
        ));
        Ok(template)
    }

    fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Returns the process-wide cached template for this endpoint shape.
fn cached_hello_template(
    server_name: &str,
    profile: FingerprintProfile,
    include_mlkem_share: bool,
    build: impl FnOnce() -> Result<Arc<HelloTemplate>, RustlsError>,
) -> Result<Arc<HelloTemplate>, RustlsError> {
    hello_template_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get_or_build(server_name, profile, include_mlkem_share, build)
}

/// Drops every cached template. Called when the transport settings change so
/// the next connection rebuilds its hello shape from the new settings
/// (new outbound instances also select templates by their new key).
pub fn clear_hello_template_cache() {
    let mut guard = hello_template_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.clear();
}

impl ClientHelloCustomizer for RealityCustomizer {
    fn build_client_hello_plan(
        &self,
        _context: shaped_rustls::client::ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, RustlsError> {
        // A 32-byte legacy session id is the REALITY auth carrier; it must be
        // zero here and is sealed by the finalizer.
        let session_id = ClientHelloSessionId::try_from(vec![0u8; SESSION_ID_LEN])?;
        let finalizer = Arc::new(RealityFinalizer {
            params: Arc::clone(&self.params),
            hello_random: self.secrets.hello_random,
            ephemeral_private_key: self.secrets.ephemeral_private_key,
            auth_key: self.auth_key.clone(),
            transcript: self.transcript.clone(),
        });

        let template = self.hello_template()?;

        // uTLS/BoringSSL draw each GREASE slot independently; only the two
        // GREASE extensions are guaranteed to differ. The supported-group
        // and key-share values share one seed, as Chrome and Safari do.
        // Profiles without GREASE (Firefox, Android, randomized) send none.
        let grease = if template.grease {
            Some(random_grease_values().map_err(tls_err)?)
        } else {
            None
        };

        let mut advertised_supported_versions =
            Vec::with_capacity(template.base_versions.len() + usize::from(grease.is_some()));
        if let Some(grease) = &grease {
            advertised_supported_versions.push(ProtocolVersion::from(grease.version));
        }
        advertised_supported_versions.extend_from_slice(&template.base_versions);
        let mut advertised_supported_groups = Vec::with_capacity(
            template.base_supported_groups.len() + usize::from(grease.is_some()),
        );
        if let Some(grease) = &grease {
            advertised_supported_groups.push(NamedGroup::from(grease.group));
        }
        advertised_supported_groups.extend_from_slice(&template.base_supported_groups);

        // The GREASE ECH body is fresh randomness per connection; it sits
        // after ec_point_formats, exactly where the uncached builder put it.
        // Built at its final size: the ECH grease body sits after
        // ec_point_formats, exactly where the uncached builder put it.
        let mut exact_extensions =
            Vec::with_capacity(template.exact_extensions.len() + usize::from(template.ech_grease));
        if template.ech_grease {
            exact_extensions.extend(template.exact_extensions[..1].iter().cloned());
            exact_extensions.push(ClientHelloExactExtension::new(
                0xfe0d,
                ech_grease_payload().map_err(tls_err)?,
            )?);
            exact_extensions.extend(template.exact_extensions[1..].iter().cloned());
        } else {
            exact_extensions.extend(template.exact_extensions.iter().cloned());
        }

        let mut plan = ClientHelloPlan::new()
            .with_random(self.secrets.hello_random)
            .with_session_id(session_id)
            .with_fixed_x25519(FixedX25519KeyShare::new(self.secrets.ephemeral_private_key))
            .with_finalizer(finalizer)
            .with_advertised_cipher_suites(template.cipher_suites.clone())
            .with_advertised_supported_versions(ClientHelloAdvertisedSupportedVersions::try_from(
                advertised_supported_versions,
            )?)
            .with_advertised_supported_groups(ClientHelloAdvertisedSupportedGroups::try_from(
                advertised_supported_groups,
            )?)
            .with_signature_algorithms(template.signature_algorithms.clone())
            .with_alpn_protocols(template.alpn_protocols.clone())
            .with_forced_extensions(template.forced_extensions.clone())
            .with_exact_extensions(ClientHelloExactExtensions::try_from(exact_extensions)?)
            .with_extension_order(template.extension_order.clone())
            .with_key_share_plan(template.key_share_plan.clone());
        if let Some(certificate_compression) = &template.certificate_compression {
            plan = plan.with_certificate_compression_algorithms(certificate_compression.clone());
        }
        if !template.raw_extensions.is_empty() {
            plan = plan.with_raw_extensions(ClientHelloRawExtensions::try_from(
                template.raw_extensions.clone(),
            )?);
        }
        if let Some(disabled_extensions) = &template.disabled_extensions {
            plan = plan.with_extensions(disabled_extensions.clone());
        }
        if template.padding {
            plan = plan.with_padding(
                shaped_rustls::client::ClientHelloPaddingPlan::boringssl(0)
                    .map_err(|err| RustlsError::General(format!("REALITY: padding: {err}")))?,
            );
        }
        if let Some(grease) = &grease {
            plan = plan.with_grease(
                ClientHelloGreasePlan::new(grease.cipher)?
                    .with_cipher_suite_position(0)
                    .with_extension(ClientHelloGreaseExtension::new(
                        grease.extension,
                        0,
                        Vec::new(),
                    )?)?
                    .with_extension(ClientHelloGreaseExtension::new(
                        grease.trailing_extension,
                        template.trailing_grease_position,
                        // uTLS: Chrome's second GREASE extension carries one
                        // zero byte, the other profiles' are empty.
                        template.trailing_grease_body.clone(),
                    )?)?,
            );
        }
        // GREASE share first (when the profile uses GREASE), then the hybrid
        // placeholder, then the fixed X25519 share (and Firefox's P-256
        // share) rustls generates.
        let mut raw_key_shares = Vec::new();
        if let Some(grease) = &grease {
            raw_key_shares.push(ClientHelloRawKeyShare::new_at(
                0,
                NamedGroup::from(grease.group),
                vec![0],
            )?);
        }
        if self.include_mlkem_share {
            raw_key_shares.push(ClientHelloRawKeyShare::new_at(
                raw_key_shares.len(),
                NamedGroup::X25519MLKEM768,
                hybrid_placeholder(&self.secrets.ephemeral_private_key).map_err(tls_err)?,
            )?);
        }
        if !raw_key_shares.is_empty() {
            plan = plan.with_raw_key_shares(ClientHelloRawKeyShares::try_from(raw_key_shares)?);
        }
        Ok(Some(plan))
    }
}

struct RealityFinalizer {
    params: Arc<RealityParams>,
    hello_random: [u8; 32],
    ephemeral_private_key: [u8; 32],
    auth_key: RealityAuthKey,
    transcript: Option<HandshakeTranscript>,
}

impl Drop for RealityFinalizer {
    fn drop(&mut self) {
        self.hello_random.zeroize();
        self.ephemeral_private_key.zeroize();
    }
}

impl fmt::Debug for RealityFinalizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RealityFinalizer")
    }
}

impl FinalizesClientHello for RealityFinalizer {
    fn finalize_client_hello(&self, bytes: &mut Vec<u8>) -> Result<(), RustlsError> {
        let end = SESSION_ID_OFFSET + SESSION_ID_LEN;
        if bytes.len() < end || bytes[SESSION_ID_OFFSET - 1] != SESSION_ID_LEN as u8 {
            return Err(RustlsError::General(
                RealityError::BadClientHello.to_string(),
            ));
        }
        // AAD is the ClientHello with a zeroed session id.
        bytes[SESSION_ID_OFFSET..end].fill(0);
        let private = agreement::PrivateKey::from_private_key(
            &agreement::X25519,
            &self.ephemeral_private_key,
        )
        .map_err(|_| RustlsError::General(RealityError::ZeroSharedSecret.to_string()))?;
        let peer =
            agreement::UnparsedPublicKey::new(&agreement::X25519, self.params.server_public_key);
        let shared = agreement::agree(&private, peer, RealityError::ZeroSharedSecret, |secret| {
            let mut out = Zeroizing::new([0u8; 32]);
            out.copy_from_slice(secret);
            Ok(out)
        })
        .map_err(|err| RustlsError::General(format!("REALITY: {err}")))?;
        let auth_key = Zeroizing::new(
            derive_auth_key(&shared, &self.hello_random)
                .map_err(|err| RustlsError::General(format!("REALITY: {err}")))?,
        );
        let session_id = seal_session_id(
            &auth_key,
            &self.hello_random,
            self.params.client_version,
            self.params.unix_time,
            &self.params.short_id,
            bytes,
        )
        .map_err(|err| RustlsError::General(format!("REALITY: {err}")))?;
        bytes[SESSION_ID_OFFSET..end].copy_from_slice(&session_id);
        self.auth_key.set(*auth_key);
        // The ML-DSA-65 check hashes the ClientHello as sent (sealed session
        // id), like Xray's `hello.Raw`.
        if let Some(transcript) = &self.transcript {
            transcript.set_client_hello(bytes);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use shaped_rustls::client::danger::{
        HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
    };
    use shaped_rustls::crypto::CryptoProvider;
    use shaped_rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use shaped_rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};
    use tokio::io::AsyncWriteExt as _;
    use x25519_dalek::{PublicKey, StaticSecret};

    use super::*;

    /// The Chrome 133 extension set as declared by uTLS `u_parrots.go`
    /// (`HelloChrome_133`), without the two GREASE extensions.
    const UTLS_CHROME133_EXTENSIONS: [u16; 16] = [
        0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005, 0x000d, 0x0012, 0x0033,
        0x002d, 0x002b, 0x001b, 0x44cd, 0xfe0d,
    ];

    const UTLS_CHROME133_GROUPS: [u16; 4] = [0x11ec, 0x001d, 0x0017, 0x0018];

    #[derive(Debug)]
    struct AcceptAny {
        provider: Arc<CryptoProvider>,
    }

    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, shaped_rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, shaped_rustls::Error> {
            shaped_rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, shaped_rustls::Error> {
            shaped_rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.provider
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    /// Parsed fields of an emitted ClientHello.
    #[derive(Debug)]
    struct ParsedHello {
        ciphers: Vec<u16>,
        extensions: Vec<(u16, Vec<u8>)>,
        groups: Vec<u16>,
        point_formats: Vec<u8>,
        alpn: Vec<Vec<u8>>,
        versions: Vec<u16>,
        key_shares: Vec<(u16, Vec<u8>)>,
        signature_algorithms: Vec<u16>,
        session_id: Vec<u8>,
        random: [u8; 32],
    }

    fn client_config(
        secrets: RealitySecrets,
        auth_key: RealityAuthKey,
        include_mlkem: bool,
        fingerprint: FingerprintProfile,
    ) -> ClientConfig {
        let provider = Arc::new(shaped_rustls::crypto::aws_lc_rs::default_provider());
        let params = RealityParams {
            server_name: "decoy.example".into(),
            server_public_key: [9; 32],
            short_id: vec![0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
            client_version: [26, 10, 31],
            unix_time: 1_796_980_955,
        };
        let customizer = RealityCustomizer::new(
            params,
            secrets,
            auth_key,
            include_mlkem,
            fingerprint,
            Some(HandshakeTranscript::new()),
        );
        let mut config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&shaped_rustls::version::TLS13])
            .expect("TLS 1.3")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny { provider }))
            .with_no_client_auth();
        config.resumption = shaped_rustls::client::Resumption::disabled();
        config.client_hello_customizer = Some(Arc::new(customizer));
        config
    }

    fn build_hello(secrets: RealitySecrets) -> (ParsedHello, Vec<u8>, RealityAuthKey) {
        build_hello_with(secrets, FingerprintProfile::Chrome)
    }

    fn build_hello_with(
        secrets: RealitySecrets,
        fingerprint: FingerprintProfile,
    ) -> (ParsedHello, Vec<u8>, RealityAuthKey) {
        let auth_key = RealityAuthKey::new();
        let config = client_config(secrets, auth_key.clone(), true, fingerprint);
        let mut conn = ClientConnection::new(
            Arc::new(config),
            ServerName::try_from("decoy.example").expect("server name"),
        )
        .expect("client connection");
        let mut bytes = Vec::new();
        while conn.wants_write() {
            conn.write_tls(&mut bytes).expect("write ClientHello");
        }
        let parsed = parse_hello(&bytes);
        (parsed, bytes, auth_key)
    }

    fn fixed_secrets() -> RealitySecrets {
        let mut hello_random = [0u8; 32];
        for (i, byte) in hello_random.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(7).wrapping_add(1);
        }
        RealitySecrets {
            hello_random,
            ephemeral_private_key: [0x22; 32],
        }
    }

    /// The hybrid share's X25519 component is our real key share: it must be
    /// the public key of the same ephemeral secret (cross-checked with the
    /// pure-Rust backend the finalizer used before).
    #[test]
    fn hybrid_placeholder_x25519_part_matches_dalek() {
        let secret = fixed_secrets().ephemeral_private_key;
        let share = hybrid_placeholder(&secret).expect("placeholder");
        let expected = PublicKey::from(&StaticSecret::from(secret));
        assert_eq!(&share[HYBRID_KEY_SHARE_LEN - 32..], expected.as_bytes());
    }

    fn parse_hello(record_bytes: &[u8]) -> ParsedHello {
        // Reassemble handshake bytes from TLS records.
        let mut handshake = Vec::new();
        let mut offset = 0;
        while offset + 5 <= record_bytes.len() {
            let length = u16::from_be_bytes([record_bytes[offset + 3], record_bytes[offset + 4]]);
            let body = &record_bytes[offset + 5..offset + 5 + usize::from(length)];
            if record_bytes[offset] == 22 {
                handshake.extend_from_slice(body);
            }
            offset += 5 + usize::from(length);
        }
        assert_eq!(handshake[0], 1, "not a ClientHello");
        let hello_len = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
        let hello = &handshake[4..4 + hello_len];

        let mut pos = 2; // legacy_version
        let mut random = [0u8; 32];
        random.copy_from_slice(&hello[pos..pos + 32]);
        pos += 32;
        let session_id_len = usize::from(hello[pos]);
        pos += 1;
        let session_id = hello[pos..pos + session_id_len].to_vec();
        pos += session_id_len;
        let ciphers_len = u16::from_be_bytes([hello[pos], hello[pos + 1]]) as usize;
        pos += 2;
        let ciphers = hello[pos..pos + ciphers_len]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_be_bytes(*pair))
            .collect();
        pos += ciphers_len;
        let compression_len = usize::from(hello[pos]);
        pos += 1 + compression_len;
        let extensions_len = u16::from_be_bytes([hello[pos], hello[pos + 1]]) as usize;
        pos += 2;
        let extensions_end = pos + extensions_len;
        let mut extensions = Vec::new();
        while pos < extensions_end {
            let typ = u16::from_be_bytes([hello[pos], hello[pos + 1]]);
            let len = u16::from_be_bytes([hello[pos + 2], hello[pos + 3]]) as usize;
            extensions.push((typ, hello[pos + 4..pos + 4 + len].to_vec()));
            pos += 4 + len;
        }

        let find = |typ: u16| -> Option<Vec<u8>> {
            extensions
                .iter()
                .find(|(candidate, _)| *candidate == typ)
                .map(|(_, payload)| payload.clone())
        };
        let groups = find(0x000a)
            .map(|payload| {
                payload[2..]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| u16::from_be_bytes(*pair))
                    .collect()
            })
            .unwrap_or_default();
        let point_formats = find(0x000b)
            .map(|payload| payload[1..].to_vec())
            .unwrap_or_default();
        let alpn = find(0x0010)
            .map(|payload| {
                let mut protocols = Vec::new();
                let mut inner = 2;
                while inner < payload.len() {
                    let len = usize::from(payload[inner]);
                    protocols.push(payload[inner + 1..inner + 1 + len].to_vec());
                    inner += 1 + len;
                }
                protocols
            })
            .unwrap_or_default();
        let versions = find(0x002b)
            .map(|payload| {
                payload[1..]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| u16::from_be_bytes(*pair))
                    .collect()
            })
            .unwrap_or_default();
        let key_shares = find(0x0033)
            .map(|payload| {
                let mut shares = Vec::new();
                let mut inner = 2;
                while inner < payload.len() {
                    let group = u16::from_be_bytes([payload[inner], payload[inner + 1]]);
                    let len = u16::from_be_bytes([payload[inner + 2], payload[inner + 3]]) as usize;
                    shares.push((group, payload[inner + 4..inner + 4 + len].to_vec()));
                    inner += 4 + len;
                }
                shares
            })
            .unwrap_or_default();
        let signature_algorithms = find(0x000d)
            .map(|payload| {
                payload[2..]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| u16::from_be_bytes(*pair))
                    .collect()
            })
            .unwrap_or_default();

        ParsedHello {
            ciphers,
            extensions,
            groups,
            point_formats,
            alpn,
            versions,
            key_shares,
            signature_algorithms,
            session_id,
            random,
        }
    }

    fn is_grease(value: u16) -> bool {
        let [high, low] = value.to_be_bytes();
        high == low && high & 0x0f == 0x0a
    }

    /// Extension types in emission order, GREASE removed.
    fn extension_order(hello: &ParsedHello) -> Vec<u16> {
        hello
            .extensions
            .iter()
            .map(|(typ, _)| *typ)
            .filter(|typ| !is_grease(*typ))
            .collect()
    }

    fn ja3_string(hello: &ParsedHello) -> String {
        let join = |values: Vec<u16>| {
            values
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join("-")
        };
        format!(
            "771,{},{},{},{}",
            join(
                hello
                    .ciphers
                    .iter()
                    .copied()
                    .filter(|value| !is_grease(*value))
                    .collect()
            ),
            join(
                hello
                    .extensions
                    .iter()
                    .map(|(typ, _)| *typ)
                    .filter(|value| !is_grease(*value))
                    .collect()
            ),
            join(
                hello
                    .groups
                    .iter()
                    .copied()
                    .filter(|value| !is_grease(*value))
                    .collect()
            ),
            hello
                .point_formats
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join("-")
        )
    }

    fn sha256_hex12(text: &str) -> String {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(text.as_bytes());
        digest[..6]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn ja4(hello: &ParsedHello) -> String {
        let mut ciphers: Vec<u16> = hello
            .ciphers
            .iter()
            .copied()
            .filter(|value| !is_grease(*value))
            .collect();
        ciphers.sort_unstable();
        // JA4_c: sorted extensions without GREASE, SNI and ALPN, then the
        // signature algorithms in ClientHello order.
        let mut extensions: Vec<u16> = hello
            .extensions
            .iter()
            .map(|(typ, _)| *typ)
            .filter(|value| !is_grease(*value) && *value != 0x0000 && *value != 0x0010)
            .collect();
        extensions.sort_unstable();
        let cipher_text = ciphers
            .iter()
            .map(|value| format!("{value:04x}"))
            .collect::<Vec<_>>()
            .join(",");
        let mut extension_text = extensions
            .iter()
            .map(|value| format!("{value:04x}"))
            .collect::<Vec<_>>()
            .join(",");
        extension_text.push('_');
        extension_text.push_str(
            &hello
                .signature_algorithms
                .iter()
                .map(|value| format!("{value:04x}"))
                .collect::<Vec<_>>()
                .join(","),
        );
        let version = if hello.versions.contains(&0x0304) {
            "13"
        } else {
            "12"
        };
        let alpn = hello
            .alpn
            .first()
            .map(|protocol| {
                format!(
                    "{}{}",
                    protocol[0] as char,
                    protocol[protocol.len() - 1] as char
                )
            })
            .unwrap_or_else(|| "00".into());
        let extension_count = hello
            .extensions
            .iter()
            .filter(|(typ, _)| !is_grease(*typ))
            .count();
        format!(
            "t{version}d{:02}{:02}{alpn}_{}_{}",
            ciphers.len(),
            extension_count,
            sha256_hex12(&cipher_text),
            sha256_hex12(&extension_text)
        )
    }

    fn md5_hex(bytes: &[u8]) -> String {
        use md5::{Digest, Md5};
        let digest = Md5::digest(bytes);
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn chrome_profile_ja3_matches_utls() {
        let (hello, _, _) = build_hello(fixed_secrets());
        // Computed from the uTLS Chrome 133 profile (HelloChrome_Auto in the
        // uTLS pinned by Xray 26.10.31) with an independent Python script:
        // 771,4865-...-53,0-23-65281-...-17613-65037,4588-29-23-24,0
        assert_eq!(
            md5_hex(ja3_string(&hello).as_bytes()),
            "ccc7f777f177293b641bd872f08a0065"
        );
    }

    #[test]
    fn chrome_profile_ja4_matches_utls() {
        let (hello, _, _) = build_hello(fixed_secrets());
        // FoxIO JA4: t13d1516h2_8daaf6152771_d8a2da3f94cd, computed
        // independently from the uTLS Chrome 133 profile. The cipher hash
        // matches the published Chrome JA4 prefix.
        assert_eq!(ja4(&hello), "t13d1516h2_8daaf6152771_d8a2da3f94cd");
    }

    #[test]
    fn chrome_profile_extension_set_matches_utls() {
        let (hello, _, _) = build_hello(fixed_secrets());
        let mut emitted: Vec<u16> = hello
            .extensions
            .iter()
            .map(|(typ, _)| *typ)
            .filter(|typ| !is_grease(*typ))
            .collect();
        emitted.sort_unstable();
        let mut expected = UTLS_CHROME133_EXTENSIONS.to_vec();
        expected.sort_unstable();
        assert_eq!(emitted, expected, "extension set differs from uTLS");
        // Two GREASE extensions: the first with an empty body, the last with
        // a single zero byte, as Chrome sends them.
        let grease: Vec<(usize, &Vec<u8>)> = hello
            .extensions
            .iter()
            .enumerate()
            .filter(|(_, (typ, _))| is_grease(*typ))
            .map(|(index, (_, payload))| (index, payload))
            .collect();
        assert_eq!(
            grease.len(),
            2,
            "Chrome sends exactly two GREASE extensions"
        );
        assert_eq!(grease[0].0, 0, "leading GREASE extension");
        assert_eq!(grease[1].0, hello.extensions.len() - 1, "trailing GREASE");
        assert!(grease[0].1.is_empty());
        assert_eq!(grease[1].1.as_slice(), &[0u8]);
        // Extension order is the uTLS declaration order.
        let order: Vec<u16> = hello
            .extensions
            .iter()
            .map(|(typ, _)| *typ)
            .filter(|typ| !is_grease(*typ))
            .collect();
        assert_eq!(order, UTLS_CHROME133_EXTENSIONS);
    }

    #[test]
    fn chrome_profile_cipher_suites_alpn_and_groups_match_utls() {
        let (hello, _, _) = build_hello(fixed_secrets());
        // GREASE first, then Chrome's 15 suites in order.
        assert!(is_grease(hello.ciphers[0]));
        assert_eq!(&hello.ciphers[1..], &CHROME_CIPHER_SUITES);
        assert_eq!(hello.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        assert!(is_grease(hello.groups[0]));
        // The hybrid group is not advertised (see the comment in the hello
        // builder), the hybrid key share is still sent.
        assert_eq!(&hello.groups[1..], &UTLS_CHROME133_GROUPS[1..]);
        assert!(
            hello.key_shares.iter().any(|(group, _)| *group == 0x11ec),
            "hybrid share for REALITY auth"
        );
        assert_eq!(hello.point_formats, vec![0]);
        assert_eq!(hello.versions[0] & 0x0f0f, 0x0a0a, "GREASE version first");
        assert_eq!(&hello.versions[1..], &[0x0304, 0x0303]);
        let expected_sigalgs: Vec<u16> = CHROME_SIGNATURE_ALGORITHMS
            .iter()
            .map(|scheme| u16::from(*scheme))
            .collect();
        assert_eq!(hello.signature_algorithms, expected_sigalgs);
    }

    fn group_values(groups: &[NamedGroup]) -> Vec<u16> {
        groups.iter().map(|group| u16::from(*group)).collect()
    }

    #[test]
    fn firefox_profile_matches_utls() {
        let (hello, _, _) = build_hello_with(fixed_secrets(), FingerprintProfile::Firefox);
        // HelloFirefox_148 sends no GREASE at all.
        assert!(!hello.ciphers.iter().any(|value| is_grease(*value)));
        assert_eq!(hello.ciphers, FIREFOX_CIPHER_SUITES.to_vec());
        let order: Vec<u16> = hello.extensions.iter().map(|(typ, _)| *typ).collect();
        assert_eq!(order, FIREFOX_EXTENSION_ORDER);
        assert!(!hello.groups.iter().any(|value| is_grease(*value)));
        assert_eq!(
            hello.groups,
            group_values(&FIREFOX_SUPPORTED_GROUPS[1..]),
            "the hybrid group is not advertised"
        );
        assert_eq!(hello.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        // Hybrid, X25519 and P-256 shares, in that order.
        let shares: Vec<u16> = hello.key_shares.iter().map(|(group, _)| *group).collect();
        assert_eq!(shares, vec![0x11ec, 0x001d, 0x0017]);
        // JA3/JA4 computed independently from the uTLS HelloFirefox_148
        // profile.
        assert_eq!(
            md5_hex(ja3_string(&hello).as_bytes()),
            "4371ecf8c730d9e442409d7200e1e687"
        );
        assert_eq!(ja4(&hello), "t13d1715h2_5b57614c22b0_ac17a05cd215");
    }

    #[test]
    fn safari_profile_matches_utls() {
        let (hello, _, _) = build_hello_with(fixed_secrets(), FingerprintProfile::Safari);
        assert!(is_grease(hello.ciphers[0]));
        assert_eq!(&hello.ciphers[1..], &SAFARI_CIPHER_SUITES);
        let order: Vec<u16> = hello
            .extensions
            .iter()
            .map(|(typ, _)| *typ)
            .filter(|typ| !is_grease(*typ))
            .collect();
        assert_eq!(order, SAFARI_EXTENSION_ORDER);
        // A leading GREASE extension is followed by a trailing one; both
        // have an empty body in Safari.
        assert!(is_grease(hello.extensions[0].0));
        let trailing = hello.extensions.last().expect("extensions");
        assert!(is_grease(trailing.0));
        assert!(trailing.1.is_empty(), "trailing GREASE body: {trailing:?}");
        assert!(is_grease(hello.groups[0]));
        assert_eq!(
            &hello.groups[1..],
            &group_values(&SAFARI_SUPPORTED_GROUPS[1..]),
            "the hybrid group is not advertised"
        );
        let shares: Vec<u16> = hello.key_shares.iter().map(|(group, _)| *group).collect();
        assert!(is_grease(shares[0]), "GREASE share first: {shares:?}");
        // uTLS shares one GREASE seed between supported_groups and key_share.
        assert_eq!(hello.groups[0], shares[0]);
        assert_eq!(&shares[1..], &[0x11ec, 0x001d]);
        // JA3/JA4 computed independently from the uTLS HelloSafari_26_3
        // profile.
        assert_eq!(
            md5_hex(ja3_string(&hello).as_bytes()),
            "aae2983a062a206a31be9799f3b2b901"
        );
        assert_eq!(ja4(&hello), "t13d2013h2_a09f3c656075_7f0f34a4126d");
    }

    #[test]
    fn ios_profile_matches_utls() {
        let (hello, _, _) = build_hello_with(fixed_secrets(), FingerprintProfile::Ios);
        assert!(is_grease(hello.ciphers[0]));
        assert_eq!(&hello.ciphers[1..], &IOS_CIPHER_SUITES);
        // uTLS HelloIOS_14 groups, preceded by GREASE and (for interop with
        // the current Xray REALITY server) the hybrid group before X25519.
        assert!(is_grease(hello.groups[0]));
        assert_eq!(&hello.groups[1..], &[0x001d, 0x0017, 0x0018, 0x0019]);
        // The hybrid share makes the hello longer than 512 bytes, so
        // BoringSSL padding (which only applies to 256..512-byte hellos) is
        // not emitted; its planned position drops out of the order.
        assert_eq!(
            extension_order(&hello),
            vec![
                0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0010, 0x0005, 0x000d, 0x0012, 0x0033,
                0x002d, 0x002b
            ]
        );
        // GREASE leading and trailing.
        assert!(is_grease(hello.extensions[0].0));
        assert!(is_grease(hello.extensions.last().expect("extensions").0));
        assert_eq!(hello.versions[0] & 0x0f0f, 0x0a0a, "GREASE version first");
        assert_eq!(&hello.versions[1..], &[0x0304, 0x0303, 0x0302, 0x0301]);
        let expected_sigalgs: Vec<u16> = IOS_SIGNATURE_ALGORITHMS
            .iter()
            .map(|scheme| u16::from(*scheme))
            .collect();
        assert_eq!(hello.signature_algorithms, expected_sigalgs);
        assert_eq!(hello.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        // No session_ticket and no compress_certificate extension.
        assert!(!hello.extensions.iter().any(|(typ, _)| *typ == 0x0023));
        assert!(!hello.extensions.iter().any(|(typ, _)| *typ == 0x001b));
    }

    #[test]
    fn edge_360_and_qq_profiles_match_utls() {
        for (profile, ciphers, order, sigalgs) in [
            (
                FingerprintProfile::Edge,
                EDGE_CIPHER_SUITES.as_slice(),
                EDGE_EXTENSION_ORDER.as_slice(),
                CHROME_SIGNATURE_ALGORITHMS.as_slice(),
            ),
            (
                FingerprintProfile::ThreeSixty,
                THREE_SIXTY_CIPHER_SUITES.as_slice(),
                THREE_SIXTY_EXTENSION_ORDER.as_slice(),
                THREE_SIXTY_SIGNATURE_ALGORITHMS.as_slice(),
            ),
            (
                FingerprintProfile::Qq,
                QQ_CIPHER_SUITES.as_slice(),
                QQ_EXTENSION_ORDER.as_slice(),
                CHROME_SIGNATURE_ALGORITHMS.as_slice(),
            ),
        ] {
            let (hello, _, _) = build_hello_with(fixed_secrets(), profile);
            assert!(is_grease(hello.ciphers[0]), "{profile:?}");
            assert_eq!(&hello.ciphers[1..], ciphers, "{profile:?}");
            assert!(is_grease(hello.groups[0]), "{profile:?}");
            assert_eq!(&hello.groups[1..], &[0x001d, 0x0017, 0x0018], "{profile:?}");
            // Padding is planned last but only emitted for 256..512-byte
            // hellos; with the hybrid share it drops out of the order.
            let mut expected = order.to_vec();
            expected.pop();
            assert_eq!(extension_order(&hello), expected, "{profile:?}");
            let expected_sigalgs: Vec<u16> =
                sigalgs.iter().map(|scheme| u16::from(*scheme)).collect();
            assert_eq!(hello.signature_algorithms, expected_sigalgs, "{profile:?}");
            assert_eq!(hello.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
            assert!(
                !hello.extensions.iter().any(|(typ, _)| *typ == 0x0015),
                "{profile:?}: no padding on a long hello"
            );
        }
    }

    #[test]
    fn android_profile_keeps_utls_fields_and_adds_tls13() {
        let (hello, _, _) = build_hello_with(fixed_secrets(), FingerprintProfile::Android);
        // Android sends no GREASE.
        assert!(!hello.ciphers.iter().any(|value| is_grease(*value)));
        assert_eq!(hello.ciphers, ANDROID_CIPHER_SUITES.to_vec());
        assert_eq!(hello.groups, vec![0x001d, 0x0017, 0x0018]);
        assert_eq!(
            extension_order(&hello),
            vec![
                0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0005, 0x000d, 0x002b, 0x0033, 0x002d
            ]
        );
        // No ALPN, no SCT, no session ticket, no padding.
        assert!(hello.alpn.is_empty());
        for typ in [0x0010, 0x0012, 0x0023, 0x0015] {
            assert!(
                !hello
                    .extensions
                    .iter()
                    .any(|(candidate, _)| *candidate == typ),
                "{typ:#06x} must not be sent"
            );
        }
        assert_eq!(hello.versions, vec![0x0304, 0x0303]);
    }

    /// Profiles with uTLS's BoringSSL padding send it last on a short hello:
    /// without the hybrid share the ClientHello falls in the 256..512-byte
    /// range where BoringSSL pads to 512.
    #[test]
    fn padding_profiles_pad_a_short_hello() {
        for profile in [
            FingerprintProfile::Ios,
            FingerprintProfile::Edge,
            FingerprintProfile::ThreeSixty,
            FingerprintProfile::Qq,
        ] {
            let config = client_config(fixed_secrets(), RealityAuthKey::new(), false, profile);
            let mut conn = ClientConnection::new(
                Arc::new(config),
                ServerName::try_from("decoy.example").expect("server name"),
            )
            .expect("client connection");
            let mut bytes = Vec::new();
            while conn.wants_write() {
                conn.write_tls(&mut bytes).expect("write ClientHello");
            }
            let hello = parse_hello(&bytes);
            let (last_type, last_body) = hello.extensions.last().expect("extensions");
            assert_eq!(*last_type, 0x0015, "{profile:?}: padding must be last");
            // The padded handshake message is exactly 512 bytes.
            assert_eq!(bytes.len(), 5 + 512, "{profile:?}");
            assert!(last_body.iter().all(|byte| *byte == 0), "{profile:?}");
        }
    }

    /// The T101 invariant: a hello never advertises a group without sending a
    /// key share for it (X25519-only fallback), and every generated share is
    /// advertised.
    #[test]
    fn every_profile_keeps_groups_and_shares_consistent() {
        for profile in [
            FingerprintProfile::Chrome,
            FingerprintProfile::Firefox,
            FingerprintProfile::Safari,
            FingerprintProfile::Ios,
            FingerprintProfile::Android,
            FingerprintProfile::Edge,
            FingerprintProfile::ThreeSixty,
            FingerprintProfile::Qq,
            FingerprintProfile::Random,
            FingerprintProfile::Randomized,
        ] {
            for include_mlkem in [true, false] {
                let config = client_config(
                    fixed_secrets(),
                    RealityAuthKey::new(),
                    include_mlkem,
                    profile,
                );
                let mut conn = ClientConnection::new(
                    Arc::new(config),
                    ServerName::try_from("decoy.example").expect("server name"),
                )
                .unwrap_or_else(|err| panic!("{profile:?} include_mlkem={include_mlkem}: {err}"));
                let mut bytes = Vec::new();
                while conn.wants_write() {
                    conn.write_tls(&mut bytes).expect("write ClientHello");
                }
                let hello = parse_hello(&bytes);
                let shares: Vec<u16> = hello
                    .key_shares
                    .iter()
                    .map(|(group, _)| *group)
                    .filter(|group| !is_grease(*group))
                    .collect();
                assert_eq!(
                    shares.contains(&0x11ec),
                    include_mlkem,
                    "{profile:?}: hybrid share exactly in hybrid mode"
                );
                if !include_mlkem {
                    let advertised: Vec<u16> = hello
                        .groups
                        .iter()
                        .copied()
                        .filter(|group| !is_grease(*group))
                        .collect();
                    assert_eq!(
                        advertised, shares,
                        "{profile:?}: advertised groups must match shares"
                    );
                }
                for share in &shares {
                    if *share == 0x11ec {
                        // Sent for REALITY authentication only; the group is
                        // not advertised so TLS negotiates X25519.
                        assert!(include_mlkem, "{profile:?}: hybrid share without mode");
                        continue;
                    }
                    assert!(
                        hello.groups.contains(share),
                        "{profile:?} include_mlkem={include_mlkem}: share {share:#06x} not advertised"
                    );
                }
            }
        }
    }

    #[test]
    fn fingerprint_names_map_to_profiles() {
        use crate::tls::TlsError;

        for name in [None, Some(""), Some("chrome"), Some("Chrome")] {
            assert_eq!(
                FingerprintProfile::from_name(name).ok(),
                Some(FingerprintProfile::Chrome),
                "{name:?}"
            );
        }
        for (name, expected) in [
            ("firefox", FingerprintProfile::Firefox),
            ("SAFARI", FingerprintProfile::Safari),
            ("ios", FingerprintProfile::Ios),
            ("android", FingerprintProfile::Android),
            ("edge", FingerprintProfile::Edge),
            ("360", FingerprintProfile::ThreeSixty),
            ("qq", FingerprintProfile::Qq),
            ("random", FingerprintProfile::Random),
            ("randomized", FingerprintProfile::Randomized),
        ] {
            assert_eq!(
                FingerprintProfile::from_name(Some(name)).ok(),
                Some(expected),
                "{name}"
            );
        }
        // Unsupported names are an error, never a silent Chrome shape.
        for name in ["opera", "randomizednoalpn", "golang"] {
            assert!(
                matches!(
                    FingerprintProfile::from_name(Some(name)),
                    Err(TlsError::UnsupportedFingerprint(unsupported)) if unsupported == name
                ),
                "{name} must be rejected"
            );
        }
    }

    #[test]
    fn grease_values_are_reserved_and_consistent() {
        let (hello, _, _) = build_hello(fixed_secrets());
        let cipher_grease = hello.ciphers[0];
        assert!(
            is_grease(cipher_grease),
            "cipher GREASE: {cipher_grease:#x}"
        );
        // uTLS/BoringSSL share one seed between supported_groups and
        // key_share; the other slots use independent seeds.
        assert_eq!(hello.groups[0], hello.key_shares[0].0);
        assert!(is_grease(hello.groups[0]));
        assert!(is_grease(hello.versions[0]));
        assert_eq!(hello.key_shares[0].1, vec![0]);
        let grease_extensions: Vec<u16> = hello
            .extensions
            .iter()
            .map(|(typ, _)| *typ)
            .filter(|typ| is_grease(*typ))
            .collect();
        assert_eq!(grease_extensions.len(), 2);
        assert!(grease_extensions.iter().all(|typ| is_grease(*typ)));
        // The two GREASE extensions are guaranteed to differ (uTLS does the
        // same); all values are reserved 0x?a?a patterns.
        assert_ne!(grease_extensions[0], grease_extensions[1]);
        for value in [
            cipher_grease,
            hello.groups[0],
            hello.versions[0],
            grease_extensions[0],
            grease_extensions[1],
        ] {
            assert_eq!(value & 0x0f0f, 0x0a0a, "{value:#x} is not GREASE");
        }
    }

    #[test]
    fn grease_randomization_keeps_ja4_stable() {
        // Build until the GREASE cipher differs, so the comparison actually
        // exercises different GREASE values (collision chance 1/16 per try).
        let (first, _, _) = build_hello(fixed_secrets());
        let mut second = None;
        for _ in 0..64 {
            let (hello, _, _) = build_hello(fixed_secrets());
            if hello.ciphers[0] != first.ciphers[0] {
                second = Some(hello);
                break;
            }
        }
        let second = second.expect("GREASE should differ within 64 builds");
        assert_ne!(first.ciphers[0], second.ciphers[0]);
        // JA4 ignores GREASE entirely; parsing must survive either value.
        assert_eq!(ja4(&first), ja4(&second));
    }

    #[test]
    fn hybrid_key_share_precedes_x25519() {
        let (hello, _, _) = build_hello(fixed_secrets());
        let groups: Vec<u16> = hello.key_shares.iter().map(|(group, _)| *group).collect();
        assert!(is_grease(groups[0]), "GREASE key share first: {groups:?}");
        assert_eq!(groups[1], 0x11ec, "hybrid before plain X25519");
        assert_eq!(groups[2], 0x001d);
        assert_eq!(hello.key_shares[1].1.len(), HYBRID_KEY_SHARE_LEN);
        assert_eq!(hello.key_shares[2].1.len(), 32);
        // The X25519 component of the hybrid share is our real key share, so
        // servers that authenticate against it derive the same secret.
        assert_eq!(
            &hello.key_shares[1].1[HYBRID_KEY_SHARE_LEN - 32..],
            &hello.key_shares[2].1[..]
        );
    }

    #[test]
    fn x25519_only_mode_drops_the_hybrid_share_and_group() {
        let config = client_config(
            fixed_secrets(),
            RealityAuthKey::new(),
            false,
            FingerprintProfile::Chrome,
        );
        let mut conn = ClientConnection::new(
            Arc::new(config),
            ServerName::try_from("decoy.example").expect("server name"),
        )
        .expect("client connection");
        let mut bytes = Vec::new();
        while conn.wants_write() {
            conn.write_tls(&mut bytes).expect("write ClientHello");
        }
        let hello = parse_hello(&bytes);
        let share_groups: Vec<u16> = hello.key_shares.iter().map(|(group, _)| *group).collect();
        assert!(
            !share_groups.contains(&0x11ec),
            "no hybrid share: {share_groups:?}"
        );
        assert!(
            !hello.groups.contains(&0x11ec),
            "no hybrid group: {:?}",
            hello.groups
        );
        assert!(hello.groups.contains(&0x001d), "plain X25519 stays");
        // Only groups with a share are advertised: a shareless group would let
        // a server answer with a HelloRetryRequest, which the fixed X25519
        // share cannot retry.
        let advertised: Vec<u16> = hello
            .groups
            .iter()
            .copied()
            .filter(|group| !is_grease(*group))
            .collect();
        let shared: Vec<u16> = share_groups
            .iter()
            .copied()
            .filter(|group| !is_grease(*group))
            .collect();
        assert_eq!(advertised, shared, "advertised groups must match shares");
    }

    /// Minimal shaped-rustls server driver for in-process handshakes.
    async fn run_server(io: tokio::io::DuplexStream, config: Arc<shaped_rustls::ServerConfig>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut conn = match shaped_rustls::ServerConnection::new(config) {
            Ok(conn) => conn,
            Err(err) => panic!("server connection: {err}"),
        };
        let mut io = io;
        let mut pending = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            while conn.wants_write() {
                let mut out = Vec::new();
                if let Err(err) = conn.write_tls(&mut out) {
                    panic!("server write_tls: {err}");
                }
                if let Err(err) = io.write_all(&out).await {
                    panic!("server socket write: {err}");
                }
            }
            if !conn.wants_read() {
                return;
            }
            if pending.is_empty() {
                match io.read(&mut buf).await {
                    Ok(0) => return,
                    Ok(read) => pending.extend_from_slice(&buf[..read]),
                    Err(err) => panic!("server socket read: {err}"),
                }
            }
            match conn.read_tls(&mut &pending[..]) {
                Ok(0) => return,
                Ok(consumed) => {
                    pending.drain(..consumed);
                    if let Err(err) = conn.process_new_packets() {
                        panic!("server process_new_packets: {err}");
                    }
                }
                Err(err) => panic!("server read_tls: {err}"),
            }
        }
    }

    /// The hello advertises brotli certificate compression, so a decoy that
    /// compresses its certificate must still complete the handshake.
    /// Runs a handshake against a server that compresses its certificate,
    /// with the given client profile. The server only negotiates X25519: the
    /// hello carries a placeholder hybrid share.
    async fn compressed_certificate_handshake(fingerprint: FingerprintProfile) {
        let mut provider = shaped_rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![shaped_rustls::crypto::aws_lc_rs::kx_group::X25519];
        let provider = Arc::new(provider);
        let certified = rcgen::generate_simple_self_signed(vec!["decoy.example".to_string()])
            .expect("certificate");
        let cert = certified.cert.der().clone();
        let key = shaped_rustls::pki_types::PrivateKeyDer::Pkcs8(
            shaped_rustls::pki_types::PrivatePkcs8KeyDer::from(
                certified.signing_key.serialize_der(),
            ),
        );
        let mut server_config = shaped_rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&shaped_rustls::version::TLS13])
            .expect("server versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("server certificate");
        server_config.send_tls13_tickets = 0;
        // The brotli and zlib features are enabled for shaped-rustls, so this
        // server really compresses the certificate when the client offers it.
        assert!(
            !server_config.cert_compressors.is_empty(),
            "test server has no certificate compressor"
        );

        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let server = tokio::spawn(run_server(server_io, Arc::new(server_config)));
        let conn = ClientConnection::new(
            Arc::new(client_config(
                fixed_secrets(),
                RealityAuthKey::new(),
                true,
                fingerprint,
            )),
            ServerName::try_from("decoy.example").expect("server name"),
        )
        .expect("client connection");
        let mut client = crate::reality::RealityStream::new(client_io, conn);
        let client_result = client.handshake().await;
        let _ = client.shutdown().await;
        let server_result = server.await;
        client_result.expect("compressed certificate is decompressed");
        server_result.expect("server task");
    }

    /// Chrome offers brotli certificate compression.
    #[tokio::test]
    async fn brotli_compressed_server_certificate_is_accepted() {
        compressed_certificate_handshake(FingerprintProfile::Chrome).await;
    }

    /// Safari offers zlib certificate compression; the zlib path must
    /// decompress too.
    #[tokio::test]
    async fn zlib_compressed_server_certificate_is_accepted() {
        compressed_certificate_handshake(FingerprintProfile::Safari).await;
    }

    #[test]
    fn finalizer_seals_session_id_and_binds_the_hello() {
        use aes_gcm::aead::{Aead, AeadCore, KeyInit, Payload};
        use aes_gcm::{Aes256Gcm, Nonce};

        let secrets = fixed_secrets();
        let hello_random = secrets.hello_random;
        let ephemeral_private_key = secrets.ephemeral_private_key;
        let (hello, bytes, stored_key) = build_hello(secrets);
        assert_eq!(hello.session_id.len(), SESSION_ID_LEN);
        assert_ne!(hello.session_id, vec![0u8; SESSION_ID_LEN], "sealed");
        assert_eq!(hello.random, hello_random);

        // Recompute the auth key from the X25519 shared secret and open the
        // sealed session id with the AAD being the hello with a zeroed sid.
        let shared =
            StaticSecret::from(ephemeral_private_key).diffie_hellman(&PublicKey::from([9u8; 32]));
        let auth_key = derive_auth_key(&shared.to_bytes(), &hello_random).expect("hkdf");
        // The verifier consumes exactly the key the finalizer derived.
        assert_eq!(stored_key.get().as_deref(), Some(&auth_key));
        // The finalizer sees the handshake message, not the TLS record header.
        let mut zeroed = bytes[5..].to_vec();
        zeroed[SESSION_ID_OFFSET..SESSION_ID_OFFSET + SESSION_ID_LEN].fill(0);
        let cipher = Aes256Gcm::new_from_slice(&auth_key).expect("cipher");
        let nonce = Nonce::<<Aes256Gcm as AeadCore>::NonceSize>::try_from(&hello_random[20..])
            .expect("nonce");
        let opened = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &hello.session_id,
                    aad: &zeroed,
                },
            )
            .expect("session id opens with the auth key");
        assert_eq!(&opened[..3], &[26, 10, 31]);
        assert_eq!(
            &opened[8..16],
            &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
        );

        // A different AAD (any hello byte changed) must not authenticate.
        zeroed[20] ^= 0xff;
        assert!(
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: &hello.session_id,
                        aad: &zeroed,
                    },
                )
                .is_err()
        );
    }

    /// Every profile produces a non-empty, internally consistent ClientHello,
    /// with and without the hybrid share; an unknown profile is an error.
    #[test]
    fn fingerprint_profile_table_is_well_formed() {
        use crate::tls::TlsError;

        let profiles = [
            FingerprintProfile::Chrome,
            FingerprintProfile::Firefox,
            FingerprintProfile::Safari,
            FingerprintProfile::Ios,
            FingerprintProfile::Android,
            FingerprintProfile::Edge,
            FingerprintProfile::ThreeSixty,
            FingerprintProfile::Qq,
            FingerprintProfile::Random,
            FingerprintProfile::Randomized,
        ];
        for profile in profiles {
            for include_mlkem in [true, false] {
                let secrets = fixed_secrets();
                let expected_random = secrets.hello_random;
                let config = client_config(secrets, RealityAuthKey::new(), include_mlkem, profile);
                let mut conn = ClientConnection::new(
                    Arc::new(config),
                    ServerName::try_from("decoy.example").expect("server name"),
                )
                .unwrap_or_else(|err| panic!("{profile:?} include_mlkem={include_mlkem}: {err}"));
                let mut bytes = Vec::new();
                while conn.wants_write() {
                    conn.write_tls(&mut bytes).expect("write ClientHello");
                }
                assert!(!bytes.is_empty(), "{profile:?}: empty ClientHello");
                let hello = parse_hello(&bytes);
                assert!(!hello.ciphers.is_empty(), "{profile:?}: no cipher suites");
                assert!(
                    hello.ciphers.contains(&0x1301),
                    "{profile:?}: no TLS 1.3 cipher suite"
                );
                assert!(!hello.extensions.is_empty(), "{profile:?}: no extensions");
                for typ in [0x002b, 0x0033] {
                    assert!(
                        hello
                            .extensions
                            .iter()
                            .any(|(candidate, _)| *candidate == typ),
                        "{profile:?}: missing extension {typ:#06x}"
                    );
                }
                assert!(
                    hello.versions.contains(&0x0304),
                    "{profile:?}: TLS 1.3 not offered"
                );
                assert_eq!(hello.session_id.len(), SESSION_ID_LEN, "{profile:?}");
                assert_eq!(hello.random, expected_random, "{profile:?}");
                assert!(!hello.key_shares.is_empty(), "{profile:?}: no key share");
                for (group, share) in &hello.key_shares {
                    if is_grease(*group) {
                        continue;
                    }
                    if *group == 0x11ec {
                        assert!(include_mlkem, "{profile:?}: hybrid share without mode");
                        assert_eq!(share.len(), HYBRID_KEY_SHARE_LEN, "{profile:?}");
                        continue;
                    }
                    assert!(
                        hello.groups.contains(group),
                        "{profile:?}: share {group:#06x} not advertised"
                    );
                    assert!(!share.is_empty(), "{profile:?}: empty share {group:#06x}");
                }
                if !include_mlkem {
                    let advertised: Vec<u16> = hello
                        .groups
                        .iter()
                        .copied()
                        .filter(|group| !is_grease(*group))
                        .collect();
                    let shared: Vec<u16> = hello
                        .key_shares
                        .iter()
                        .map(|(group, _)| *group)
                        .filter(|group| !is_grease(*group))
                        .collect();
                    assert_eq!(
                        advertised, shared,
                        "{profile:?}: advertised groups must match shares"
                    );
                }
            }
        }

        assert!(matches!(
            FingerprintProfile::from_name(Some("netscape")),
            Err(TlsError::UnsupportedFingerprint(name)) if name == "netscape"
        ));
    }

    /// The connector retries with a brand-new connection: each attempt calls
    /// `RealitySecrets::generate`, so the X25519 and hybrid key shares are
    /// never reused from the failed hello.
    #[test]
    fn every_attempt_generates_a_fresh_key_share() {
        let mut x25519_shares = Vec::new();
        let mut hybrid_shares = Vec::new();
        for attempt in 0..4 {
            let secrets = RealitySecrets::generate().expect("secrets");
            let (hello, _, _) = build_hello(secrets);
            let share = |group: u16| {
                hello
                    .key_shares
                    .iter()
                    .find(|(candidate, _)| *candidate == group)
                    .map(|(_, share)| share.clone())
                    .unwrap_or_else(|| panic!("attempt {attempt}: no share {group:#06x}"))
            };
            let x25519 = share(0x001d);
            let hybrid = share(0x11ec);
            assert!(
                !x25519_shares.contains(&x25519),
                "attempt {attempt}: X25519 key share was reused"
            );
            assert!(
                !hybrid_shares.contains(&hybrid),
                "attempt {attempt}: hybrid key share was reused"
            );
            x25519_shares.push(x25519);
            hybrid_shares.push(hybrid);
        }
    }

    /// The template cache builds once per (server name, concrete profile,
    /// hybrid mode), keeps at most the bound, and rebuilds after a clear.
    #[test]
    fn hello_template_cache_keys_bound_and_reset() {
        fn build_for(
            profile: FingerprintProfile,
            mlkem: bool,
        ) -> impl FnOnce() -> Result<Arc<HelloTemplate>, RustlsError> {
            move || {
                let resolved = profile.resolve_static().expect("static profile");
                Ok(Arc::new(
                    HelloTemplate::build(&resolved, mlkem).expect("template"),
                ))
            }
        }

        let mut cache = HelloTemplateCache {
            entries: Vec::new(),
            builds: 0,
        };

        let first = cache
            .get_or_build(
                "a.example",
                FingerprintProfile::Chrome,
                true,
                build_for(FingerprintProfile::Chrome, true),
            )
            .expect("template");
        let second = cache
            .get_or_build(
                "a.example",
                FingerprintProfile::Chrome,
                true,
                build_for(FingerprintProfile::Chrome, true),
            )
            .expect("template");
        assert!(
            Arc::ptr_eq(&first, &second),
            "same key must reuse the template"
        );
        assert_eq!(cache.builds, 1);
        assert_eq!(cache.entries.len(), 1);

        // A different endpoint, fingerprint or hybrid mode is a new template.
        cache
            .get_or_build(
                "b.example",
                FingerprintProfile::Chrome,
                true,
                build_for(FingerprintProfile::Chrome, true),
            )
            .expect("template");
        cache
            .get_or_build(
                "a.example",
                FingerprintProfile::Firefox,
                true,
                build_for(FingerprintProfile::Firefox, true),
            )
            .expect("template");
        cache
            .get_or_build(
                "a.example",
                FingerprintProfile::Chrome,
                false,
                build_for(FingerprintProfile::Chrome, false),
            )
            .expect("template");
        assert_eq!(cache.builds, 4);
        assert_eq!(cache.entries.len(), 4);

        // The cache stays within its bound whatever the key stream.
        for index in 0..HELLO_TEMPLATE_CACHE_MAX {
            cache
                .get_or_build(
                    &format!("host{index}.example"),
                    FingerprintProfile::Chrome,
                    true,
                    build_for(FingerprintProfile::Chrome, true),
                )
                .expect("template");
        }
        assert_eq!(cache.entries.len(), HELLO_TEMPLATE_CACHE_MAX);

        // Clearing drops every template; the next lookup rebuilds.
        cache.clear();
        assert!(cache.entries.is_empty());
        let builds = cache.builds;
        cache
            .get_or_build(
                "a.example",
                FingerprintProfile::Chrome,
                true,
                build_for(FingerprintProfile::Chrome, true),
            )
            .expect("template");
        assert_eq!(cache.builds, builds + 1);

        // The process-wide reset used on settings change runs cleanly.
        clear_hello_template_cache();
    }

    /// Two hellos from one template: every constant field is identical and
    /// every random field (hello random, sealed session id, key shares,
    /// GREASE) differs.
    #[test]
    fn templated_hellos_share_constants_and_differ_in_random_fields() {
        let (first, _, _) = build_hello(RealitySecrets::generate().expect("secrets"));
        let (second, _, _) = build_hello(RealitySecrets::generate().expect("secrets"));

        assert_ne!(first.random, second.random, "hello random reused");
        assert_ne!(first.session_id, second.session_id, "session id reused");
        assert_eq!(first.session_id.len(), SESSION_ID_LEN);

        // Chrome: GREASE is prepended to ciphers, versions and groups.
        assert_eq!(
            &first.ciphers[1..],
            &second.ciphers[1..],
            "cipher suites differ"
        );
        assert_eq!(
            &first.versions[1..],
            &second.versions[1..],
            "versions differ"
        );
        assert_eq!(&first.groups[1..], &second.groups[1..], "groups differ");
        assert_eq!(
            first.signature_algorithms, second.signature_algorithms,
            "signature algorithms differ"
        );
        assert_eq!(first.alpn, second.alpn, "ALPN differs");

        // Extension types and constant bodies match; the key-share body, the
        // GREASE ECH body and the GREASE extensions themselves are random.
        let constant_extensions = |hello: &ParsedHello| -> Vec<(u16, Vec<u8>)> {
            hello
                .extensions
                .iter()
                .filter(|(typ, _)| !is_grease(*typ) && *typ != 0x0033 && *typ != 0xfe0d)
                .map(|(typ, body)| {
                    // supported_groups/supported_versions start with the
                    // per-connection GREASE entry after the list length.
                    let body = if (*typ == 0x000a || *typ == 0x002b) && body.len() >= 4 {
                        body[4..].to_vec()
                    } else {
                        body.clone()
                    };
                    (*typ, body)
                })
                .collect()
        };
        assert_eq!(
            constant_extensions(&first),
            constant_extensions(&second),
            "constant extensions differ"
        );

        let share = |hello: &ParsedHello, group: u16| {
            hello
                .key_shares
                .iter()
                .find(|(candidate, _)| *candidate == group)
                .map(|(_, share)| share.clone())
                .expect("key share")
        };
        assert_ne!(
            share(&first, 0x001d),
            share(&second, 0x001d),
            "X25519 key share reused"
        );
        assert_ne!(
            share(&first, 0x11ec),
            share(&second, 0x11ec),
            "hybrid key share reused"
        );
    }

    /// Manual bench: builds (plan + encode) 1000 Chrome hellos with fresh
    /// secrets and prints the elapsed time. Run with `--ignored --nocapture`;
    /// allocations were measured separately (166/hello before the template
    /// cache, 142/hello after).
    #[test]
    #[ignore = "bench"]
    fn bench_hello_build_1000() {
        use std::time::Instant;
        // Warm up (first build may init providers).
        let _ = build_hello(RealitySecrets::generate().expect("secrets"));
        let started = Instant::now();
        let n = 1000;
        let mut bytes: Vec<u8> = Vec::new();
        for _ in 0..n {
            let secrets = RealitySecrets::generate().expect("secrets");
            let auth_key = RealityAuthKey::new();
            let config = client_config(secrets, auth_key, true, FingerprintProfile::Chrome);
            let mut conn = ClientConnection::new(
                Arc::new(config),
                ServerName::try_from("decoy.example").expect("server name"),
            )
            .expect("client connection");
            bytes.clear();
            while conn.wants_write() {
                conn.write_tls(&mut bytes).expect("write ClientHello");
            }
            std::hint::black_box(bytes.len());
        }
        let elapsed = started.elapsed();
        eprintln!(
            "BENCH hello1000 elapsed={elapsed:?} per_hello={:?}",
            elapsed / n
        );
    }
}
