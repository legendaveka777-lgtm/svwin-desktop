//! REALITY client auth: X25519 -> HKDF -> AES-256-GCM session id sealing and
//! the `Reality | Decoy | Invalid` server-certificate verifier.
//!
//! Protocol reference: `docs/design/reality.md` §1.2, §1.6, §2.2, §2.3.

use std::fmt;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use aes_gcm::aead::{Aead, AeadCore, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{
    CapturesClientHello, ClientHelloContext, ClientHelloCustomizer, ClientHelloKeySharePlan,
    ClientHelloPlan, ClientHelloRawKeyShare, ClientHelloRawKeyShares, ClientHelloSessionId,
    FinalizesClientHello, FixedX25519KeyShare,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, NamedGroup, SignatureScheme};
use sha2::{Sha256, Sha512};
use x509_parser::oid_registry::OID_SIG_ED25519;
use x509_parser::prelude::{FromDer, X509Certificate};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// Offset of `legacy_session_id` inside the encoded ClientHello handshake
/// message: 4-byte handshake header + legacy_version(2) + random(32) + len(1).
pub const SESSION_ID_OFFSET: usize = 39;
pub const SESSION_ID_LEN: usize = 32;
const SHORT_ID_MAX: usize = 8;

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
}

/// Auth key derived during ClientHello finalization, consumed by the
/// certificate verifier later in the same handshake.
#[derive(Clone)]
pub struct RealityAuthKey {
    inner: Arc<Mutex<Option<Zeroizing<[u8; 32]>>>>,
}

impl RealityAuthKey {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(None)),
        }
    }

    fn set(&self, key: [u8; 32]) {
        if let Ok(mut slot) = self.inner.lock() {
            *slot = Some(Zeroizing::new(key));
        }
    }

    fn get(&self) -> Option<Zeroizing<[u8; 32]>> {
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

fn seal_session_id(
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

/// Per-connection secret material: fresh X25519 ephemeral key and the
/// ClientHello random that the whole auth chain is salted with.
pub struct RealitySecrets {
    pub hello_random: [u8; 32],
    pub ephemeral_private_key: [u8; 32],
}

impl RealitySecrets {
    pub fn generate() -> Result<Self, RealityError> {
        let mut hello_random = [0u8; 32];
        let mut ephemeral_private_key = [0u8; 32];
        getrandom::fill(&mut hello_random).map_err(|_| RealityError::Rng)?;
        getrandom::fill(&mut ephemeral_private_key).map_err(|_| RealityError::Rng)?;
        Ok(Self {
            hello_random,
            ephemeral_private_key,
        })
    }
}

impl Drop for RealitySecrets {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.ephemeral_private_key.zeroize();
        self.hello_random.zeroize();
    }
}

pub struct RealityCustomizer {
    params: RealityParams,
    secrets: RealitySecrets,
    auth_key: RealityAuthKey,
    capture: Option<HelloCapture>,
    include_mlkem_share: bool,
}

impl RealityCustomizer {
    pub fn new(
        params: RealityParams,
        secrets: RealitySecrets,
        auth_key: RealityAuthKey,
        capture: Option<HelloCapture>,
        include_mlkem_share: bool,
    ) -> Self {
        Self {
            params,
            secrets,
            auth_key,
            capture,
            include_mlkem_share,
        }
    }
}

impl fmt::Debug for RealityCustomizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityCustomizer")
            .field("params", &self.params)
            .finish_non_exhaustive()
    }
}

impl ClientHelloCustomizer for RealityCustomizer {
    fn build_client_hello_plan(
        &self,
        _context: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, TlsError> {
        // A 32-byte legacy session id is the REALITY auth carrier; it must be
        // zero here and is sealed by the finalizer.
        let session_id = ClientHelloSessionId::try_from(vec![0u8; SESSION_ID_LEN])?;
        let finalizer = Arc::new(RealityFinalizer {
            params: self.params.clone(),
            hello_random: self.secrets.hello_random,
            ephemeral_private_key: self.secrets.ephemeral_private_key,
            auth_key: self.auth_key.clone(),
        });
        let mut plan = ClientHelloPlan::new()
            .with_random(self.secrets.hello_random)
            .with_session_id(session_id)
            .with_fixed_x25519(FixedX25519KeyShare::new(self.secrets.ephemeral_private_key))
            .with_finalizer(finalizer);
        // The current Xray REALITY server rejects a ClientHello without an
        // X25519MLKEM768 share placed before the optional plain X25519 share,
        // but authenticates against the plain X25519 share when both exist
        // (XTLS/REALITY tls.go). The hybrid entry is a length-correct
        // placeholder: the plain share carries the ephemeral key. A real
        // hybrid share with a fixed X25519 component is not usable here
        // because shaped-rustls 0.23.4600 compares trait objects with
        // `ptr::eq`, which fails (see docs/design/reality-poc.md).
        plan =
            plan.with_key_share_plan(ClientHelloKeySharePlan::try_from(vec![NamedGroup::X25519])?);
        if self.include_mlkem_share {
            plan = plan.with_raw_key_shares(ClientHelloRawKeyShares::try_from(vec![
                ClientHelloRawKeyShare::new_at(
                    0,
                    NamedGroup::X25519MLKEM768,
                    vec![0u8; 1184 + 32],
                )?,
            ])?);
        }
        if let Some(capture) = &self.capture {
            plan = plan.with_capture(Arc::new(capture.clone()));
        }
        Ok(Some(plan))
    }
}

/// Captures the final encoded ClientHello (after the REALITY finalizer) for
/// byte-level evidence.
#[derive(Clone, Default)]
pub struct HelloCapture {
    bytes: Arc<Mutex<Option<Vec<u8>>>>,
}

impl HelloCapture {
    pub fn get(&self) -> Option<Vec<u8>> {
        self.bytes.lock().ok().and_then(|slot| slot.clone())
    }
}

impl fmt::Debug for HelloCapture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HelloCapture")
    }
}

impl CapturesClientHello for HelloCapture {
    fn capture_client_hello(&self, bytes: &[u8]) -> Result<(), TlsError> {
        let mut slot = self
            .bytes
            .lock()
            .map_err(|_| TlsError::General("REALITY: capture lock poisoned".into()))?;
        *slot = Some(bytes.to_vec());
        Ok(())
    }
}

struct RealityFinalizer {
    params: RealityParams,
    hello_random: [u8; 32],
    ephemeral_private_key: [u8; 32],
    auth_key: RealityAuthKey,
}

impl Drop for RealityFinalizer {
    fn drop(&mut self) {
        use zeroize::Zeroize;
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
    fn finalize_client_hello(&self, bytes: &mut Vec<u8>) -> Result<(), TlsError> {
        let end = SESSION_ID_OFFSET + SESSION_ID_LEN;
        if bytes.len() < end || bytes[SESSION_ID_OFFSET - 1] != SESSION_ID_LEN as u8 {
            return Err(TlsError::General(RealityError::BadClientHello.to_string()));
        }
        // AAD is the ClientHello with a zeroed session id.
        bytes[SESSION_ID_OFFSET..end].fill(0);
        let shared = StaticSecret::from(self.ephemeral_private_key)
            .diffie_hellman(&PublicKey::from(self.params.server_public_key));
        if !shared.was_contributory() {
            return Err(TlsError::General(
                RealityError::ZeroSharedSecret.to_string(),
            ));
        }
        let shared_bytes = Zeroizing::new(shared.to_bytes());
        let auth_key = Zeroizing::new(
            derive_auth_key(&shared_bytes, &self.hello_random)
                .map_err(|err| TlsError::General(format!("REALITY: {err}")))?,
        );
        let session_id = seal_session_id(
            &auth_key,
            &self.hello_random,
            self.params.client_version,
            self.params.unix_time,
            &self.params.short_id,
            bytes,
        )
        .map_err(|err| TlsError::General(format!("REALITY: {err}")))?;
        bytes[SESSION_ID_OFFSET..end].copy_from_slice(&session_id);
        self.auth_key.set(*auth_key);
        Ok(())
    }
}

/// What the server certificate proved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RealityOutcome {
    Unknown = 0,
    Reality = 1,
    Decoy = 2,
}

#[derive(Clone)]
pub struct RealityOutcomeCell(Arc<AtomicU8>);

impl RealityOutcomeCell {
    pub fn new() -> Self {
        Self(Arc::new(AtomicU8::new(RealityOutcome::Unknown as u8)))
    }

    pub fn get(&self) -> RealityOutcome {
        match self.0.load(Ordering::Acquire) {
            1 => RealityOutcome::Reality,
            2 => RealityOutcome::Decoy,
            _ => RealityOutcome::Unknown,
        }
    }

    fn set(&self, outcome: RealityOutcome) {
        self.0.store(outcome as u8, Ordering::Release);
    }
}

impl Default for RealityOutcomeCell {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for RealityOutcomeCell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RealityOutcomeCell({:?})", self.get())
    }
}

/// `Reality` if `HMAC-SHA512(auth_key, leaf SPKI) == leaf signature`,
/// otherwise delegate to WebPKI: valid chain -> `Decoy`, else `Invalid`.
pub struct RealityServerVerifier {
    auth_key: RealityAuthKey,
    outcome: RealityOutcomeCell,
    webpki: Arc<dyn ServerCertVerifier>,
    provider: Arc<CryptoProvider>,
}

impl RealityServerVerifier {
    pub fn new(
        auth_key: RealityAuthKey,
        outcome: RealityOutcomeCell,
        webpki: Arc<dyn ServerCertVerifier>,
        provider: Arc<CryptoProvider>,
    ) -> Self {
        Self {
            auth_key,
            outcome,
            webpki,
            provider,
        }
    }
}

impl fmt::Debug for RealityServerVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RealityServerVerifier")
    }
}

/// Returns `(ed25519 public key, certificate signature bytes)` for a leaf
/// certificate whose SPKI is Ed25519.
fn ed25519_spki_and_signature(leaf: &CertificateDer<'_>) -> Option<([u8; 32], Vec<u8>)> {
    let (rest, cert) = X509Certificate::from_der(leaf.as_ref()).ok()?;
    if !rest.is_empty() {
        return None;
    }
    if cert.public_key().algorithm.algorithm != OID_SIG_ED25519 {
        return None;
    }
    let key: [u8; 32] = cert
        .public_key()
        .subject_public_key
        .data
        .as_ref()
        .try_into()
        .ok()?;
    Some((key, cert.signature_value.data.as_ref().to_vec()))
}

impl ServerCertVerifier for RealityServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if let Some(auth_key) = self.auth_key.get()
            && let Some((public_key, signature)) = ed25519_spki_and_signature(end_entity)
        {
            let mut mac = <Hmac<Sha512> as hmac::KeyInit>::new_from_slice(&auth_key[..])
                .map_err(|_| TlsError::General("REALITY: bad HMAC key".into()))?;
            mac.update(&public_key);
            if mac.verify_slice(&signature).is_ok() {
                self.outcome.set(RealityOutcome::Reality);
                return Ok(ServerCertVerified::assertion());
            }
        }
        match self.webpki.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(verified) => {
                self.outcome.set(RealityOutcome::Decoy);
                Ok(verified)
            }
            Err(err) => Err(err),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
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
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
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

#[cfg(test)]
mod tests {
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
            hex::encode(key),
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
}
