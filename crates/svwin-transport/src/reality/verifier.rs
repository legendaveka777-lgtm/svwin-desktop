//! Server-certificate verifier: `Reality | Decoy | Invalid`.
//!
//! A REALITY server answers with a temporary Ed25519 certificate whose 64-byte
//! signature field is `HMAC-SHA512(auth_key, ed25519_spki)`. Anything else is
//! either the real decoy certificate (valid WebPKI chain) or invalid.
//!
//! When `mldsa65Verify` is configured the server also signs a second value:
//! the same HMAC continued with the raw ClientHello and ServerHello, verified
//! as an ML-DSA-65 signature carried in the certificate's first extension.
//!
//! Protocol reference: `docs/design/reality.md` §1.6, §2.3.

use std::fmt;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use hmac::{Hmac, Mac};
use ml_dsa::{
    KeyInit as _, MlDsa65, Signature as MlDsaSignature, Verifier as _, VerifyingKey as MlDsaKey,
};
use sha2::Sha512;
use shaped_rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use shaped_rustls::crypto::CryptoProvider;
use shaped_rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use shaped_rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use x509_parser::oid_registry::OID_SIG_ED25519;
use x509_parser::prelude::{FromDer, X509Certificate};

use super::auth::RealityAuthKey;

/// What the server certificate proved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RealityOutcome {
    /// Neither the REALITY HMAC nor the WebPKI check accepted the certificate.
    Invalid = 0,
    Reality = 1,
    Decoy = 2,
}

/// Shared cell read by the connector after the handshake.
#[derive(Clone)]
pub struct RealityOutcomeCell(Arc<AtomicU8>);

impl RealityOutcomeCell {
    pub fn new() -> Self {
        Self(Arc::new(AtomicU8::new(RealityOutcome::Invalid as u8)))
    }

    pub fn get(&self) -> RealityOutcome {
        match self.0.load(Ordering::Acquire) {
            1 => RealityOutcome::Reality,
            2 => RealityOutcome::Decoy,
            _ => RealityOutcome::Invalid,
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

#[cfg(test)]
impl RealityOutcomeCell {
    /// Test-only: force the outcome so connector branch tests do not need a
    /// REALITY-authenticated handshake.
    pub(crate) fn force(&self, outcome: RealityOutcome) {
        self.set(outcome);
    }
}

impl fmt::Debug for RealityOutcomeCell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RealityOutcomeCell({:?})", self.get())
    }
}

/// Raw ClientHello and ServerHello handshake messages, captured for the
/// ML-DSA-65 certificate check (Xray feeds the same bytes to its HMAC).
#[derive(Clone, Default)]
pub struct HandshakeTranscript {
    inner: Arc<Mutex<TranscriptMessages>>,
}

#[derive(Default)]
struct TranscriptMessages {
    client_hello: Option<Vec<u8>>,
    server_hello: Option<Vec<u8>>,
}

impl HandshakeTranscript {
    pub fn new() -> Self {
        Self::default()
    }

    /// Stores the sealed ClientHello handshake message (header included).
    pub fn set_client_hello(&self, message: &[u8]) {
        let mut inner = self.inner.lock().unwrap_or_else(|err| err.into_inner());
        inner.client_hello = Some(message.to_vec());
    }

    /// Stores the ServerHello handshake message (header included).
    pub fn set_server_hello(&self, message: &[u8]) {
        let mut inner = self.inner.lock().unwrap_or_else(|err| err.into_inner());
        inner.server_hello = Some(message.to_vec());
    }

    fn messages(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        let inner = self.inner.lock().unwrap_or_else(|err| err.into_inner());
        Some((inner.client_hello.clone()?, inner.server_hello.clone()?))
    }

    /// Test-only: the captured ServerHello, if any.
    #[cfg(test)]
    pub(crate) fn server_hello(&self) -> Option<Vec<u8>> {
        let inner = self.inner.lock().unwrap_or_else(|err| err.into_inner());
        inner.server_hello.clone()
    }
}

impl fmt::Debug for HandshakeTranscript {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HandshakeTranscript")
    }
}

/// `Reality` if `HMAC-SHA512(auth_key, leaf SPKI) == leaf signature`,
/// otherwise delegate to WebPKI: valid chain -> `Decoy`, else `Invalid`.
pub struct RealityServerVerifier {
    auth_key: RealityAuthKey,
    outcome: RealityOutcomeCell,
    webpki: Arc<dyn ServerCertVerifier>,
    provider: Arc<CryptoProvider>,
    mldsa65_verify: Option<Vec<u8>>,
    transcript: HandshakeTranscript,
}

impl RealityServerVerifier {
    pub fn new(
        auth_key: RealityAuthKey,
        outcome: RealityOutcomeCell,
        webpki: Arc<dyn ServerCertVerifier>,
        provider: Arc<CryptoProvider>,
        mldsa65_verify: Option<Vec<u8>>,
        transcript: HandshakeTranscript,
    ) -> Self {
        Self {
            auth_key,
            outcome,
            webpki,
            provider,
            mldsa65_verify,
            transcript,
        }
    }

    /// Extra ML-DSA-65 check of a REALITY certificate (Xray
    /// `VerifyPeerCertificate`): the HMAC that authenticates the Ed25519 key is
    /// continued with the raw ClientHello and ServerHello, and the result must
    /// be signed by `mldsa65Verify`. The signature is the value of the
    /// certificate's first extension.
    fn mldsa65_valid(
        &self,
        verify_key: &[u8],
        auth_key: &[u8],
        ed25519_public_key: &[u8],
        leaf: &CertificateDer<'_>,
    ) -> bool {
        let Ok((rest, cert)) = X509Certificate::from_der(leaf.as_ref()) else {
            return false;
        };
        if !rest.is_empty() {
            return false;
        }
        let Some(extension) = cert.extensions().first() else {
            return false;
        };
        let Some((client_hello, server_hello)) = self.transcript.messages() else {
            return false;
        };
        let mut mac = match <Hmac<Sha512> as hmac::KeyInit>::new_from_slice(auth_key) {
            Ok(mac) => mac,
            Err(_) => return false,
        };
        mac.update(ed25519_public_key);
        mac.update(&client_hello);
        mac.update(&server_hello);
        let digest = mac.finalize().into_bytes();

        let Ok(key) = MlDsaKey::<MlDsa65>::new_from_slice(verify_key) else {
            return false;
        };
        let Ok(signature) = MlDsaSignature::<MlDsa65>::try_from(extension.value) else {
            return false;
        };
        key.verify(&digest, &signature).is_ok()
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
                let mldsa_ok = match &self.mldsa65_verify {
                    Some(verify_key) => {
                        self.mldsa65_valid(verify_key, &auth_key[..], &public_key, end_entity)
                    }
                    None => true,
                };
                if mldsa_ok {
                    self.outcome.set(RealityOutcome::Reality);
                    return Ok(ServerCertVerified::assertion());
                }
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
    ) -> Result<HandshakeSignatureValid, TlsError> {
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ml_dsa::{Keypair as _, Seed, SigningKey};
    use rcgen::{CertificateParams, CustomExtension, KeyPair, PKCS_ED25519};
    use shaped_rustls::client::danger::{
        HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
    };
    use shaped_rustls::crypto::CryptoProvider;
    use shaped_rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use shaped_rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};

    use super::*;

    const CLIENT_HELLO: &[u8] = b"client hello handshake message";
    const SERVER_HELLO: &[u8] = b"server hello handshake message";

    /// WebPKI stub that rejects everything: anything not classified as
    /// REALITY is then Invalid.
    #[derive(Debug)]
    struct RejectAll {
        provider: Arc<CryptoProvider>,
    }

    impl ServerCertVerifier for RejectAll {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, TlsError> {
            Err(TlsError::General("untrusted".into()))
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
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
        ) -> Result<HandshakeSignatureValid, TlsError> {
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

    fn auth_key() -> RealityAuthKey {
        let key = RealityAuthKey::new();
        key.set([0x5au8; 32]);
        key
    }

    fn mldsa_pair() -> (SigningKey<MlDsa65>, Vec<u8>) {
        let signing = SigningKey::<MlDsa65>::from_seed(&Seed::from([3u8; 32]));
        let verify = signing.verifying_key().encode().as_slice().to_vec();
        (signing, verify)
    }

    /// Builds the Xray-shaped REALITY leaf: Ed25519 SPKI, the HMAC in the
    /// certificate signature field, and the ML-DSA-65 signature of the
    /// continued HMAC in the first extension.
    fn reality_certificate(
        auth_key: &[u8],
        signing: Option<&SigningKey<MlDsa65>>,
    ) -> CertificateDer<'static> {
        let key_pair = KeyPair::generate_for(&PKCS_ED25519).expect("ed25519 key");

        // First build with a placeholder extension to learn the SPKI.
        // Xray's REALITY certificate carries exactly one extension (the
        // ML-DSA-65 signature), which the verifier reads as Extensions[0].
        let mut params = CertificateParams::default();
        params
            .custom_extensions
            .push(CustomExtension::from_oid_content(&[0, 0], vec![0u8; 3309]));
        let placeholder = params
            .clone()
            .self_signed(&key_pair)
            .expect("cert")
            .der()
            .clone();
        let public_key = ed25519_spki_and_signature(&placeholder)
            .expect("ed25519 spki")
            .0;

        let extension = match signing {
            Some(signing) => {
                let mut mac =
                    <Hmac<Sha512> as hmac::KeyInit>::new_from_slice(auth_key).expect("hmac key");
                mac.update(&public_key);
                mac.update(CLIENT_HELLO);
                mac.update(SERVER_HELLO);
                let digest = mac.finalize().into_bytes();
                let signature = signing
                    .expanded_key()
                    .sign_deterministic(&digest, &[])
                    .expect("mldsa sign");
                signature.encode().as_slice().to_vec()
            }
            None => vec![0u8; 3309],
        };
        params.custom_extensions[0] = CustomExtension::from_oid_content(&[0, 0], extension);

        let mut der = params.self_signed(&key_pair).expect("cert").der().to_vec();
        // The certificate is signed by Ed25519: the trailing 64 bytes are the
        // signature field, replaced by REALITY's HMAC.
        let mut mac = <Hmac<Sha512> as hmac::KeyInit>::new_from_slice(auth_key).expect("hmac key");
        mac.update(&public_key);
        let hmac = mac.finalize().into_bytes();
        let signature_offset = der.len() - 64;
        der[signature_offset..].copy_from_slice(&hmac);
        CertificateDer::from(der)
    }

    fn verifier(
        mldsa65_verify: Option<Vec<u8>>,
        transcript: HandshakeTranscript,
    ) -> RealityServerVerifier {
        let provider = Arc::new(shaped_rustls::crypto::aws_lc_rs::default_provider());
        RealityServerVerifier::new(
            auth_key(),
            RealityOutcomeCell::new(),
            Arc::new(RejectAll {
                provider: provider.clone(),
            }),
            provider,
            mldsa65_verify,
            transcript,
        )
    }

    fn classify(verifier: &RealityServerVerifier, cert: &CertificateDer<'_>) -> bool {
        verifier
            .verify_server_cert(
                cert,
                &[],
                &ServerName::try_from("decoy.example").expect("server name"),
                &[],
                UnixTime::now(),
            )
            .is_ok()
    }

    fn transcript() -> HandshakeTranscript {
        let transcript = HandshakeTranscript::new();
        transcript.set_client_hello(CLIENT_HELLO);
        transcript.set_server_hello(SERVER_HELLO);
        transcript
    }

    #[test]
    fn mldsa65_signature_authenticates_the_transcript() {
        let (signing, verify) = mldsa_pair();
        let cert = reality_certificate(&[0x5a; 32], Some(&signing));
        assert!(classify(&verifier(Some(verify), transcript()), &cert));
    }

    #[test]
    fn wrong_mldsa65_key_falls_back_to_webpki() {
        let (signing, _) = mldsa_pair();
        let cert = reality_certificate(&[0x5a; 32], Some(&signing));
        // A different key of the same parameter set must not verify.
        let wrong = SigningKey::<MlDsa65>::from_seed(&Seed::from([9u8; 32]))
            .verifying_key()
            .encode()
            .as_slice()
            .to_vec();
        assert!(!classify(&verifier(Some(wrong), transcript()), &cert));
    }

    #[test]
    fn mldsa65_without_the_hellos_fails() {
        let (signing, verify) = mldsa_pair();
        let cert = reality_certificate(&[0x5a; 32], Some(&signing));
        assert!(!classify(
            &verifier(Some(verify), HandshakeTranscript::new()),
            &cert
        ));
    }

    #[test]
    fn mldsa65_with_a_different_transcript_fails() {
        let (signing, verify) = mldsa_pair();
        let cert = reality_certificate(&[0x5a; 32], Some(&signing));
        let changed = HandshakeTranscript::new();
        changed.set_client_hello(b"other client hello");
        changed.set_server_hello(SERVER_HELLO);
        assert!(!classify(&verifier(Some(verify), changed), &cert));
    }

    #[test]
    fn without_mldsa65_config_the_hmac_alone_authenticates() {
        let cert = reality_certificate(&[0x5a; 32], None);
        assert!(classify(&verifier(None, HandshakeTranscript::new()), &cert));
    }

    #[test]
    fn wrong_auth_key_is_not_reality() {
        let cert = reality_certificate(&[0x11; 32], None);
        assert!(!classify(
            &verifier(None, HandshakeTranscript::new()),
            &cert
        ));
    }

    /// Hostile certificate DER (truncated, bit-flipped, extended) must be
    /// rejected without a panic, with and without the ML-DSA-65 check.
    #[test]
    fn hostile_certificate_der_is_rejected_without_panicking() {
        let (signing, verify) = mldsa_pair();
        let good = reality_certificate(&[0x5a; 32], Some(&signing));
        let mldsa = verifier(Some(verify), transcript());
        let plain = verifier(None, transcript());
        let mut rng = 0xfeed_face_cafe_beefu64;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        for round in 0..300usize {
            let mut der = good.to_vec();
            match round % 4 {
                0 => der.truncate((next() as usize) % (der.len() + 1)),
                1 => {
                    let at = (next() as usize) % der.len();
                    der[at] ^= (next() as u8) | 1;
                }
                2 => {
                    let at = (next() as usize) % der.len();
                    der[at] = 0xff;
                }
                _ => {
                    let at = (next() as usize) % der.len();
                    let len = (next() as usize) % 64;
                    der.splice(at..at, std::iter::repeat_n(0x30, len));
                }
            }
            let cert = CertificateDer::from(der);
            // Neither verifier may panic; the result is a classification.
            let _ = classify(&mldsa, &cert);
            let _ = classify(&plain, &cert);
        }
    }
}
