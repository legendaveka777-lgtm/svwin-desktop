//! REALITY client transport: VLESS over TCP with a REALITY-shaped TLS 1.3
//! handshake.
//!
//! REALITY needs control over the ClientHello (random, session id, key share)
//! that stock rustls does not expose, so this module runs on the pinned
//! `shaped-rustls` fork. The fork is isolated here and never used for plain
//! TLS; it is unaudited - see the crate README.
//!
//! Protocol reference: `docs/design/reality.md`, spike results:
//! `docs/design/reality-poc.md`.

mod auth;
mod hello;
mod spider;
mod stream;
mod verifier;

use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use shaped_rustls::client::{Resumption, WebPkiServerVerifier};
use shaped_rustls::crypto::CryptoProvider;
use shaped_rustls::pki_types::{CertificateDer, ServerName};
use shaped_rustls::{ClientConfig, ClientConnection, RootCertStore};
use tokio::net::TcpStream;

use crate::tls::TlsError;

use auth::{RealityAuthKey, RealityError};
use hello::{FingerprintProfile, RealityCustomizer, RealityParams, RealitySecrets};
use verifier::{HandshakeTranscript, RealityOutcome, RealityOutcomeCell, RealityServerVerifier};

pub use hello::clear_hello_template_cache;
pub use stream::{DownlinkSplice, RealityStream};

/// Xray-compatible client version sent in the REALITY auth payload.
///
/// Servers may enforce `minClientVer`/`maxClientVer`; SvWin speaks the Xray
/// wire protocol, so it advertises the Xray version it interoperates with.
const CLIENT_VERSION: [u8; 3] = [26, 10, 31];

/// Default idle deadline of the REALITY handshake (T274).
///
/// A peer that moves no socket byte for this long is treated as dead instead
/// of holding the connection until the caller's (much longer) connect
/// deadline. Slow but working servers keep resetting it: every read or write
/// restarts the clock, so a padded handshake that still makes progress is not
/// cut off. Tunable per outbound with `realitySettings.realityTimeout`.
pub const DEFAULT_REALITY_TIMEOUT: Duration = Duration::from_secs(10);

/// Parameters of a REALITY client connection.
#[derive(Clone)]
pub struct RealityClientOptions {
    /// SNI sent to the server and name used for decoy certificate checks.
    pub server_name: String,
    /// 32-byte X25519 public key of the server (`publicKey`, base64url in JSON).
    pub public_key: [u8; 32],
    /// `shortId` bytes (hex in JSON, at most 8 bytes).
    pub short_id: Vec<u8>,
    /// uTLS fingerprint name (`chrome`, `firefox`, `safari`, `ios`,
    /// `android`, `edge`, `360`, `qq`, `random`, `randomized`; `None` is
    /// Chrome, as in Xray). Other names are rejected with
    /// [`TlsError::UnsupportedFingerprint`] instead of silently shaping as
    /// Chrome.
    pub fingerprint: Option<String>,
    /// `spiderX`: path requested from the decoy site on the spider, `/` when
    /// absent.
    pub spider_x: Option<String>,
    /// `mldsa65Verify`: 1952-byte ML-DSA-65 public key for the extra
    /// post-quantum certificate check, `None` to skip it.
    pub mldsa65_verify: Option<Vec<u8>>,
    /// Deadline for the whole REALITY exchange, handshake and decoy spider
    /// included; `None` leaves the deadline to the caller.
    pub max_time: Option<Duration>,
    /// Idle deadline of the handshake: the exchange fails when no socket byte
    /// is read or written for this long, and the deadline restarts on every
    /// byte, so a slow but working server (padded handshake) is not cut off.
    /// It starts after the TCP dial, never covers it. `None` uses
    /// [`DEFAULT_REALITY_TIMEOUT`].
    pub reality_timeout: Option<Duration>,
}

impl fmt::Debug for RealityClientOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityClientOptions")
            .field("server_name", &self.server_name)
            .field("public_key", &"<redacted>")
            .field("short_id", &"<redacted>")
            .field("fingerprint", &self.fingerprint)
            .field("spider_x", &self.spider_x)
            .field(
                "mldsa65_verify",
                &self.mldsa65_verify.as_ref().map(|_| "<redacted>"),
            )
            .field("max_time", &self.max_time)
            .field("reality_timeout", &self.reality_timeout)
            .finish()
    }
}

/// Wraps an established TCP connection in REALITY TLS, trusting the system
/// (Mozilla) root store for decoy classification.
///
/// Returns [`TlsError::RealityDecoy`] when the server routed the handshake to
/// the decoy site: the TLS session is then with the decoy and no proxy data may
/// be sent over it.
pub async fn connect_reality(
    tcp: TcpStream,
    opts: &RealityClientOptions,
) -> Result<RealityStream, TlsError> {
    connect_reality_inner(tcp, opts, None, true).await
}

/// Same as [`connect_reality`], but the ClientHello omits the
/// `X25519MLKEM768` key share and group.
///
/// The hybrid key share is only needed by REALITY servers that require it
/// while authenticating the session id. Its ML-KEM half is a placeholder, so
/// a server that selects `X25519MLKEM768` for the TLS key exchange cannot
/// finish the handshake; this hello lets the caller retry such servers with
/// plain X25519. Servers that require the hybrid share during
/// authentication answer this hello on the decoy path instead.
pub async fn connect_reality_x25519(
    tcp: TcpStream,
    opts: &RealityClientOptions,
) -> Result<RealityStream, TlsError> {
    connect_reality_inner(tcp, opts, None, false).await
}

/// Same as [`connect_reality`], but with explicit roots for the decoy
/// certificate instead of the bundled Mozilla store (tests, private decoys).
pub async fn connect_reality_with_roots(
    tcp: TcpStream,
    opts: &RealityClientOptions,
    roots: impl IntoIterator<Item = CertificateDer<'static>>,
) -> Result<RealityStream, TlsError> {
    connect_reality_with_roots_inner(tcp, opts, roots, true).await
}

/// [`connect_reality_x25519`] with explicit decoy roots (tests, private
/// decoys).
pub async fn connect_reality_x25519_with_roots(
    tcp: TcpStream,
    opts: &RealityClientOptions,
    roots: impl IntoIterator<Item = CertificateDer<'static>>,
) -> Result<RealityStream, TlsError> {
    connect_reality_with_roots_inner(tcp, opts, roots, false).await
}

async fn connect_reality_with_roots_inner(
    tcp: TcpStream,
    opts: &RealityClientOptions,
    roots: impl IntoIterator<Item = CertificateDer<'static>>,
    include_hybrid: bool,
) -> Result<RealityStream, TlsError> {
    let mut store = RootCertStore::empty();
    for cert in roots {
        store
            .add(cert)
            .map_err(|err| TlsError::Reality(format!("invalid root certificate: {err}")))?;
    }
    connect_reality_inner(tcp, opts, Some(store), include_hybrid).await
}

async fn connect_reality_inner(
    tcp: TcpStream,
    opts: &RealityClientOptions,
    roots: Option<RootCertStore>,
    include_hybrid: bool,
) -> Result<RealityStream<TcpStream>, TlsError> {
    let server_name = reality_server_name(&opts.server_name)?;
    if opts.short_id.len() > auth::SHORT_ID_MAX {
        return Err(TlsError::Reality(format!(
            "short id is longer than {} bytes",
            auth::SHORT_ID_MAX
        )));
    }
    let fingerprint = FingerprintProfile::from_name(opts.fingerprint.as_deref())?;
    let spider_path = spider_path(opts.spider_x.as_deref())?;

    let provider = crypto_provider();
    let webpki: Arc<dyn shaped_rustls::client::danger::ServerCertVerifier> = match roots {
        Some(roots) => {
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .map_err(|err| TlsError::Reality(format!("decoy verifier: {err}")))?
        }
        None => default_webpki_verifier()?,
    };

    let auth_key = RealityAuthKey::new();
    let outcome = RealityOutcomeCell::new();
    // The hello transcript is only consumed by the ML-DSA-65 check: without
    // `mldsa65Verify` its capture would copy the ClientHello and ServerHello
    // of every connection for nothing.
    let transcript = opts
        .mldsa65_verify
        .as_ref()
        .map(|_| HandshakeTranscript::new());
    let verifier = RealityServerVerifier::new(
        auth_key.clone(),
        outcome.clone(),
        webpki,
        provider.clone(),
        opts.mldsa65_verify.clone(),
        transcript.clone().unwrap_or_default(),
    );

    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&shaped_rustls::version::TLS13])
        .map_err(|err| TlsError::Reality(format!("TLS 1.3 is unavailable: {err}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    // Resumption stays disabled on the REALITY path, as in Xray
    // (`SessionTicketsDisabled: true`, docs/design/reality.md §2.1): REALITY
    // authenticates the ClientHello through the sealed legacy_session_id,
    // which the finalizer writes after rustls has computed the PSK binder.
    // shaped-rustls rejects that combination ("ClientHello finalizer is not
    // supported with TLS 1.3 PSK resumption"), and offering a binder over an
    // unsealed hello would be a protocol change. NewSessionTicket messages
    // from the server are ignored; the next connection does a full handshake.
    config.resumption = Resumption::disabled();

    let params = RealityParams {
        server_name: opts.server_name.clone(),
        server_public_key: opts.public_key,
        short_id: opts.short_id.clone(),
        client_version: CLIENT_VERSION,
        unix_time: unix_time()?,
    };
    let secrets = RealitySecrets::generate().map_err(|err| TlsError::Reality(err.to_string()))?;
    config.client_hello_customizer = Some(Arc::new(RealityCustomizer::new(
        params,
        secrets,
        auth_key,
        include_hybrid,
        fingerprint,
        transcript.clone(),
    )));

    let conn = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|err| TlsError::Reality(format!("TLS setup: {err}")))?;
    let mut stream = RealityStream::new(tcp, conn);
    if let Some(transcript) = transcript {
        stream = stream.with_transcript(transcript);
    }
    // `max_time` is the deadline of the whole exchange: TLS handshake and the
    // decoy spider (if any) share it. Inside it, the idle deadline fails a
    // peer that stopped moving bytes long before that overall deadline.
    let idle = opts.reality_timeout.unwrap_or(DEFAULT_REALITY_TIMEOUT);
    let exchange = with_idle_deadline(
        idle,
        stream.progress(),
        handshake_and_spider(&mut stream, &outcome, opts, spider_path),
    );
    let result = match opts.max_time {
        Some(limit) => match tokio::time::timeout(limit, exchange).await {
            Ok(result) => result,
            Err(_) => return Err(TlsError::Timeout(limit)),
        },
        None => exchange.await,
    };
    let outcome = match result {
        Ok(outcome) => outcome,
        Err(err) => {
            // Only the error class: messages may carry server names.
            log::warn!("reality: handshake failed ({})", error_class(&err));
            return Err(err);
        }
    };
    // The verifier branch, without keys or names (design reality.md §4).
    log::info!("reality outcome: {outcome:?}");

    // Zero-copy TX is probed only after the handshake: small handshake
    // writes keep the plain path, and a kernel without SO_ZEROCOPY just
    // leaves the adapter off (T294).
    #[cfg(target_os = "linux")]
    let stream = stream.with_zc_tx();

    match outcome {
        RealityOutcome::Reality => Ok(stream),
        RealityOutcome::Decoy => Err(TlsError::RealityDecoy),
        RealityOutcome::Invalid => Err(TlsError::RealityInvalid),
    }
}

/// Stable, secret-free name of an error class for logging.
fn error_class(err: &TlsError) -> &'static str {
    match err {
        TlsError::InvalidServerName(_) => "invalid server name",
        TlsError::Handshake(_) => "tls handshake",
        TlsError::Io(_) => "io",
        TlsError::UnsupportedVersion(_) => "unsupported version",
        TlsError::UnsupportedFingerprint(_) => "unsupported fingerprint",
        TlsError::Reality(_) => "reality",
        TlsError::RealityHandshake(_) => "reality handshake",
        TlsError::RealityInvalid => "invalid certificate",
        TlsError::RealityDecoy => "decoy",
        TlsError::Timeout(_) => "timeout",
    }
}

/// Completes the TLS handshake and, when the server routed it to the decoy,
/// crawls the decoy page before returning. The decoy response is discarded: on
/// `Decoy` the connector reports [`TlsError::RealityDecoy`] and no proxy data
/// is ever written to that session.
async fn handshake_and_spider(
    stream: &mut RealityStream<TcpStream>,
    outcome: &RealityOutcomeCell,
    opts: &RealityClientOptions,
    spider_path: &str,
) -> Result<RealityOutcome, TlsError> {
    stream.handshake().await.map_err(map_handshake_error)?;
    let outcome = outcome.get();
    if outcome == RealityOutcome::Decoy {
        // Speak the protocol the decoy negotiated: the hello offers h2 first,
        // and an h2 decoy would reject an HTTP/1.1 request on that session.
        let alpn = stream.alpn_protocol().map(<[u8]>::to_vec);
        // Best effort: a failed crawl must not hide the Decoy classification.
        let _ = spider::spider(stream, &opts.server_name, alpn.as_deref(), spider_path).await;
    }
    Ok(outcome)
}

/// Runs `exchange` under an idle deadline: the deadline is pushed back to
/// `now + idle` every time the stream moves more socket bytes, and the
/// exchange fails with [`TlsError::Timeout`] once a whole `idle` window passes
/// without progress.
///
/// This is what keeps a slow server alive: padding or a partially delivered
/// handshake counts as progress, while a black-holed peer (accepted TCP, no
/// answer) or one that stalls mid-flight fails after `idle` instead of
/// waiting for the overall connect deadline.
async fn with_idle_deadline<F, T>(
    idle: Duration,
    progress: Arc<AtomicU64>,
    exchange: F,
) -> Result<T, TlsError>
where
    F: Future<Output = Result<T, TlsError>>,
{
    let mut seen = progress.load(Ordering::Relaxed);
    let deadline = tokio::time::sleep(idle);
    tokio::pin!(deadline);
    tokio::pin!(exchange);
    std::future::poll_fn(|cx| {
        // Poll the exchange first: a byte it just moved restarts the window
        // in this same poll, before the deadline is checked, so a peer that
        // is exactly on the edge is kept rather than cut.
        let result = exchange.as_mut().poll(cx);
        let moved = progress.load(Ordering::Relaxed);
        if moved != seen {
            seen = moved;
            deadline.as_mut().reset(tokio::time::Instant::now() + idle);
        }
        match result {
            std::task::Poll::Ready(result) => std::task::Poll::Ready(result),
            std::task::Poll::Pending => match deadline.as_mut().poll(cx) {
                std::task::Poll::Ready(()) => std::task::Poll::Ready(Err(TlsError::Timeout(idle))),
                std::task::Poll::Pending => std::task::Poll::Pending,
            },
        }
    })
    .await
}

/// Validates `spiderX` before any network activity: it is written into an
/// HTTP request line (HTTP/1.1) or a URI (HTTP/2), so it must be an absolute
/// path without spaces or control characters.
fn spider_path(path: Option<&str>) -> Result<&str, TlsError> {
    // Xray normalizes an absent or empty `spiderX` to "/"
    // (transport_security.go), so an empty value must not fail the connection.
    let path = path.filter(|path| !path.is_empty()).unwrap_or("/");
    if !path.starts_with('/')
        || path.len() > 2048
        || path.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
    {
        return Err(TlsError::Reality(
            "spiderX must be an absolute path without spaces or control characters".into(),
        ));
    }
    Ok(path)
}

fn reality_server_name(name: &str) -> Result<ServerName<'static>, TlsError> {
    if name.is_empty() {
        return Err(TlsError::InvalidServerName(
            "server_name is required".into(),
        ));
    }
    // An IP endpoint is legal, as in Xray: rustls verifies the certificate
    // against the IP SAN and sends no SNI, which is also what Go does.
    ServerName::try_from(name.to_owned())
        .map_err(|err| TlsError::InvalidServerName(format!("{name:?}: {err}")))
}

fn unix_time() -> Result<u32, TlsError> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| TlsError::Reality(RealityError::Clock.to_string()))?
        .as_secs();
    u32::try_from(secs).map_err(|_| TlsError::Reality(RealityError::Clock.to_string()))
}

fn default_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

/// WebPKI verifier over the bundled Mozilla roots, built once per process so
/// each connection does not rebuild the trust anchors.
fn default_webpki_verifier() -> Result<Arc<WebPkiServerVerifier>, TlsError> {
    static VERIFIER: OnceLock<Result<Arc<WebPkiServerVerifier>, String>> = OnceLock::new();
    match VERIFIER.get_or_init(|| {
        WebPkiServerVerifier::builder_with_provider(Arc::new(default_roots()), crypto_provider())
            .build()
            .map_err(|err| err.to_string())
    }) {
        Ok(verifier) => Ok(Arc::clone(verifier)),
        Err(message) => Err(TlsError::Reality(format!("decoy verifier: {message}"))),
    }
}

/// Crypto provider of the REALITY TLS engine, initialized once per process.
///
/// It is a separate instance from the upstream-rustls provider in
/// [`crate::tls`]: the two rustls versions have distinct types.
fn crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    Arc::clone(
        PROVIDER.get_or_init(|| Arc::new(shaped_rustls::crypto::aws_lc_rs::default_provider())),
    )
}

fn map_handshake_error(err: std::io::Error) -> TlsError {
    if err
        .get_ref()
        .is_some_and(|inner| inner.is::<shaped_rustls::Error>())
    {
        return TlsError::RealityHandshake(err.to_string());
    }
    TlsError::Io(err)
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use rustls::ServerConfig;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;
    use tokio_rustls::TlsAcceptor;

    use super::*;

    fn debug_options() -> RealityClientOptions {
        RealityClientOptions {
            server_name: "example.com".to_string(),
            public_key: [0xab; 32],
            short_id: vec![1, 2, 3],
            fingerprint: Some("chrome".to_string()),
            spider_x: None,
            mldsa65_verify: None,
            max_time: None,
            reality_timeout: None,
        }
    }

    #[test]
    fn debug_output_redacts_credentials() {
        let options = debug_options();
        let text = format!("{options:?}");
        assert!(text.contains("<redacted>"), "unexpected: {text}");
        assert!(!text.contains("171"), "public key leaked: {text}");
        assert!(!text.contains("1, 2, 3"), "short id leaked: {text}");
    }

    #[test]
    fn ip_server_name_is_accepted_without_sni() {
        let name = reality_server_name("192.0.2.10").expect("an IP endpoint is legal");
        assert!(matches!(name, ServerName::IpAddress(_)));
        let name = reality_server_name("2001:db8::1").expect("an IPv6 literal is legal");
        assert!(matches!(
            name,
            ServerName::IpAddress(shaped_rustls::pki_types::IpAddr::V6(_))
        ));
        assert!(reality_server_name("").is_err());
        assert!(
            reality_server_name("[::1]").is_err(),
            "brackets are not a name"
        );
        assert!(reality_server_name("bad name").is_err());
        assert!(
            reality_server_name(&"a".repeat(300)).is_err(),
            "an overlong DNS name is rejected"
        );
    }

    /// TLS provider that only negotiates X25519: the REALITY hello carries a
    /// placeholder hybrid share that a real decoy must not try to use.
    fn server_config(
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    ) -> Arc<ServerConfig> {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        Arc::new(
            ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("valid server versions")
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .expect("valid server certificate"),
        )
    }

    fn self_signed(name: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let certified = rcgen::generate_simple_self_signed(vec![name.to_string()])
            .expect("generate certificate");
        (
            certified.cert.der().clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                certified.signing_key.serialize_der(),
            )),
        )
    }

    fn options(server_name: &str, max_time: Option<Duration>) -> RealityClientOptions {
        RealityClientOptions {
            server_name: server_name.to_owned(),
            public_key: [0x42; 32],
            short_id: Vec::new(),
            fingerprint: Some("chrome".to_owned()),
            spider_x: None,
            mldsa65_verify: None,
            max_time,
            reality_timeout: None,
        }
    }

    /// Verifier stub that classifies every certificate as `Reality`, so the
    /// connector's post-handshake branch can be driven without reproducing
    /// the Xray server's hardcoded Ed25519 CertificateVerify.
    #[derive(Debug)]
    struct AcceptAsReality {
        provider: Arc<shaped_rustls::crypto::CryptoProvider>,
        outcome: RealityOutcomeCell,
    }

    impl shaped_rustls::client::danger::ServerCertVerifier for AcceptAsReality {
        fn verify_server_cert(
            &self,
            _end_entity: &shaped_rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[shaped_rustls::pki_types::CertificateDer<'_>],
            _server_name: &shaped_rustls::pki_types::ServerName<'_>,
            _ocsp: &[u8],
            _now: shaped_rustls::pki_types::UnixTime,
        ) -> Result<shaped_rustls::client::danger::ServerCertVerified, shaped_rustls::Error>
        {
            self.outcome.force(RealityOutcome::Reality);
            Ok(shaped_rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &shaped_rustls::pki_types::CertificateDer<'_>,
            dss: &shaped_rustls::DigitallySignedStruct,
        ) -> Result<shaped_rustls::client::danger::HandshakeSignatureValid, shaped_rustls::Error>
        {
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
            cert: &shaped_rustls::pki_types::CertificateDer<'_>,
            dss: &shaped_rustls::DigitallySignedStruct,
        ) -> Result<shaped_rustls::client::danger::HandshakeSignatureValid, shaped_rustls::Error>
        {
            shaped_rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<shaped_rustls::SignatureScheme> {
            self.provider
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    /// Decoy HTTP server over TLS. Returns the address and a task that
    /// resolves to the bytes of the first request.
    async fn spawn_decoy_http(
        config: Arc<ServerConfig>,
        response_delay: Duration,
    ) -> (SocketAddr, JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let acceptor = TlsAcceptor::from(config);
        let task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let mut tls = acceptor.accept(tcp).await.expect("tls accept");
            let mut request = Vec::new();
            let mut buf = [0u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = tls.read(&mut buf).await.expect("read request");
                if read == 0 {
                    return request;
                }
                request.extend_from_slice(&buf[..read]);
            }
            tokio::time::sleep(response_delay).await;
            let _ = tls
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
            let _ = tls.shutdown().await;
            request
        });
        (addr, task)
    }

    /// TLS server that presents a REALITY certificate and records everything
    /// the client sends after the handshake.
    async fn spawn_reality_server(config: Arc<ServerConfig>) -> (SocketAddr, JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let acceptor = TlsAcceptor::from(config);
        let task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                return Vec::new();
            };
            let mut received = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                match tls.read(&mut buf).await {
                    Ok(0) | Err(_) => return received,
                    Ok(read) => received.extend_from_slice(&buf[..read]),
                }
            }
        });
        (addr, task)
    }

    /// TLS server that presents a REALITY certificate and serves
    /// `connections` sequential handshakes (the default server config sends
    /// TLS 1.3 tickets).
    async fn spawn_reality_server_loop(
        config: Arc<ServerConfig>,
        connections: usize,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let acceptor = TlsAcceptor::from(config);
        tokio::spawn(async move {
            for _ in 0..connections {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    continue;
                };
                let mut buf = [0u8; 1024];
                while let Ok(read) = tls.read(&mut buf).await {
                    if read == 0 {
                        break;
                    }
                }
            }
        });
        addr
    }

    /// Client config that classifies every presented certificate as REALITY,
    /// with resumption disabled exactly like the production connector.
    fn accepting_reality_config() -> (Arc<shaped_rustls::ClientConfig>, RealityOutcomeCell) {
        let provider = Arc::new(shaped_rustls::crypto::aws_lc_rs::default_provider());
        let outcome = RealityOutcomeCell::new();
        let mut config = shaped_rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&shaped_rustls::version::TLS13])
            .expect("client versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAsReality {
                provider,
                outcome: outcome.clone(),
            }))
            .with_no_client_auth();
        config.resumption = shaped_rustls::client::Resumption::disabled();
        (Arc::new(config), outcome)
    }

    async fn connect(
        addr: SocketAddr,
        opts: &RealityClientOptions,
        roots: Vec<CertificateDer<'static>>,
    ) -> Result<RealityStream<TcpStream>, TlsError> {
        let tcp = TcpStream::connect(addr).await.expect("tcp connect");
        let roots = if roots.is_empty() {
            None
        } else {
            let mut store = RootCertStore::empty();
            for cert in roots {
                store.add(cert).expect("root certificate");
            }
            Some(store)
        };
        connect_reality_inner(tcp, opts, roots, true).await
    }

    #[tokio::test]
    async fn spider_makes_exactly_one_get_on_decoy() {
        let (cert, key) = self_signed("localhost");
        let (addr, server) =
            spawn_decoy_http(server_config(cert.clone(), key), Duration::ZERO).await;

        let err = connect(
            addr,
            &options("localhost", Some(Duration::from_secs(10))),
            vec![cert],
        )
        .await
        .err()
        .expect("a decoy must not authenticate as REALITY");
        assert!(matches!(err, TlsError::RealityDecoy), "unexpected: {err:?}");

        let request = server.await.expect("server task");
        let text = String::from_utf8_lossy(&request);
        assert_eq!(text.matches("GET ").count(), 1, "exactly one GET: {text}");
        assert!(text.starts_with("GET / HTTP/1.1\r\n"), "{text}");
        assert!(text.contains("Host: localhost\r\n"), "{text}");
    }

    #[tokio::test]
    async fn decoy_error_is_returned_after_spider_completes() {
        let (cert, key) = self_signed("localhost");
        let delay = Duration::from_millis(200);
        let (addr, server) = spawn_decoy_http(server_config(cert.clone(), key), delay).await;

        let started = tokio::time::Instant::now();
        let err = connect(
            addr,
            &options("localhost", Some(Duration::from_secs(10))),
            vec![cert],
        )
        .await
        .err()
        .expect("a decoy must not authenticate as REALITY");
        let elapsed = started.elapsed();
        assert!(matches!(err, TlsError::RealityDecoy), "unexpected: {err:?}");
        // The error is returned only after the spider read the (delayed)
        // decoy response.
        assert!(elapsed >= delay, "returned before the spider: {elapsed:?}");
        let request = server.await.expect("server task");
        assert!(String::from_utf8_lossy(&request).contains("GET / HTTP/1.1"));
    }

    #[tokio::test]
    async fn spider_is_not_called_on_reality() {
        let (cert, key) = self_signed("localhost");
        let (addr, server) = spawn_reality_server(server_config(cert, key)).await;

        let (config, outcome) = accepting_reality_config();
        let conn = shaped_rustls::ClientConnection::new(
            config,
            shaped_rustls::pki_types::ServerName::try_from("localhost").expect("server name"),
        )
        .expect("client connection");
        let tcp = TcpStream::connect(addr).await.expect("tcp connect");
        let mut stream = RealityStream::new(tcp, conn);

        let result = handshake_and_spider(
            &mut stream,
            &outcome,
            &options("localhost", Some(Duration::from_secs(10))),
            "/",
        )
        .await
        .expect("handshake");
        assert_eq!(result, RealityOutcome::Reality);
        stream.shutdown().await.expect("shutdown");

        let received = server.await.expect("server task");
        let text = String::from_utf8_lossy(&received);
        assert!(
            !text.contains("GET "),
            "spider ran on an authenticated session: {text}"
        );
    }

    /// A server that sends NewSessionTicket must not break REALITY: the
    /// connector keeps resumption disabled (protocol parity and the
    /// finalizer/binder restriction in shaped-rustls), so both connections
    /// complete as full handshakes.
    #[tokio::test]
    async fn new_session_tickets_do_not_break_reality() {
        let (cert, key) = self_signed("localhost");
        let addr = spawn_reality_server_loop(server_config(cert, key), 2).await;
        let (config, outcome) = accepting_reality_config();

        for _ in 0..2 {
            let conn = shaped_rustls::ClientConnection::new(
                config.clone(),
                shaped_rustls::pki_types::ServerName::try_from("localhost").expect("server name"),
            )
            .expect("client connection");
            let tcp = TcpStream::connect(addr).await.expect("tcp connect");
            let mut stream = RealityStream::new(tcp, conn);
            let result = handshake_and_spider(
                &mut stream,
                &outcome,
                &options("localhost", Some(Duration::from_secs(10))),
                "/",
            )
            .await
            .expect("handshake");
            assert_eq!(result, RealityOutcome::Reality);
            let (_, conn) = stream.into_parts();
            assert_eq!(
                conn.handshake_kind(),
                Some(shaped_rustls::HandshakeKind::Full),
                "REALITY must not resume"
            );
        }
    }

    fn thread_cpu() -> Duration {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: CLOCK_THREAD_CPUTIME_ID with a valid timespec pointer.
        unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
        Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
    }

    /// Client-only REALITY handshake CPU: the shaped-rustls server accepts on
    /// its own OS thread and runtime, so `CLOCK_THREAD_CPUTIME_ID` of the
    /// caller's thread measures only the client half of the handshake.
    ///
    /// Run in release:
    /// `cargo test --release -p svwin-transport --lib reality_client_cpu_benchmark -- --ignored --nocapture`
    #[tokio::test]
    #[ignore = "benchmark: client-side REALITY handshake CPU"]
    async fn reality_client_cpu_benchmark() {
        const ROUNDS: usize = 2000;
        let (cert, key) = self_signed("localhost");
        let config = server_config(cert.clone(), key);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local addr");
        listener.set_nonblocking(true).expect("nonblocking");
        let server = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("server runtime");
            runtime.block_on(async move {
                let listener = TcpListener::from_std(listener).expect("tokio listener");
                let acceptor = TlsAcceptor::from(config);
                for _ in 0..ROUNDS {
                    let Ok((tcp, _)) = listener.accept().await else {
                        return;
                    };
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let mut buf = [0u8; 1024];
                        while let Ok(read) = tls.read(&mut buf).await {
                            if read == 0 {
                                break;
                            }
                        }
                    });
                }
            });
        });

        let mut opts = options("localhost", Some(Duration::from_secs(60)));
        opts.reality_timeout = Some(Duration::from_secs(10));
        // The stand's certificate is not REALITY-authenticated (that would be
        // a REALITY server) and is not trusted here, so the client stops
        // after the certificate check. That covers the whole client hello,
        // the key exchange and the verifier without running the decoy
        // spider; the absolute number is a lower bound of a full handshake,
        // the A/B deltas are what this bench is for.
        let (untrusted, _untrusted_key) = self_signed("untrusted.example");
        let mut samples = Vec::with_capacity(ROUNDS);
        for _ in 0..ROUNDS {
            let tcp = TcpStream::connect(addr).await.expect("tcp connect");
            let started = thread_cpu();
            let result = connect_reality_with_roots(tcp, &opts, vec![untrusted.clone()]).await;
            samples.push(thread_cpu() - started);
            assert!(
                result.is_err(),
                "the stand must not authenticate as REALITY"
            );
            drop(result);
        }
        server.join().expect("server thread");
        samples.sort();
        let at = |p: f64| samples[((samples.len() - 1) as f64 * p).round() as usize];
        let total: Duration = samples.iter().sum();
        println!(
            "reality client cpu: n={ROUNDS} p50={:?} p95={:?} p99={:?} mean={:?}",
            at(0.50),
            at(0.95),
            at(0.99),
            total / ROUNDS as u32
        );
    }

    /// 1000 REALITY handshakes against a local shaped-rustls stand. Run in
    /// release:
    /// `cargo test --release -p svwin-transport --lib reality_local_benchmark -- --ignored --nocapture`
    #[tokio::test]
    #[ignore = "benchmark: 1000 local REALITY handshakes"]
    async fn reality_local_benchmark() {
        const ROUNDS: usize = 1000;
        let (cert, key) = self_signed("localhost");
        let addr = spawn_reality_server_loop(server_config(cert, key), ROUNDS).await;
        let (config, outcome) = accepting_reality_config();
        let mut samples = Vec::with_capacity(ROUNDS);
        for _ in 0..ROUNDS {
            let conn = shaped_rustls::ClientConnection::new(
                config.clone(),
                shaped_rustls::pki_types::ServerName::try_from("localhost").expect("server name"),
            )
            .expect("client connection");
            let tcp = TcpStream::connect(addr).await.expect("tcp connect");
            let mut stream = RealityStream::new(tcp, conn);
            let started = std::time::Instant::now();
            handshake_and_spider(
                &mut stream,
                &outcome,
                &options("localhost", Some(Duration::from_secs(10))),
                "/",
            )
            .await
            .expect("handshake");
            samples.push(started.elapsed());
        }
        samples.sort();
        let at = |p: f64| samples[((samples.len() - 1) as f64 * p).round() as usize];
        println!(
            "reality local: n={ROUNDS} resumed=0 p50={:?} p95={:?} p99={:?}",
            at(0.50),
            at(0.95),
            at(0.99)
        );
    }

    /// Real REALITY server handshake benchmark. Set
    /// `SVWIN_REALITY_BENCH_ADDR` (`host:port`), `SVWIN_REALITY_BENCH_SNI`,
    /// `SVWIN_REALITY_BENCH_PUBKEY_HEX` (32-byte X25519 public key, hex),
    /// optionally `SVWIN_REALITY_BENCH_FINGERPRINT` (default `chrome`) and
    /// `SVWIN_REALITY_BENCH_ROUNDS` (default 1000). Measures the REALITY
    /// handshake after the TCP connect; resumption is disabled by design, so
    /// every connection is a full handshake.
    #[tokio::test]
    #[ignore = "benchmark: real REALITY server, set SVWIN_REALITY_BENCH_* env vars"]
    async fn reality_real_server_benchmark() {
        let Ok(addr) = std::env::var("SVWIN_REALITY_BENCH_ADDR") else {
            return;
        };
        let sni = std::env::var("SVWIN_REALITY_BENCH_SNI").expect("SNI");
        let key_hex = std::env::var("SVWIN_REALITY_BENCH_PUBKEY_HEX").expect("PUBKEY_HEX");
        let fingerprint = std::env::var("SVWIN_REALITY_BENCH_FINGERPRINT").ok();
        let rounds: usize = std::env::var("SVWIN_REALITY_BENCH_ROUNDS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(1000);
        let key_bytes = key_hex.as_bytes();
        assert_eq!(key_bytes.len(), 64, "public key must be 32 bytes of hex");
        let mut public_key = [0u8; 32];
        for (index, byte) in public_key.iter_mut().enumerate() {
            let pair = std::str::from_utf8(&key_bytes[index * 2..index * 2 + 2]).expect("hex");
            *byte = u8::from_str_radix(pair, 16).expect("hex");
        }
        let opts = RealityClientOptions {
            server_name: sni,
            public_key,
            short_id: Vec::new(),
            fingerprint,
            spider_x: None,
            mldsa65_verify: None,
            max_time: Some(Duration::from_secs(10)),
            reality_timeout: None,
        };

        let mut samples = Vec::with_capacity(rounds);
        let mut failures = 0usize;
        let cpu_start = std::time::Instant::now();
        for _ in 0..rounds {
            let tcp = TcpStream::connect(&addr).await.expect("tcp connect");
            let started = std::time::Instant::now();
            match connect_reality(tcp, &opts).await {
                Ok(_) => samples.push(started.elapsed()),
                Err(_) => failures += 1,
            }
        }
        let wall = cpu_start.elapsed();
        samples.sort();
        let at = |p: f64| {
            if samples.is_empty() {
                Duration::ZERO
            } else {
                samples[((samples.len() - 1) as f64 * p).round() as usize]
            }
        };
        println!(
            "reality full handshake: n={rounds} resumed=0 failed={failures} p50={:?} p95={:?} p99={:?} wall={wall:?}",
            at(0.50),
            at(0.95),
            at(0.99),
        );
    }

    #[tokio::test]
    async fn max_time_returns_timeout() {
        // The peer accepts TCP but never answers the ClientHello.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let hold = tokio::spawn(async move {
            let (_tcp, _) = listener.accept().await.expect("accept");
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        let limit = Duration::from_millis(100);
        let err = connect(addr, &options("localhost", Some(limit)), Vec::new())
            .await
            .err()
            .expect("handshake must time out");
        assert!(
            matches!(err, TlsError::Timeout(value) if value == limit),
            "unexpected: {err:?}"
        );
        hold.abort();
    }

    #[tokio::test]
    async fn max_time_covers_spider() {
        let (cert, key) = self_signed("localhost");
        // The decoy finishes the handshake but stalls the HTTP response.
        let (addr, server) =
            spawn_decoy_http(server_config(cert.clone(), key), Duration::from_secs(30)).await;

        let limit = Duration::from_millis(500);
        let err = connect(addr, &options("localhost", Some(limit)), vec![cert])
            .await
            .err()
            .expect("the deadline must cover the spider");
        assert!(
            matches!(err, TlsError::Timeout(value) if value == limit),
            "unexpected: {err:?}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn spider_uses_configured_path() {
        let (cert, key) = self_signed("localhost");
        let (addr, server) =
            spawn_decoy_http(server_config(cert.clone(), key), Duration::ZERO).await;

        let mut opts = options("localhost", Some(Duration::from_secs(10)));
        opts.spider_x = Some("/probe/page?q=1".to_owned());
        let err = connect(addr, &opts, vec![cert])
            .await
            .err()
            .expect("a decoy must not authenticate as REALITY");
        assert!(matches!(err, TlsError::RealityDecoy), "unexpected: {err:?}");

        let request = server.await.expect("server task");
        let text = String::from_utf8_lossy(&request);
        assert!(
            text.starts_with("GET /probe/page?q=1 HTTP/1.1\r\n"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn empty_spider_path_is_normalized_to_root() {
        let (cert, key) = self_signed("localhost");
        let (addr, server) =
            spawn_decoy_http(server_config(cert.clone(), key), Duration::ZERO).await;

        let mut opts = options("localhost", Some(Duration::from_secs(10)));
        // Xray normalizes "" to "/" instead of failing the connection.
        opts.spider_x = Some(String::new());
        let err = connect(addr, &opts, vec![cert])
            .await
            .err()
            .expect("a decoy must not authenticate as REALITY");
        assert!(matches!(err, TlsError::RealityDecoy), "unexpected: {err:?}");

        let request = server.await.expect("server task");
        let text = String::from_utf8_lossy(&request);
        assert!(text.starts_with("GET / HTTP/1.1\r\n"), "{text}");
    }

    #[tokio::test]
    async fn every_fingerprint_completes_a_decoy_handshake() {
        // `random` and `randomized` draw a fresh shape per connection, so
        // they run several times.
        let fingerprints = [
            "chrome",
            "firefox",
            "safari",
            "ios",
            "android",
            "edge",
            "360",
            "qq",
            "random",
            "random",
            "randomized",
            "randomized",
        ];
        for fingerprint in fingerprints {
            let (cert, key) = self_signed("localhost");
            let (addr, server) =
                spawn_decoy_http(server_config(cert.clone(), key), Duration::ZERO).await;

            let mut opts = options("localhost", Some(Duration::from_secs(10)));
            opts.fingerprint = Some(fingerprint.to_owned());
            let err = connect(addr, &opts, vec![cert])
                .await
                .err()
                .expect("a decoy must not authenticate as REALITY");
            assert!(
                matches!(err, TlsError::RealityDecoy),
                "{fingerprint}: {err:?}"
            );

            let request = server.await.expect("server task");
            let text = String::from_utf8_lossy(&request);
            assert!(
                text.starts_with("GET / HTTP/1.1\r\n"),
                "{fingerprint}: {text}"
            );
        }
    }

    #[tokio::test]
    async fn invalid_spider_path_is_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        for bad in ["no-slash", "/has space", "/crlf\r\nHost: evil"] {
            let tcp = TcpStream::connect(addr).await.expect("tcp connect");
            let mut opts = options("localhost", None);
            opts.spider_x = Some(bad.to_owned());
            let err = connect_reality_inner(tcp, &opts, None, true)
                .await
                .err()
                .expect("an invalid spider path must fail before the handshake");
            assert!(matches!(err, TlsError::Reality(_)), "{bad:?}: {err:?}");
        }
    }

    #[tokio::test]
    async fn unsupported_fingerprint_is_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let tcp = TcpStream::connect(addr).await.expect("tcp connect");
        let mut opts = options("localhost", None);
        opts.fingerprint = Some("opera".to_owned());
        let err = connect_reality_inner(tcp, &opts, None, true)
            .await
            .err()
            .expect("an unshaped fingerprint must not be silently ignored");
        match &err {
            TlsError::UnsupportedFingerprint(name) => assert_eq!(name, "opera"),
            other => panic!("unexpected: {other:?}"),
        }
    }

    /// A slow exchange that keeps moving bytes must survive: the idle window
    /// is per gap, not a total cap on the handshake (T274).
    #[tokio::test(start_paused = true)]
    async fn idle_deadline_keeps_a_slow_exchange_alive() {
        use std::sync::atomic::{AtomicU64, Ordering};

        let progress = Arc::new(AtomicU64::new(0));
        let mover = Arc::clone(&progress);
        let exchange = async move {
            // 5 x 50 ms = 250 ms total, longer than the 200 ms window, but
            // every gap is 50 ms: the padded-but-working server.
            for _ in 0..5 {
                tokio::time::sleep(Duration::from_millis(50)).await;
                mover.fetch_add(1, Ordering::Relaxed);
            }
            Ok::<_, TlsError>(RealityOutcome::Reality)
        };
        let outcome = with_idle_deadline(Duration::from_millis(200), progress, exchange)
            .await
            .expect("progress must keep the exchange alive");
        assert_eq!(outcome, RealityOutcome::Reality);
    }

    /// A peer that stops moving bytes fails after the idle window, not after
    /// the caller's much longer connect deadline.
    #[tokio::test(start_paused = true)]
    async fn idle_deadline_fails_a_stalled_exchange() {
        use std::sync::atomic::{AtomicU64, Ordering};

        let progress = Arc::new(AtomicU64::new(0));
        let mover = Arc::clone(&progress);
        let exchange = async move {
            mover.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok::<_, TlsError>(RealityOutcome::Reality)
        };
        let idle = Duration::from_millis(100);
        let err = with_idle_deadline(idle, progress, exchange)
            .await
            .expect_err("a stalled exchange must time out");
        assert!(matches!(err, TlsError::Timeout(value) if value == idle));
    }
}
