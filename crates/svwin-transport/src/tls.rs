//! TLS-клиент поверх TCP (rustls + aws-lc-rs).
//!
//! Модуль даёт один слой транспортного конвейера: обернуть уже установленное
//! TCP-соединение в TLS с SNI, ALPN и выбором версии протокола.
//! REALITY/ShadowTLS-хуки сюда не входят: им нужен контроль над ClientHello.

use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use rustls::client::danger::ServerCertVerifier;
use rustls::client::{ResolvesClientCert, Resumption, WebPkiServerVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore, SignatureScheme};
use rustls_platform_verifier::Verifier as PlatformVerifier;
use thiserror::Error;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream as RustlsTlsStream;

use crate::session;

#[cfg(feature = "danger-insecure-tls")]
use rustls::DigitallySignedStruct;
#[cfg(feature = "danger-insecure-tls")]
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified};
#[cfg(feature = "danger-insecure-tls")]
use rustls::pki_types::UnixTime;

/// TLS-поток поверх TCP.
pub type TlsStream = RustlsTlsStream<TcpStream>;

/// Размер буфера TLS-слоя, который пул держит для переиспользования.
pub const TLS_BUFFER_SIZE: usize = 64 * 1024;

/// Буферов TLS-слоя, которые процессный пул держит про запас.
///
/// 16 × 64 КиБ = 1 МиБ (T379): удерживаемый RSS после всплеска коротких
/// соединений. Прежние 64 буфера (4 МиБ) держались в простое без выигрыша
/// в скорости после прогрева; остальное пул отдаёт аллокатору.
const TLS_BUFFER_POOL_MAX_IDLE: usize = 16;

/// Largest capacity a returned buffer may have and still be pooled.
const TLS_BUFFER_POOL_MAX_CAPACITY: usize = 64 * 1024;

/// Point-in-time counters of a [`TlsBufferPool`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TlsBufferStats {
    /// Buffers allocated because the pool was empty (cumulative).
    pub allocated: u64,
    /// Checkouts served from a returned buffer (cumulative).
    pub reused: u64,
    /// Buffers currently checked out.
    pub in_use: u64,
    /// Buffers idle in the pool right now.
    pub idle: usize,
    /// Returned buffers dropped instead of pooled (oversized or pool full).
    pub discarded: u64,
}

#[derive(Debug)]
struct TlsBufferPoolInner {
    free: Mutex<Vec<Vec<u8>>>,
    max_idle: usize,
    max_capacity: usize,
    /// Whether this pool is the process-wide one and reports its idle bytes
    /// to the memory ledger (test pools must not move the global gauge).
    reports: bool,
    allocated: AtomicU64,
    reused: AtomicU64,
    in_use: AtomicU64,
    discarded: AtomicU64,
}

/// Process-wide pool of TLS-layer buffers (T221).
///
/// Wraps the buffers our own adapters own across a connection: the REALITY
/// stream's 64 KiB socket read buffer and its raw-downlink pending queue.
/// A checked-out [`PooledTlsBuffer`] returns its allocation to the pool on
/// drop, so sequential short connections reuse it instead of calling the
/// allocator per connection; concurrent connections still allocate one
/// buffer each (the pool never bounds `in_use`).
///
/// Buffers are zeroed on return: the next connection must not observe the
/// previous one's ciphertext or plaintext residue. Retention is bounded by
/// both the idle count and the per-buffer capacity; anything larger is
/// discarded.
///
/// The plain `tokio-rustls` path ([`TlsStream`]) has no spare buffer of its
/// own to pool: its sync adapters stream socket bytes straight into rustls'
/// deframer and ciphertext chunks straight out to the socket. What remains
/// allocated per record inside rustls (`ChunkVecBuffer` chunks, the
/// deframer) cannot be pooled through the buffered API. The rustls 0.23
/// `unbuffered` API would hand the caller owned inbound/outbound buffers,
/// but adopting it meant replacing the proven `tokio-rustls` state machine
/// (handshake flights, alerts, early-data and EOF handling) for the sake of
/// one memcpy per record and re-validating the shaped-rustls fork's
/// unbuffered surface separately; the measured cost did not justify it.
#[derive(Clone)]
pub struct TlsBufferPool {
    inner: Arc<TlsBufferPoolInner>,
}

impl std::fmt::Debug for TlsBufferPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let stats = self.stats();
        f.debug_struct("TlsBufferPool")
            .field("allocated", &stats.allocated)
            .field("reused", &stats.reused)
            .field("in_use", &stats.in_use)
            .field("idle", &stats.idle)
            .finish()
    }
}

impl TlsBufferPool {
    /// Creates a pool keeping at most `max_idle` idle buffers of at most
    /// `max_capacity` bytes each. Nothing is allocated up front.
    pub fn new(max_idle: usize, max_capacity: usize) -> Self {
        Self::with_reporting(max_idle, max_capacity, false)
    }

    /// `new` with the idle gauge wired to the process memory ledger.
    fn with_reporting(max_idle: usize, max_capacity: usize, reports: bool) -> Self {
        Self {
            inner: Arc::new(TlsBufferPoolInner {
                free: Mutex::new(Vec::new()),
                max_idle,
                max_capacity,
                reports,
                allocated: AtomicU64::new(0),
                reused: AtomicU64::new(0),
                in_use: AtomicU64::new(0),
                discarded: AtomicU64::new(0),
            }),
        }
    }

    /// Takes a zero-filled buffer of `len` bytes from the pool.
    #[must_use]
    pub fn acquire(&self, len: usize) -> PooledTlsBuffer {
        let pooled = {
            let mut free = self.lock_free();
            let popped = free.pop();
            if self.inner.reports {
                crate::memory::ledger().set("tls-buffers", free.iter().map(Vec::capacity).sum());
            }
            popped
        };
        let buffer = match pooled {
            Some(mut buffer) => {
                self.inner.reused.fetch_add(1, Ordering::Relaxed);
                buffer.resize(len, 0);
                buffer
            }
            None => {
                self.inner.allocated.fetch_add(1, Ordering::Relaxed);
                vec![0u8; len]
            }
        };
        self.inner.in_use.fetch_add(1, Ordering::Relaxed);
        PooledTlsBuffer {
            pool: self.clone(),
            buffer,
        }
    }

    /// Current counters.
    pub fn stats(&self) -> TlsBufferStats {
        TlsBufferStats {
            allocated: self.inner.allocated.load(Ordering::Relaxed),
            reused: self.inner.reused.load(Ordering::Relaxed),
            in_use: self.inner.in_use.load(Ordering::Relaxed),
            idle: self.lock_free().len(),
            discarded: self.inner.discarded.load(Ordering::Relaxed),
        }
    }

    fn lock_free(&self) -> std::sync::MutexGuard<'_, Vec<Vec<u8>>> {
        // A panic while holding the lock cannot break the Vec (pop/push are
        // single operations), so a poisoned lock stays usable.
        self.inner
            .free
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn put(&self, mut buffer: Vec<u8>) {
        self.inner.in_use.fetch_sub(1, Ordering::Relaxed);
        if buffer.capacity() == 0 || buffer.capacity() > self.inner.max_capacity {
            self.inner.discarded.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // Never leave one connection's bytes at rest for the next one.
        buffer.clear();
        buffer.resize(buffer.capacity(), 0);
        let mut free = self.lock_free();
        if free.len() < self.inner.max_idle {
            free.push(buffer);
        } else {
            self.inner.discarded.fetch_add(1, Ordering::Relaxed);
        }
        if self.inner.reports {
            crate::memory::ledger().set("tls-buffers", free.iter().map(Vec::capacity).sum());
        }
    }
}

/// Process-wide TLS buffer pool shared by the TLS adapters.
pub fn global_tls_buffer_pool() -> &'static TlsBufferPool {
    static POOL: OnceLock<TlsBufferPool> = OnceLock::new();
    POOL.get_or_init(|| {
        TlsBufferPool::with_reporting(TLS_BUFFER_POOL_MAX_IDLE, TLS_BUFFER_POOL_MAX_CAPACITY, true)
    })
}

/// One buffer checked out of a [`TlsBufferPool`], returned on drop.
pub struct PooledTlsBuffer {
    pool: TlsBufferPool,
    buffer: Vec<u8>,
}

impl PooledTlsBuffer {
    /// The underlying vector (e.g. to `extend_from_slice` a pending queue).
    pub fn as_vec_mut(&mut self) -> &mut Vec<u8> {
        &mut self.buffer
    }

    /// Capacity of the underlying allocation.
    pub fn capacity(&self) -> usize {
        self.buffer.capacity()
    }
}

impl std::fmt::Debug for PooledTlsBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PooledTlsBuffer")
            .field("len", &self.buffer.len())
            .field("capacity", &self.buffer.capacity())
            .finish()
    }
}

impl Deref for PooledTlsBuffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.buffer
    }
}

impl DerefMut for PooledTlsBuffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.buffer
    }
}

impl Drop for PooledTlsBuffer {
    fn drop(&mut self) {
        self.pool.put(std::mem::take(&mut self.buffer));
    }
}

/// Минимальная и максимальная версия TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TlsVersion {
    Tls12,
    #[default]
    Tls13,
}

impl TlsVersion {
    fn rank(self) -> u8 {
        match self {
            Self::Tls12 => 12,
            Self::Tls13 => 13,
        }
    }
}

/// Параметры TLS-клиента.
///
/// Отключение проверки сертификата доступно только со включённой
/// cargo-фичей `danger-insecure-tls`.
#[derive(Debug, Clone, Default)]
pub struct TlsClientOptions {
    /// Имя для проверки сертификата. Обязателен: из [`TcpStream`] исходное
    /// имя хоста уже не восстановить. IP-адрес допустим (проверка по IP SAN);
    /// SNI для него не отправляется.
    pub server_name: Option<String>,
    /// Список ALPN-протоколов в порядке предпочтения (например `h2`, `http/1.1`).
    pub alpn: Vec<Vec<u8>>,
    /// Отключить проверку сертификата и имени.
    ///
    /// # Warning
    ///
    /// Только для явного запроса пользователя или отладочных стендов:
    /// соединение уязвимо к MITM. В UI это должно быть красное предупреждение.
    #[cfg(feature = "danger-insecure-tls")]
    pub allow_insecure: bool,
    /// Нижняя граница версии TLS. По умолчанию TLS 1.3.
    pub min_version: TlsVersion,
    /// Верхняя граница версии TLS. По умолчанию TLS 1.3.
    pub max_version: TlsVersion,
}

/// Ошибки TLS-слоя.
#[derive(Debug, Error)]
pub enum TlsError {
    #[error("invalid server name: {0}")]
    InvalidServerName(String),
    #[error("TLS handshake failed: {0}")]
    Handshake(#[source] rustls::Error),
    #[error("TLS I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("unsupported TLS protocol version: {0}")]
    UnsupportedVersion(String),
    /// A uTLS fingerprint name with no shaped profile in this build.
    #[error("unsupported uTLS fingerprint: {0}")]
    UnsupportedFingerprint(String),
    /// REALITY handshake or configuration failure (the pinned shaped-rustls
    /// fork has its own error type, so it is carried as text).
    #[error("REALITY error: {0}")]
    Reality(String),
    /// The REALITY handshake itself failed (alert, bad record, key exchange
    /// mismatch). Unlike [`Self::Reality`], retrying with a different
    /// ClientHello shape may succeed.
    #[error("REALITY handshake failed: {0}")]
    RealityHandshake(String),
    /// The peer certificate was neither REALITY nor a trusted decoy. Final:
    /// a different hello shape would not authenticate this server either.
    #[error("REALITY certificate was neither REALITY nor a trusted decoy")]
    RealityInvalid,
    /// The server routed the handshake to its decoy site: the TLS session is
    /// with the decoy, not the proxy, and no proxy data may be sent.
    #[error("REALITY server routed the connection to the decoy site")]
    RealityDecoy,
    /// The handshake deadline expired.
    #[error("TLS handshake timed out after {0:?}")]
    Timeout(std::time::Duration),
}

impl TlsError {
    /// Whether a fresh connection may succeed where this one failed: the
    /// peer closed or reset the connection, or the exchange stalled, before
    /// any certificate or REALITY verdict (T289). A decoy session, an
    /// untrusted certificate or a configuration error is final and must not
    /// be retried.
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Io(err) => matches!(
                err.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::WouldBlock
            ),
            _ => false,
        }
    }
}

/// Обернуть установленное TCP-соединение в TLS, доверяя хранилищу сертификатов ОС
/// (`rustls-platform-verifier`: системное хранилище Android или хоста).
///
/// Таймаут рукопожатия (10 с, `transport.md` §9.2) не встроен: вызывающий
/// оборачивает future в `tokio::time::timeout`.
///
/// Повторные соединения к тому же endpoint (адрес, SNI, ALPN) возобновляют
/// сессию: TLS 1.3 PSK в один RTT, без обмена сертификатами. Кэш общий на
/// процесс, сессии ограничены TTL и размером.
pub async fn connect_tls(tcp: TcpStream, opts: &TlsClientOptions) -> Result<TlsStream, TlsError> {
    let server_name = server_name(opts)?;
    #[cfg(feature = "danger-insecure-tls")]
    let trust = if opts.allow_insecure {
        Trust::Insecure
    } else {
        Trust::Platform
    };
    #[cfg(not(feature = "danger-insecure-tls"))]
    let trust = Trust::Platform;
    handshake(tcp, opts, server_name, trust, true).await
}

/// То же, что [`connect_tls`], но без возобновления сессии: кэш не читается
/// и не пополняется, каждое соединение выполняет полный handshake.
///
/// Preconnect-пул (T218): готовый туннель обязан быть отдельным полным
/// handshake, а не PSK-возобновлением предыдущей сессии — иначе серия
/// готовых соединений образует заметный паттерн возобновлений.
pub async fn connect_tls_no_resumption(
    tcp: TcpStream,
    opts: &TlsClientOptions,
) -> Result<TlsStream, TlsError> {
    let server_name = server_name(opts)?;
    #[cfg(feature = "danger-insecure-tls")]
    let trust = if opts.allow_insecure {
        Trust::Insecure
    } else {
        Trust::Platform
    };
    #[cfg(not(feature = "danger-insecure-tls"))]
    let trust = Trust::Platform;
    handshake(tcp, opts, server_name, trust, false).await
}

/// То же, что [`connect_tls`], но с явным набором доверенных корневых
/// сертификатов вместо системного хранилища (например CA приватного сервера).
pub async fn connect_tls_with_roots(
    tcp: TcpStream,
    opts: &TlsClientOptions,
    roots: impl IntoIterator<Item = CertificateDer<'static>>,
) -> Result<TlsStream, TlsError> {
    let server_name = server_name(opts)?;
    handshake(
        tcp,
        opts,
        server_name,
        Trust::Roots(roots.into_iter().collect()),
        true,
    )
    .await
}

/// То же, что [`connect_tls_with_roots`], но без возобновления сессии
/// (см. [`connect_tls_no_resumption`]).
pub async fn connect_tls_with_roots_no_resumption(
    tcp: TcpStream,
    opts: &TlsClientOptions,
    roots: impl IntoIterator<Item = CertificateDer<'static>>,
) -> Result<TlsStream, TlsError> {
    let server_name = server_name(opts)?;
    handshake(
        tcp,
        opts,
        server_name,
        Trust::Roots(roots.into_iter().collect()),
        false,
    )
    .await
}

/// Источник доверия для проверки сертификата сервера.
enum Trust {
    /// Системное хранилище через `rustls-platform-verifier`.
    Platform,
    /// Явно переданные корневые сертификаты.
    Roots(Vec<CertificateDer<'static>>),
    /// Без проверки сертификата и имени (только с `danger-insecure-tls`).
    #[cfg(feature = "danger-insecure-tls")]
    Insecure,
}

fn server_name(opts: &TlsClientOptions) -> Result<ServerName<'static>, TlsError> {
    let name = opts
        .server_name
        .as_deref()
        .filter(|name| !name.is_empty())
        .ok_or_else(|| TlsError::InvalidServerName("server_name is required".into()))?;
    // An IP address is a valid certificate name (IP SAN verification).
    // rustls sends no SNI extension for it, which is exactly what a server
    // addressed by IP expects.
    ServerName::try_from(name.to_owned())
        .map_err(|err| TlsError::InvalidServerName(format!("{name:?}: {err}")))
}

/// Server name for the splice-capable TLS stream ([`tls_splice`]).
pub(crate) fn server_name_for(opts: &TlsClientOptions) -> Result<ServerName<'static>, TlsError> {
    server_name(opts)
}

/// Client config for the splice-capable TLS stream ([`tls_splice`]): the same
/// trust, ALPN and resumption store as the `tokio-rustls` connectors.
pub(crate) fn client_config_for(
    peer: std::net::SocketAddr,
    opts: &TlsClientOptions,
    roots: Option<Vec<CertificateDer<'static>>>,
    resume: bool,
) -> Result<Arc<ClientConfig>, TlsError> {
    let store = if resume {
        Some(session::store_for(
            peer,
            opts.server_name.as_deref().unwrap_or_default(),
            &opts.alpn,
        ))
    } else {
        None
    };
    let trust = match roots {
        Some(roots) => Trust::Roots(roots),
        #[cfg(feature = "danger-insecure-tls")]
        None if opts.allow_insecure => Trust::Insecure,
        None => Trust::Platform,
    };
    Ok(Arc::new(client_config(opts, trust, store)?))
}

/// Верификатор над явным набором корней.
///
/// Он кэшируется по DER-набору: rustls возобновляет сессию только между
/// конфигурациями с одним и тем же экземпляром верификатора (`Arc::ptr_eq`),
/// а новый верификатор на каждое соединение молча отключал бы resumption.
fn roots_verifier(
    roots: impl IntoIterator<Item = CertificateDer<'static>>,
) -> Result<Arc<dyn ServerCertVerifier>, TlsError> {
    type VerifierCache =
        std::sync::RwLock<std::collections::HashMap<Vec<Vec<u8>>, Arc<WebPkiServerVerifier>>>;
    static VERIFIERS: OnceLock<VerifierCache> = OnceLock::new();
    // Root sets come from configuration, so there are few of them; the bound
    // only protects against a caller that generates new sets forever.
    const MAX_VERIFIERS: usize = 32;

    let roots: Vec<CertificateDer<'static>> = roots.into_iter().collect();
    let key: Vec<Vec<u8>> = roots.iter().map(|cert| cert.as_ref().to_vec()).collect();
    let verifiers =
        VERIFIERS.get_or_init(|| std::sync::RwLock::new(std::collections::HashMap::new()));
    if let Some(verifier) = verifiers
        .read()
        .unwrap_or_else(|err| err.into_inner())
        .get(&key)
    {
        return Ok(Arc::clone(verifier) as Arc<dyn ServerCertVerifier>);
    }
    let mut store = RootCertStore::empty();
    for cert in roots {
        store.add(cert).map_err(TlsError::Handshake)?;
    }
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(store), crypto_provider())
        .build()
        .map_err(|err| TlsError::Handshake(rustls::Error::General(err.to_string())))?;
    let mut verifiers = verifiers.write().unwrap_or_else(|err| err.into_inner());
    if verifiers.len() >= MAX_VERIFIERS {
        verifiers.clear();
    }
    verifiers.insert(key, Arc::clone(&verifier));
    Ok(verifier as Arc<dyn ServerCertVerifier>)
}

async fn handshake(
    tcp: TcpStream,
    opts: &TlsClientOptions,
    server_name: ServerName<'static>,
    trust: Trust,
    resume: bool,
) -> Result<TlsStream, TlsError> {
    // The endpoint key is the peer address, SNI and ALPN list: a ticket is
    // only ever offered to the server that issued it. The server name is
    // validated above, so it is present here. A no-resumption handshake
    // (preconnect) neither reads nor populates the store.
    let store: Option<Arc<session::EndpointStore>> = if resume {
        let peer = tcp.peer_addr()?;
        let sni = opts.server_name.as_deref().unwrap_or_default();
        Some(session::store_for(peer, sni, &opts.alpn))
    } else {
        None
    };
    let config = client_config(opts, trust, store)?;
    TlsConnector::from(Arc::new(config))
        .connect(server_name, tcp)
        .await
        .map_err(map_handshake_error)
}

/// TLS-конфигурация DoH-апстрима: системное хранилище сертификатов и ALPN
/// `h2` с откатом на `http/1.1` (RFC 8484 допускает оба; h2/multiplex
/// убирает отдельное TLS-соединение на параллельные A/AAAA, T240).
pub(crate) fn doh_client_config() -> Result<ClientConfig, TlsError> {
    // One DoH config serves every upstream, so its store is shared and
    // rustls separates entries by server name.
    client_config(
        &TlsClientOptions {
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            min_version: TlsVersion::Tls12,
            ..TlsClientOptions::default()
        },
        Trust::Platform,
        Some(session::shared_store("doh")),
    )
}

fn client_config(
    opts: &TlsClientOptions,
    trust: Trust,
    store: Option<Arc<session::EndpointStore>>,
) -> Result<ClientConfig, TlsError> {
    let versions = protocol_versions(opts)?;
    let provider = crypto_provider();
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&versions)
        .map_err(|err| TlsError::UnsupportedVersion(err.to_string()))?;
    // The verifier `Arc` is kept so the store can register a `Weak` to it:
    // tickets reconstructed from disk (T236) must pass rustls' identity
    // check against the verifier of the config that offers them. The
    // degenerate empty-roots config builds its verifier inside the stock
    // builder, so nothing can be registered for it (it never resumes).
    let mut verifier_arc: Option<Arc<dyn ServerCertVerifier>> = None;
    let mut config = match trust {
        Trust::Platform => {
            let verifier = platform_verifier()?;
            verifier_arc = Some(Arc::clone(&verifier) as Arc<dyn ServerCertVerifier>);
            builder
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth()
        }
        // An empty root set is a degenerate but valid configuration: rustls
        // then simply rejects every certificate during the handshake. The
        // shared verifier builder refuses to build without anchors, so that
        // case keeps the stock builder.
        Trust::Roots(roots) if roots.is_empty() => builder
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth(),
        Trust::Roots(roots) => {
            let verifier = roots_verifier(roots)?;
            verifier_arc = Some(Arc::clone(&verifier));
            builder
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth()
        }
        #[cfg(feature = "danger-insecure-tls")]
        Trust::Insecure => {
            let verifier: Arc<dyn ServerCertVerifier> = Arc::new(InsecureVerifier { provider });
            verifier_arc = Some(Arc::clone(&verifier));
            builder
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth()
        }
    };
    config.alpn_protocols = opts.alpn.clone();
    // rustls only resumes between configs whose certificate verifier *and*
    // client-auth resolver are the same `Arc` instances (`ClientConfig::
    // resumption` docs); `with_no_client_auth()` allocates a fresh resolver
    // per config, so every connection would silently lose its ticket.
    let creds = no_client_auth();
    config.client_auth_cert_resolver = Arc::clone(&creds);
    if let Some(store) = &store {
        store.register_creds(&creds);
        if let Some(verifier) = &verifier_arc {
            store.register_verifier(verifier);
        }
    }
    if let Some(store) = store {
        // 1-RTT resumption: TLS 1.3 tickets and TLS 1.2 session id/ticket.
        // 0-RTT early data is deliberately not enabled: this API returns only
        // after the handshake, and replaying proxy requests without
        // application-level replay protection is unsafe.
        config.resumption = Resumption::store(store);
    } else {
        // No store (preconnect): a guaranteed full handshake, never a
        // resumed session and never a ticket kept for the next dial.
        config.resumption = Resumption::disabled();
    }
    Ok(config)
}

/// Общий резолвер клиентских сертификатов «их нет».
///
/// rustls возобновляет сессию только между конфигурациями, у которых
/// `client_auth_cert_resolver` и `verifier` совпадают по `Arc::ptr_eq`
/// (документация `ClientConfig::resumption`), поэтому резолвер должен быть
/// один на процесс, а не новый на каждое соединение.
fn no_client_auth() -> Arc<dyn ResolvesClientCert> {
    static RESOLVER: OnceLock<Arc<dyn ResolvesClientCert>> = OnceLock::new();
    Arc::clone(RESOLVER.get_or_init(|| Arc::new(NoClientAuth)))
}

#[derive(Debug)]
struct NoClientAuth;

impl ResolvesClientCert for NoClientAuth {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        None
    }

    fn has_certs(&self) -> bool {
        false
    }
}

/// Общий крипто-провайдер: инициализируется один раз на процесс.
fn crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider())))
}

/// Верификатор ОС кэшируется: загрузка корней с диска не повторяется на каждое
/// соединение. Ошибка инициализации тоже кэшируется.
fn platform_verifier() -> Result<Arc<PlatformVerifier>, TlsError> {
    static VERIFIER: OnceLock<Result<Arc<PlatformVerifier>, String>> = OnceLock::new();
    match VERIFIER.get_or_init(|| {
        PlatformVerifier::new(crypto_provider())
            .map(Arc::new)
            .map_err(|err| err.to_string())
    }) {
        Ok(verifier) => Ok(Arc::clone(verifier)),
        Err(message) => Err(TlsError::Handshake(rustls::Error::General(message.clone()))),
    }
}

fn protocol_versions(
    opts: &TlsClientOptions,
) -> Result<Vec<&'static rustls::SupportedProtocolVersion>, TlsError> {
    let (min, max) = (opts.min_version.rank(), opts.max_version.rank());
    if min > max {
        return Err(TlsError::UnsupportedVersion(format!(
            "min_version {:?} is greater than max_version {:?}",
            opts.min_version, opts.max_version
        )));
    }
    let mut versions = Vec::with_capacity(2);
    if (min..=max).contains(&TlsVersion::Tls13.rank()) {
        versions.push(&rustls::version::TLS13);
    }
    if (min..=max).contains(&TlsVersion::Tls12.rank()) {
        versions.push(&rustls::version::TLS12);
    }
    if versions.is_empty() {
        return Err(TlsError::UnsupportedVersion(
            "no TLS protocol version selected".into(),
        ));
    }
    Ok(versions)
}

pub(crate) fn map_handshake_error(err: std::io::Error) -> TlsError {
    if err.get_ref().is_none() {
        return TlsError::Io(err);
    }
    let kind = err.kind();
    match err.into_inner() {
        Some(inner) => match inner.downcast::<rustls::Error>() {
            Ok(tls_err) => map_rustls_error(*tls_err),
            Err(other) => TlsError::Io(std::io::Error::new(kind, other)),
        },
        None => TlsError::Io(std::io::Error::new(kind, "TLS handshake failed")),
    }
}

fn map_rustls_error(err: rustls::Error) -> TlsError {
    let version_specific = matches!(
        &err,
        rustls::Error::AlertReceived(rustls::AlertDescription::ProtocolVersion)
            | rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::ServerDoesNotSupportTls12Or13
                    | rustls::PeerIncompatible::Tls12NotOffered
                    | rustls::PeerIncompatible::Tls12NotOfferedOrEnabled
                    | rustls::PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig
                    | rustls::PeerIncompatible::Tls13RequiredForQuic,
            )
    );
    if version_specific {
        TlsError::UnsupportedVersion(err.to_string())
    } else {
        TlsError::Handshake(err)
    }
}

/// Опасный верификатор для `allow_insecure`: принимает любой сертификат и имя,
/// но всё ещё проверяет подпись рукопожатия штатными алгоритмами.
#[cfg(feature = "danger-insecure-tls")]
#[derive(Debug)]
struct InsecureVerifier {
    provider: Arc<CryptoProvider>,
}

#[cfg(feature = "danger-insecure-tls")]
impl ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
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
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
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
    use std::net::SocketAddr;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::{Duration, Instant};

    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{HandshakeKind, ServerConfig};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsAcceptor;

    use super::*;

    fn generate_cert(name: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let certified = rcgen::generate_simple_self_signed(vec![name.to_owned()])
            .expect("generate certificate");
        (
            certified.cert.der().clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                certified.signing_key.serialize_der(),
            )),
        )
    }

    fn server_config(
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
        tickets: usize,
    ) -> Arc<ServerConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .expect("valid server versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("valid server certificate");
        config.send_tls13_tickets = tickets;
        Arc::new(config)
    }

    async fn spawn_echo_server(config: Arc<ServerConfig>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let acceptor = TlsAcceptor::from(config);
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut buf = [0u8; 1024];
                    loop {
                        match tls.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                if tls.write_all(&buf[..n]).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });
        addr
    }

    /// Echo server that also counts server-side handshake kinds, so a
    /// test can prove resumption happened on the *server's* view, not
    /// just the client's.
    async fn spawn_counting_echo_server(
        config: Arc<ServerConfig>,
    ) -> (SocketAddr, Arc<AtomicU64>, Arc<AtomicU64>) {
        let resumed = Arc::new(AtomicU64::new(0));
        let full = Arc::new(AtomicU64::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let acceptor = TlsAcceptor::from(config);
        let resumed_count = Arc::clone(&resumed);
        let full_count = Arc::clone(&full);
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let resumed_count = Arc::clone(&resumed_count);
                let full_count = Arc::clone(&full_count);
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    match tls.get_ref().1.handshake_kind() {
                        Some(HandshakeKind::Resumed) => {
                            resumed_count.fetch_add(1, Ordering::Relaxed);
                        }
                        _ => {
                            full_count.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    let mut buf = [0u8; 1024];
                    loop {
                        match tls.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                if tls.write_all(&buf[..n]).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });
        (addr, resumed, full)
    }

    /// TCP stream counting handshake bytes in both directions (bench).
    struct CountingStream {
        inner: TcpStream,
        read_bytes: Arc<AtomicU64>,
        written_bytes: Arc<AtomicU64>,
    }

    impl AsyncRead for CountingStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let before = buf.filled().len();
            match Pin::new(&mut self.inner).poll_read(cx, buf) {
                Poll::Ready(Ok(())) => {
                    let n = (buf.filled().len() - before) as u64;
                    self.read_bytes.fetch_add(n, Ordering::Relaxed);
                    Poll::Ready(Ok(()))
                }
                other => other,
            }
        }
    }

    impl AsyncWrite for CountingStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            match Pin::new(&mut self.inner).poll_write(cx, buf) {
                Poll::Ready(Ok(n)) => {
                    self.written_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    Poll::Ready(Ok(n))
                }
                other => other,
            }
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    fn temp_ticket_path(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "svwin-tls-persist-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tls-tickets.bin");
        (dir, path)
    }

    fn client_config_for(
        cert: CertificateDer<'static>,
        store: Arc<session::EndpointStore>,
    ) -> Arc<ClientConfig> {
        client_config_trusting(vec![cert], store)
    }

    fn client_config_trusting(
        certs: Vec<CertificateDer<'static>>,
        store: Arc<session::EndpointStore>,
    ) -> Arc<ClientConfig> {
        let opts = TlsClientOptions {
            server_name: Some("localhost".into()),
            ..TlsClientOptions::default()
        };
        Arc::new(client_config(&opts, Trust::Roots(certs), Some(store)).expect("client config"))
    }

    async fn connect(addr: SocketAddr, config: Arc<ClientConfig>) -> TlsStream {
        let tcp = TcpStream::connect(addr).await.expect("tcp connect");
        let name = ServerName::try_from("localhost").expect("server name");
        TlsConnector::from(config)
            .connect(name, tcp)
            .await
            .expect("handshake")
    }

    /// One round trip: also lets rustls process the post-handshake
    /// NewSessionTicket messages before the connection is dropped.
    async fn roundtrip(stream: &mut TlsStream) {
        stream.write_all(b"ping").await.expect("write");
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.expect("read echo");
        assert_eq!(&buf, b"ping");
    }

    fn handshake_kind(stream: &TlsStream) -> Option<HandshakeKind> {
        stream.get_ref().1.handshake_kind()
    }

    #[test]
    fn client_auth_resolver_is_shared_across_configs() {
        // rustls compares it by Arc identity before resuming: a fresh
        // resolver per config would silently disable resumption.
        let opts = TlsClientOptions::default();
        let first = client_config(&opts, Trust::Platform, None).expect("config");
        let second = client_config(&opts, Trust::Platform, None).expect("config");
        assert!(Arc::ptr_eq(
            &first.client_auth_cert_resolver,
            &second.client_auth_cert_resolver
        ));
    }

    #[tokio::test]
    async fn tls13_ticket_resumes_second_connection() {
        let (cert, key) = generate_cert("localhost");
        let addr = spawn_echo_server(server_config(cert.clone(), key, 4)).await;
        let store = session::store_for(addr, "localhost", &[]);
        let config = client_config_for(cert, store.clone());

        let mut first = connect(addr, config.clone()).await;
        assert_eq!(handshake_kind(&first), Some(HandshakeKind::Full));
        roundtrip(&mut first).await;
        drop(first);

        let mut second = connect(addr, config).await;
        assert_eq!(handshake_kind(&second), Some(HandshakeKind::Resumed));
        roundtrip(&mut second).await;
        assert_eq!(store.stats().hits, 1);
    }

    /// T236: a ticket persisted by one cache instance resumes in a brand
    /// new cache instance over the same file — the simulated process
    /// restart. The *server* must observe the resumption, and a cache
    /// with an empty file must still do a full handshake (control).
    #[tokio::test]
    async fn persisted_ticket_resumes_after_simulated_restart() {
        let (cert, key) = generate_cert("localhost");
        let (addr, server_resumed, server_full) =
            spawn_counting_echo_server(server_config(cert.clone(), key, 4)).await;
        let ep_key = session::EndpointKey::new(addr, "localhost", &[], None);
        let (dir, path) = temp_ticket_path("restart");

        // Control: empty persist file -> full handshake.
        {
            let cache = session::SessionCache::with_persist_path(
                session::DEFAULT_TTL,
                session::MAX_TICKETS_PER_ENDPOINT,
                session::MAX_ENDPOINTS,
                Some(dir.join("control.bin")),
            );
            let store = cache.store(ep_key.clone());
            let config = client_config_for(cert.clone(), store);
            let mut stream = connect(addr, config).await;
            assert_eq!(
                handshake_kind(&stream),
                Some(HandshakeKind::Full),
                "control dial with no persisted ticket"
            );
            roundtrip(&mut stream).await;
        }
        assert_eq!(server_full.load(Ordering::Relaxed), 1, "control was full");
        assert_eq!(server_resumed.load(Ordering::Relaxed), 0);

        // First "process": full handshake, ticket lands on disk.
        {
            let cache = session::SessionCache::with_persist_path(
                session::DEFAULT_TTL,
                session::MAX_TICKETS_PER_ENDPOINT,
                session::MAX_ENDPOINTS,
                Some(path.clone()),
            );
            let store = cache.store(ep_key.clone());
            let config = client_config_for(cert.clone(), store);
            let mut stream = connect(addr, config).await;
            assert_eq!(handshake_kind(&stream), Some(HandshakeKind::Full));
            roundtrip(&mut stream).await;
            // Everything (caches, stores, configs) drops here: only the
            // file survives, exactly like a process exit.
        }
        // Persistence is queued to the background worker (T331 T1): wait
        // for the write instead of asserting the file exists instantly.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !path.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "ticket file was never written: {path:?}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "ticket file mode {mode:o}");
        }

        // Second "process": fresh cache, same file -> resumed, proven
        // by the server-side counter.
        let cache = session::SessionCache::with_persist_path(
            session::DEFAULT_TTL,
            session::MAX_TICKETS_PER_ENDPOINT,
            session::MAX_ENDPOINTS,
            Some(path.clone()),
        );
        let store = cache.store(ep_key);
        let config = client_config_for(cert, store.clone());
        let mut stream = connect(addr, config).await;
        assert_eq!(
            handshake_kind(&stream),
            Some(HandshakeKind::Resumed),
            "first dial after restart must resume from disk"
        );
        roundtrip(&mut stream).await;
        assert_eq!(
            server_resumed.load(Ordering::Relaxed),
            1,
            "server observed exactly one resumed handshake"
        );
        assert_eq!(store.stats().hits, 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Preconnect dials (T218) must run a full handshake even when the
    /// session cache holds a live ticket, and must not consume it: the
    /// regular path still resumes afterwards.
    #[tokio::test]
    async fn no_resumption_handshake_is_always_full_and_keeps_the_ticket() {
        let (cert, key) = generate_cert("localhost");
        let addr = spawn_echo_server(server_config(cert.clone(), key, 4)).await;
        let opts = TlsClientOptions {
            server_name: Some("localhost".into()),
            ..TlsClientOptions::default()
        };

        // Warm the process-wide cache via the regular path.
        let tcp = TcpStream::connect(addr).await.expect("tcp connect");
        let mut first = connect_tls_with_roots(tcp, &opts, [cert.clone()])
            .await
            .expect("regular handshake");
        assert_eq!(handshake_kind(&first), Some(HandshakeKind::Full));
        roundtrip(&mut first).await;
        drop(first);

        for _ in 0..2 {
            let tcp = TcpStream::connect(addr).await.expect("tcp connect");
            let mut fresh = connect_tls_with_roots_no_resumption(tcp, &opts, [cert.clone()])
                .await
                .expect("fresh handshake");
            assert_eq!(
                handshake_kind(&fresh),
                Some(HandshakeKind::Full),
                "preconnect dial must not resume a cached session"
            );
            roundtrip(&mut fresh).await;
        }

        // The cached ticket survived the fresh dials untouched.
        let tcp = TcpStream::connect(addr).await.expect("tcp connect");
        let mut resumed = connect_tls_with_roots(tcp, &opts, [cert.clone()])
            .await
            .expect("regular handshake");
        assert_eq!(handshake_kind(&resumed), Some(HandshakeKind::Resumed));
        roundtrip(&mut resumed).await;
    }

    #[tokio::test]
    async fn expired_ticket_is_not_offered() {
        let (cert, key) = generate_cert("localhost");
        let addr = spawn_echo_server(server_config(cert.clone(), key, 4)).await;
        let store = session::test_store(Duration::ZERO);
        let config = client_config_for(cert, store.clone());

        let mut first = connect(addr, config.clone()).await;
        roundtrip(&mut first).await;
        drop(first);

        let mut second = connect(addr, config).await;
        assert_eq!(handshake_kind(&second), Some(HandshakeKind::Full));
        assert_eq!(store.stats().hits, 0);
        assert!(store.stats().expired >= 1);
        roundtrip(&mut second).await;
    }

    #[tokio::test]
    async fn server_without_tickets_falls_back_to_full_handshake() {
        let (cert, key) = generate_cert("localhost");
        let addr = spawn_echo_server(server_config(cert.clone(), key, 0)).await;
        let store = session::store_for(addr, "localhost", &[]);
        let config = client_config_for(cert, store.clone());

        for _ in 0..2 {
            let mut stream = connect(addr, config.clone()).await;
            assert_eq!(handshake_kind(&stream), Some(HandshakeKind::Full));
            roundtrip(&mut stream).await;
        }
        assert_eq!(store.stats().hits, 0);
        assert_eq!(store.stats().inserted, 0);
    }

    #[tokio::test]
    async fn ticket_from_another_server_is_rejected_and_falls_back() {
        let (cert_a, key_a) = generate_cert("localhost");
        let (cert_b, key_b) = generate_cert("localhost");
        let addr_a = spawn_echo_server(server_config(cert_a.clone(), key_a, 4)).await;
        let addr_b = spawn_echo_server(server_config(cert_b.clone(), key_b, 4)).await;
        // Deliberately share one store and one verifier between two servers:
        // the ticket of A is offered to B, which cannot decrypt it and does a
        // full handshake.
        let store = session::store_for(addr_a, "localhost", &[]);
        let config = client_config_trusting(vec![cert_a, cert_b], store);

        let mut first = connect(addr_a, config.clone()).await;
        roundtrip(&mut first).await;
        drop(first);

        let mut second = connect(addr_b, config).await;
        assert_eq!(handshake_kind(&second), Some(HandshakeKind::Full));
        roundtrip(&mut second).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_connections_share_the_cache() {
        let (cert, key) = generate_cert("localhost");
        let addr = spawn_echo_server(server_config(cert.clone(), key, 4)).await;
        let store = session::store_for(addr, "localhost", &[]);
        let config = client_config_for(cert, store.clone());

        let mut tasks = Vec::new();
        for _ in 0..8 {
            let config = config.clone();
            tasks.push(tokio::spawn(async move {
                for _ in 0..20 {
                    let mut stream = connect(addr, config.clone()).await;
                    roundtrip(&mut stream).await;
                }
            }));
        }
        for task in tasks {
            task.await.expect("task");
        }
        assert!(store.stats().hits > 0, "no resumption under concurrency");
    }

    fn cpu_time() -> Duration {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: CLOCK_PROCESS_CPUTIME_ID with a valid timespec pointer.
        unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
        Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
    }

    fn percentile(sorted: &[Duration], p: f64) -> Duration {
        let index = ((sorted.len() - 1) as f64 * p).round() as usize;
        sorted[index]
    }

    /// Real server handshake benchmark. Set `SVWIN_TLS_BENCH_ADDR`
    /// (`host:port`), `SVWIN_TLS_BENCH_SNI` and optionally
    /// `SVWIN_TLS_BENCH_ROUNDS` (default 1000). Measures the TLS handshake
    /// after the TCP connect, cold (no session) and warm (resumption).
    #[tokio::test]
    #[ignore = "benchmark: real TLS server, set SVWIN_TLS_BENCH_ADDR/SNI"]
    async fn tls_real_server_benchmark() {
        let Ok(addr) = std::env::var("SVWIN_TLS_BENCH_ADDR") else {
            return;
        };
        let sni = std::env::var("SVWIN_TLS_BENCH_SNI").expect("SVWIN_TLS_BENCH_SNI");
        let rounds: usize = std::env::var("SVWIN_TLS_BENCH_ROUNDS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(1000);
        let addr = tokio::net::lookup_host(&addr)
            .await
            .expect("resolve SVWIN_TLS_BENCH_ADDR")
            .next()
            .expect("no address for SVWIN_TLS_BENCH_ADDR");
        let opts = TlsClientOptions {
            server_name: Some(sni.clone()),
            ..TlsClientOptions::default()
        };
        let store = session::store_for(addr, &sni, &opts.alpn);

        for (label, cold) in [
            ("before (full handshake)", true),
            ("after (resumption)", false),
        ] {
            store.clear();
            let cpu_start = cpu_time();
            let mut samples = Vec::with_capacity(rounds);
            let mut resumed = 0usize;
            let mut failures = 0usize;
            for _ in 0..rounds {
                if cold {
                    store.clear();
                }
                // Space reconnects: a tight reconnect loop gets reset by the
                // path under test and stops measuring the handshake.
                tokio::time::sleep(Duration::from_millis(10)).await;
                let tcp = TcpStream::connect(addr).await.expect("tcp connect");
                let started = Instant::now();
                // Bound a handshake that the path may leave hanging; a real
                // caller has the 10 s transport deadline.
                let handshake =
                    tokio::time::timeout(Duration::from_secs(5), connect_tls(tcp, &opts)).await;
                match handshake {
                    Ok(Ok(mut stream)) => {
                        samples.push(started.elapsed());
                        if stream.get_ref().1.handshake_kind() == Some(HandshakeKind::Resumed) {
                            resumed += 1;
                        }
                        // Let rustls process the post-handshake
                        // NewSessionTicket before the connection is dropped:
                        // a real proxy connection carries data.
                        let _ = stream
                            .write_all(b"GET / HTTP/1.1\r\nHost: bench\r\n\r\n")
                            .await;
                        let mut buf = [0u8; 64];
                        let _ = stream.read(&mut buf).await;
                    }
                    Ok(Err(err)) => {
                        failures += 1;
                        eprintln!("connect failed: {err}");
                    }
                    Err(_) => {
                        failures += 1;
                        eprintln!("connect timed out");
                    }
                }
            }
            let cpu = cpu_time() - cpu_start;
            samples.sort();
            println!(
                "{label}: n={rounds} resumed={resumed} failed={failures} cache={:?} p50={:?} p95={:?} p99={:?} cpu_total={:?}",
                store.stats(),
                percentile(&samples, 0.50),
                percentile(&samples, 0.95),
                percentile(&samples, 0.99),
                cpu,
            );
        }
    }

    /// 1000 handshakes with and without the session cache against a local
    /// TLS 1.3 server. Run in release:
    /// `cargo test --release -p svwin-transport --lib tls_resumption_benchmark -- --ignored --nocapture`
    #[tokio::test]
    #[ignore = "benchmark: 1000 TLS handshakes"]
    async fn tls_resumption_benchmark() {
        const ROUNDS: usize = 1000;
        let (cert, key) = generate_cert("localhost");
        let addr = spawn_echo_server(server_config(cert.clone(), key, 4)).await;
        let store = session::store_for(addr, "localhost", &[]);
        let config = client_config_for(cert, store.clone());

        for (label, cold) in [
            ("before (full handshake)", true),
            ("after (resumption)", false),
        ] {
            store.clear();
            let cpu_start = cpu_time();
            let mut samples = Vec::with_capacity(ROUNDS);
            let mut resumed = 0usize;
            for _ in 0..ROUNDS {
                if cold {
                    store.clear();
                }
                let started = Instant::now();
                let mut stream = connect(addr, config.clone()).await;
                roundtrip(&mut stream).await;
                samples.push(started.elapsed());
                if handshake_kind(&stream) == Some(HandshakeKind::Resumed) {
                    resumed += 1;
                }
            }
            let cpu = cpu_time() - cpu_start;
            samples.sort();
            println!(
                "{label}: n={ROUNDS} resumed={resumed} p50={:?} p95={:?} p99={:?} cpu_total={:?} cpu_per_conn={:?}",
                percentile(&samples, 0.50),
                percentile(&samples, 0.95),
                percentile(&samples, 0.99),
                cpu,
                cpu / ROUNDS as u32,
            );
        }
    }

    /// T236 measurement: the *first* dial after a process restart.
    /// "Before" = fresh cache + empty file (full handshake, the old
    /// behaviour); "after" = fresh cache + the file a previous process
    /// left behind (disk-loaded resumption). Counts handshake bytes in
    /// both directions, wall time and process CPU per dial.
    /// Run: `cargo test --release -p svwin-transport --lib tls_persist_restart_benchmark -- --ignored --nocapture`
    #[tokio::test]
    #[ignore = "benchmark: first-dial-after-restart with/without persisted tickets"]
    async fn tls_persist_restart_benchmark() {
        const TRIALS: usize = 20;
        let (cert, key) = generate_cert("localhost");
        let addr = spawn_echo_server(server_config(cert.clone(), key, 4)).await;
        let ep_key = session::EndpointKey::new(addr, "localhost", &[], None);
        let (dir, path) = temp_ticket_path("bench");
        let name = ServerName::try_from("localhost").expect("server name");

        async fn counted_dial(
            addr: SocketAddr,
            name: ServerName<'static>,
            config: Arc<ClientConfig>,
        ) -> (
            tokio_rustls::client::TlsStream<CountingStream>,
            u64,
            Duration,
        ) {
            let tcp = TcpStream::connect(addr).await.expect("tcp connect");
            let read_bytes = Arc::new(AtomicU64::new(0));
            let written_bytes = Arc::new(AtomicU64::new(0));
            let counting = CountingStream {
                inner: tcp,
                read_bytes: Arc::clone(&read_bytes),
                written_bytes: Arc::clone(&written_bytes),
            };
            let started = Instant::now();
            let stream = TlsConnector::from(config)
                .connect(name, counting)
                .await
                .expect("handshake");
            let elapsed = started.elapsed();
            let bytes = read_bytes.load(Ordering::Relaxed) + written_bytes.load(Ordering::Relaxed);
            (stream, bytes, elapsed)
        }

        fn persist_cache(path: std::path::PathBuf) -> session::SessionCache {
            session::SessionCache::with_persist_path(
                session::DEFAULT_TTL,
                session::MAX_TICKETS_PER_ENDPOINT,
                session::MAX_ENDPOINTS,
                Some(path),
            )
        }

        // Before: no file -> every first dial is a full handshake.
        let mut before_bytes = Vec::with_capacity(TRIALS);
        let mut before_times = Vec::with_capacity(TRIALS);
        let mut before_cpu_total = Duration::ZERO;
        for _ in 0..TRIALS {
            let _ = std::fs::remove_file(&path);
            let cache = persist_cache(path.clone());
            let config = client_config_for(cert.clone(), cache.store(ep_key.clone()));
            let cpu_start = cpu_time();
            let (mut stream, bytes, elapsed) = counted_dial(addr, name.clone(), config).await;
            before_cpu_total += cpu_time() - cpu_start;
            assert_eq!(
                stream.get_ref().1.handshake_kind(),
                Some(HandshakeKind::Full)
            );
            before_bytes.push(bytes);
            before_times.push(elapsed);
            stream.write_all(b"ping").await.expect("write");
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.expect("read echo");
        }
        let before_cpu = before_cpu_total / TRIALS as u32;

        // After: seed the file in a throwaway cache, drop it (restart),
        // measure the first dial of the new cache. CPU is sampled only
        // around that dial (the seed handshake is not part of it).
        let mut after_bytes = Vec::with_capacity(TRIALS);
        let mut after_times = Vec::with_capacity(TRIALS);
        let mut after_cpu_total = Duration::ZERO;
        for _ in 0..TRIALS {
            let _ = std::fs::remove_file(&path);
            {
                let cache = persist_cache(path.clone());
                let config = client_config_for(cert.clone(), cache.store(ep_key.clone()));
                let mut seed = connect(addr, config).await;
                roundtrip(&mut seed).await;
            }
            let cache = persist_cache(path.clone());
            let config = client_config_for(cert.clone(), cache.store(ep_key.clone()));
            let cpu_start = cpu_time();
            let (mut stream, bytes, elapsed) = counted_dial(addr, name.clone(), config).await;
            after_cpu_total += cpu_time() - cpu_start;
            assert_eq!(
                stream.get_ref().1.handshake_kind(),
                Some(HandshakeKind::Resumed),
                "post-restart dial must resume"
            );
            after_bytes.push(bytes);
            after_times.push(elapsed);
            stream.write_all(b"ping").await.expect("write");
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.expect("read echo");
        }
        let after_cpu = after_cpu_total / TRIALS as u32;

        before_times.sort();
        after_times.sort();
        let mean = |xs: &[u64]| xs.iter().sum::<u64>() / xs.len().max(1) as u64;
        println!(
            "T236 first-dial-after-restart: trials={TRIALS}\n\
             before(full):    bytes={} p50={:?} cpu/dial={:?}\n\
             after(resumed):  bytes={} p50={:?} cpu/dial={:?}\n\
             saved:           {} bytes/dial",
            mean(&before_bytes),
            percentile(&before_times, 0.50),
            before_cpu,
            mean(&after_bytes),
            percentile(&after_times, 0.50),
            after_cpu,
            mean(&before_bytes).saturating_sub(mean(&after_bytes)),
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn pooled_buffer_is_reused_zeroed_and_counted() {
        let pool = TlsBufferPool::new(4, 4096);
        let ptr = {
            let mut first = pool.acquire(1024);
            assert_eq!(first.len(), 1024);
            assert!(first.iter().all(|byte| *byte == 0));
            first.fill(0xFF);
            first.as_ptr()
        };
        let stats = pool.stats();
        assert_eq!(stats.in_use, 0);
        assert_eq!(stats.idle, 1);
        assert_eq!(stats.allocated, 1);

        let second = pool.acquire(1024);
        assert_eq!(second.as_ptr(), ptr, "same allocation reused");
        assert!(
            second.iter().all(|byte| *byte == 0),
            "previous connection's bytes are zeroed on return"
        );
        let stats = pool.stats();
        assert_eq!(stats.reused, 1);
        assert_eq!(stats.allocated, 1);
        assert_eq!(stats.in_use, 1);
        drop(second);
        assert_eq!(pool.stats().in_use, 0);
    }

    #[test]
    fn pooled_buffer_boundaries_and_discards() {
        let pool = TlsBufferPool::new(1, 16);
        // Zero length is a valid checkout and is not retained.
        let empty = pool.acquire(0);
        assert!(empty.is_empty());
        drop(empty);
        assert_eq!(pool.stats().idle, 0);
        assert_eq!(pool.stats().discarded, 1);

        // Oversized capacity is discarded, not pooled.
        let big = pool.acquire(1024);
        drop(big);
        assert_eq!(pool.stats().idle, 0);
        assert_eq!(pool.stats().discarded, 2);

        // Idle cap: second returned buffer is discarded.
        let a = pool.acquire(16);
        let b = pool.acquire(16);
        drop(a);
        drop(b);
        let stats = pool.stats();
        assert_eq!(stats.idle, 1);
        assert_eq!(stats.in_use, 0);
        assert!(stats.discarded >= 3);
    }

    #[test]
    fn pooled_buffers_concurrent_acquire_drop_no_leak() {
        use std::sync::Arc as StdArc;

        let pool = StdArc::new(TlsBufferPool::new(8, 4096));
        let workers: Vec<_> = (0..8)
            .map(|_| {
                let pool = StdArc::clone(&pool);
                std::thread::spawn(move || {
                    for _ in 0..2000 {
                        let mut buf = pool.acquire(512);
                        buf.fill(0xAB);
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().expect("worker panicked");
        }
        let stats = pool.stats();
        assert_eq!(stats.in_use, 0, "checked-out buffers leaked");
        assert_eq!(stats.allocated + stats.reused, 8 * 2000);
        assert!(stats.idle <= 8);
    }

    #[test]
    fn global_pool_serves_tls_buffer_size() {
        let mut buf = global_tls_buffer_pool().acquire(TLS_BUFFER_SIZE);
        assert_eq!(buf.len(), 64 * 1024);
        assert_eq!(buf.capacity(), 64 * 1024);
        buf.fill(0x11);
        drop(buf);
        let again = global_tls_buffer_pool().acquire(TLS_BUFFER_SIZE);
        assert!(again.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn ip_server_names_are_valid_certificate_names() {
        let opts = TlsClientOptions {
            server_name: Some("192.0.2.10".to_owned()),
            ..TlsClientOptions::default()
        };
        let name = server_name(&opts).expect("an IP is a valid certificate name");
        assert!(matches!(name, ServerName::IpAddress(_)));
        // A bare IPv6 literal is a certificate name too (no SNI is sent for
        // it); the bracketed URI form is not a server name.
        let opts = TlsClientOptions {
            server_name: Some("2001:db8::1".to_owned()),
            ..TlsClientOptions::default()
        };
        let name = server_name(&opts).expect("an IPv6 literal is a valid certificate name");
        assert!(matches!(
            name,
            ServerName::IpAddress(rustls::pki_types::IpAddr::V6(_))
        ));
        let opts = TlsClientOptions {
            server_name: Some("[::1]".to_owned()),
            ..TlsClientOptions::default()
        };
        assert!(server_name(&opts).is_err(), "bracketed IPv6 is not a name");
    }

    /// The proxy path never sends early data: resumption is 1-RTT only,
    /// because a replayed proxy request has no application-level replay
    /// protection (the ticket store is single-use client-side, but the
    /// server is the authority on the ticket).
    #[test]
    fn resumption_never_enables_early_data() {
        let store = session::test_store(Duration::from_secs(3600));
        let resuming = client_config(&TlsClientOptions::default(), Trust::Platform, Some(store))
            .expect("resuming config");
        assert!(
            !resuming.enable_early_data,
            "0-RTT must stay disabled on the resuming TLS path"
        );
        let full = client_config(&TlsClientOptions::default(), Trust::Platform, None)
            .expect("no-resumption config");
        assert!(!full.enable_early_data);
    }

    #[test]
    fn a_missing_server_name_is_still_an_error() {
        let error = server_name(&TlsClientOptions::default()).expect_err("name required");
        assert!(matches!(error, TlsError::InvalidServerName(_)));
    }
}

#[cfg(test)]
mod transient_tests {
    use super::TlsError;

    #[test]
    fn transport_io_failures_are_transient_but_verdicts_are_not() {
        for kind in [
            std::io::ErrorKind::UnexpectedEof,
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::BrokenPipe,
            std::io::ErrorKind::TimedOut,
        ] {
            assert!(
                TlsError::Io(std::io::Error::from(kind)).is_transient(),
                "{kind:?} must be retryable"
            );
        }
        assert!(
            !TlsError::Io(std::io::Error::from(std::io::ErrorKind::InvalidData)).is_transient()
        );
        assert!(!TlsError::RealityDecoy.is_transient());
        assert!(!TlsError::RealityInvalid.is_transient());
    }
}
