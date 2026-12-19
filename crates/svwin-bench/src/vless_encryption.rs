//! Loopback harness for the *production* VLESS Encryption implementation.
//!
//! `svwin-core`'s `outbound::vless::encryption` is the module under test
//! (T151). It is client-side only; the protocol-faithful server lives in the
//! same module behind the `bench-server` feature, so the benchmarks drive the
//! real client handshake against the reference server instead of a replica.
//!
//! ```text
//! T155 bench → ClientInstance::handshake(duplex) ⇄ ServerInstance::handshake(duplex)
//! ```
//!
//! Every dial runs over an in-memory `tokio::io::duplex`, so the measured cost
//! is the module's own crypto and framing, not a socket.
//!
//! The default padding schedule (`100-111-1111.75-0-111.50-0-3333`) sleeps for
//! 0–111 ms between fragments, which dominates any CPU measurement. Until
//! T151 removes those pauses, the harness pins a single deterministic 35-byte
//! padding block with no gaps ([`NO_GAP_PADDING`]); this is a legal schedule
//! and changes nothing else in the handshake.

use std::sync::Arc;
use std::time::Duration;

use svwin_core::outbound::vless::encryption::server::{ServerInstance, ServerKey};
use svwin_core::outbound::vless::encryption::{
    ClientInstance, EncryptedStream, EncryptionConfig, EncryptionError, Rtt, XorMode,
};
use tokio::io::{AsyncWriteExt, DuplexStream};

/// One 35-byte padding block (`100%` probability, min = max = 35), no gaps.
/// The first triple must be at least `35` by protocol (`18 + 16 + 1`).
pub const NO_GAP_PADDING: &str = "100-35-35";

/// Duplex capacity: one full record plus headers fit without backpressure.
pub const DUPLEX_CAPACITY: usize = 64 * 1024;

/// Ticket lifetime handed out by the reference server; `0` disables 0-RTT.
const TICKET_SECONDS: u32 = 600;

/// A client instance and the reference server it dials.
#[derive(Clone)]
pub struct Loopback {
    pub server: Arc<ServerInstance>,
    pub client: ClientInstance,
    rtt: Rtt,
}

impl Loopback {
    /// Builds one ML-KEM-768 long-term key on each side and lets the module
    /// pick the record cipher (AES-256-GCM when the CPU has AES).
    pub fn new(rtt: Rtt) -> Self {
        Self::build(rtt, None)
    }

    /// Same, with the record AEAD pinned, so both cipher paths can be
    /// measured on one machine. The reference server auto-detects the cipher
    /// on the first record, so no server-side hint is needed.
    pub fn new_with_cipher(rtt: Rtt, use_aes: bool) -> Self {
        Self::build(rtt, Some(use_aes))
    }

    fn build(rtt: Rtt, use_aes: Option<bool>) -> Self {
        let server = Arc::new(
            ServerInstance::new(
                vec![ServerKey::new_mlkem()],
                XorMode::Native,
                TICKET_SECONDS,
                NO_GAP_PADDING,
            )
            .expect("server config"),
        );
        let config = EncryptionConfig::from_parts(
            server.keys_public().to_vec(),
            XorMode::Native,
            rtt,
            NO_GAP_PADDING,
        )
        .expect("client config");
        let client = match use_aes {
            Some(use_aes) => ClientInstance::new_with_cipher(config, use_aes),
            None => ClientInstance::new(config),
        }
        .expect("client instance");
        Self {
            server,
            client,
            rtt,
        }
    }

    /// Server half of one handshake, ready to be spawned.
    pub async fn server_handshake(
        &self,
        stream: DuplexStream,
    ) -> Result<EncryptedStream<DuplexStream>, EncryptionError> {
        self.server.handshake(stream).await
    }

    /// Client half of one complete dial.
    ///
    /// The 0-RTT client defers the whole `clientHello` (relays, ticket) to the
    /// first record, so the server handshake only finishes once the client
    /// writes something. The 1-RTT handshake sends it itself.
    pub async fn client_handshake(
        &self,
        stream: DuplexStream,
    ) -> Result<EncryptedStream<DuplexStream>, EncryptionError> {
        let mut stream = self.client.handshake(stream).await?;
        if self.rtt == Rtt::Zero {
            stream.write_all(&[0u8]).await?;
            AsyncWriteExt::flush(&mut stream).await?;
        }
        Ok(stream)
    }

    /// Number of 0-RTT ticket replays the server has accepted so far.
    pub fn zero_rtt_count(&self) -> usize {
        self.server.zero_rtt_count()
    }

    /// One complete full (1-RTT) dial, ignoring any cached ticket.
    ///
    /// A 0-RTT ticket is single-use, so a measured replay must be preceded by
    /// a dial that issues a fresh one; timing the replay alone needs this.
    pub async fn connect_full(
        &self,
    ) -> (EncryptedStream<DuplexStream>, EncryptedStream<DuplexStream>) {
        let (client_io, server_io) = tokio::io::duplex(DUPLEX_CAPACITY);
        let server = Arc::clone(&self.server);
        let server = tokio::spawn(async move { server.handshake(server_io).await });
        let client = self
            .client
            .handshake_full(client_io)
            .await
            .expect("client full handshake");
        let server = server
            .await
            .expect("server task")
            .expect("server handshake");
        (client, server)
    }

    /// One complete dial with both halves polled by the caller, so a blocking
    /// task can own the whole handshake (no work left on a runtime worker).
    pub async fn connect_inline(
        &self,
    ) -> (EncryptedStream<DuplexStream>, EncryptedStream<DuplexStream>) {
        let (client_io, server_io) = tokio::io::duplex(DUPLEX_CAPACITY);
        let (client, server) = tokio::join!(
            self.client_handshake(client_io),
            self.server.handshake(server_io),
        );
        (
            client.expect("client handshake"),
            server.expect("server handshake"),
        )
    }

    /// One complete dial: client handshake, server on a runtime worker.
    pub async fn connect(&self) -> (EncryptedStream<DuplexStream>, EncryptedStream<DuplexStream>) {
        let (client_io, server_io) = tokio::io::duplex(DUPLEX_CAPACITY);
        let server = Arc::clone(&self.server);
        let server = tokio::spawn(async move { server.handshake(server_io).await });
        let client = self
            .client_handshake(client_io)
            .await
            .expect("client handshake");
        let server = server
            .await
            .expect("server task")
            .expect("server handshake");
        (client, server)
    }
}

/// Thread CPU clock. The 1-RTT cost in `docs/research/vless-encryption.md` is
/// client *CPU* time: the server half runs on another worker, so wall time
/// would add the peer's latency to the number.
pub struct CpuClock {
    #[cfg(unix)]
    start: libc::timespec,
    #[cfg(not(unix))]
    start: std::time::Instant,
}

impl CpuClock {
    pub fn start() -> Self {
        #[cfg(unix)]
        {
            let mut start = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: `clock_gettime` only writes the provided timespec.
            unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut start) };
            Self { start }
        }
        #[cfg(not(unix))]
        {
            // No portable thread CPU clock: wall time on the calling thread.
            Self {
                start: std::time::Instant::now(),
            }
        }
    }

    #[cfg(unix)]
    pub fn elapsed(&self) -> Duration {
        let mut end = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `clock_gettime` only writes the provided timespec.
        unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut end) };
        let secs = end.tv_sec - self.start.tv_sec;
        let nanos = end.tv_nsec - self.start.tv_nsec;
        Duration::from_nanos((secs * 1_000_000_000 + nanos).max(0) as u64)
    }

    #[cfg(not(unix))]
    pub fn elapsed(&self) -> Duration {
        self.start.elapsed()
    }
}
