//! Protection of outbound sockets from the VPN tunnel itself.
//!
//! On Android the tunnel routes `0.0.0.0/0` into our own TUN device, so every
//! socket the core opens to the outside world (TCP to a proxy or target, UDP to
//! a DNS upstream) must be excluded from the tunnel with
//! `VpnService.protect(fd)`. Without it the kernel sends the socket's packets
//! back into the TUN, the stack relays them to another outbound socket, and the
//! connection loops instead of reaching the network.
//!
//! The trait lives in this crate (and not in `svwin-core`) because DNS upstream
//! sockets are created here too; `svwin-core` re-exports it for convenience.
//! Host builds and tests use [`NoopProtector`].

use std::fmt;
use std::os::fd::RawFd;
use std::sync::Arc;

use thiserror::Error;

/// Error returned when a socket could not be excluded from the tunnel.
///
/// The caller must close the socket and fail the connection: continuing would
/// send traffic into the tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("cannot protect socket fd {fd}: {message}")]
pub struct ProtectError {
    /// Descriptor that failed to be protected.
    pub fd: RawFd,
    /// Human-readable reason; never contains payload or secrets.
    pub message: String,
}

impl ProtectError {
    /// Creates an error for `fd` with `message`.
    pub fn new(fd: RawFd, message: impl Into<String>) -> Self {
        Self {
            fd,
            message: message.into(),
        }
    }
}

/// Excludes a socket from the VPN tunnel.
///
/// Implementations must be thread-safe: sockets are created on many tokio
/// worker threads.
pub trait SocketProtector: Send + Sync + fmt::Debug + 'static {
    /// Protects `fd`, returning an error when the platform refuses.
    ///
    /// # Errors
    ///
    /// [`ProtectError`] when the platform cannot exclude the descriptor; the
    /// caller must close the socket.
    fn protect(&self, fd: RawFd) -> Result<(), ProtectError>;
}

/// Shared handle to a protector.
pub type SharedProtector = Arc<dyn SocketProtector>;

/// Protector for hosts and tests: does nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopProtector;

impl SocketProtector for NoopProtector {
    fn protect(&self, _fd: RawFd) -> Result<(), ProtectError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noop_accepts_any_fd() {
        for fd in [0, 1, 42, -1] {
            assert_eq!(NoopProtector.protect(fd), Ok(()));
        }
    }

    #[test]
    fn protect_error_display_contains_fd_and_reason() {
        let error = ProtectError::new(7, "VpnService.protect returned false");
        assert_eq!(error.fd, 7);
        let text = error.to_string();
        assert!(text.contains("fd 7"), "{text}");
        assert!(text.contains("returned false"), "{text}");
    }
}
