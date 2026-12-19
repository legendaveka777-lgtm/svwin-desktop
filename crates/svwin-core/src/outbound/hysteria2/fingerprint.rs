//! QUIC transport-parameter fingerprints for the Hysteria2 outbound.
//!
//! DPI that looks at the QUIC transport parameters (RFC 9000 §18) can tell
//! stock `quinn` apart from a browser. This module rewrites the parameters
//! `quinn` advertises so the client hello looks like Chrome or Firefox.
//!
//! The values are not guesses: they were read from the decrypted client
//! Initial packets captured from real browsers (Chrome 153, Firefox 153 ESR,
//! the same captures hysteria uses in `extras/sniff/testdata`):
//!
//! | Parameter | Chrome 153 | Firefox 153 ESR | `quinn` default |
//! |---|---|---|---|
//! | `max_idle_timeout` | 30 s | 30 s | 30 s |
//! | `initial_max_data` | 15 MB | 24 MB | 1.25 MB |
//! | `initial_max_stream_data_*` | 6 MB | 12 MB / 1 MB / 1 MB | 1.25 MB |
//! | `initial_max_streams_bidi` | 100 | 100 | 100 |
//! | `initial_max_streams_uni` | 103 | 100 | 100 |
//! | `max_udp_payload_size` | 1472 | omitted (65527) | 1472 |
//! | `max_ack_delay` | omitted (25 ms) | 20 ms | omitted (25 ms) |
//! | `active_connection_id_limit` | omitted (2) | 8 | 5 |
//! | `max_datagram_frame_size` | 65536 | 65535 | 65535 |
//!
//! Not reproducible through `quinn`'s configuration API: Firefox's 20 ms
//! `max_ack_delay`, Firefox's per-stream window split, the 8-entry
//! `active_connection_id_limit`, Chrome's 65536 datagram frame size and the
//! zero-length source connection ID. `quinn` also always sends
//! `min_ack_delay`, which neither browser sends. `docs/parity-quic.md` lists
//! these as known gaps; everything else above is applied.

use std::fmt;

use quinn::{EndpointConfig, TransportConfig, VarInt};

use super::IDLE_TIMEOUT;

/// Chrome's `initial_max_stream_data_*` (6 MB).
const CHROME_STREAM_WINDOW: u32 = 6 * 1024 * 1024;
/// Chrome's `initial_max_data` (15 MB).
const CHROME_CONNECTION_WINDOW: u32 = 15 * 1024 * 1024;
/// Chrome's `initial_max_streams_bidi`.
const CHROME_BIDI_STREAMS: u32 = 100;
/// Chrome's `initial_max_streams_uni`.
const CHROME_UNI_STREAMS: u32 = 103;
/// Chrome's `max_udp_payload_size`.
const CHROME_MAX_UDP_PAYLOAD: u16 = 1472;
/// Chrome's initial packet size (`chromeInitialPacketSize` in hysteria).
const CHROME_INITIAL_MTU: u16 = 1250;
/// Chrome's `max_datagram_frame_size` (advertised as 65535 by `quinn`, which
/// clamps the value to `u16::MAX`).
const CHROME_DATAGRAM_FRAME: usize = 65536;

/// Firefox's `initial_max_stream_data_bidi_local` (12 MB). `quinn` has one
/// stream window for all three parameters; bidi_local is the one that governs
/// the download direction of a client-opened stream, so it wins over the 1 MB
/// bidi_remote/uni values.
const FIREFOX_STREAM_WINDOW: u32 = 12 * 1024 * 1024;
/// Firefox's `initial_max_data` (24 MB).
const FIREFOX_CONNECTION_WINDOW: u32 = 24 * 1024 * 1024;
/// Firefox's `initial_max_streams_bidi`.
const FIREFOX_BIDI_STREAMS: u32 = 100;
/// Firefox's `initial_max_streams_uni`.
const FIREFOX_UNI_STREAMS: u32 = 100;
/// Firefox's `max_datagram_frame_size`.
const FIREFOX_DATAGRAM_FRAME: usize = 65535;
/// Firefox's `max_udp_payload_size` is the protocol default, which it omits.
const FIREFOX_MAX_UDP_PAYLOAD: u16 = 65527;
/// Size of the Firefox client Initial datagram in the capture.
const FIREFOX_INITIAL_MTU: u16 = 1252;

/// QUIC transport-parameter profile of the Hysteria2 client.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum QuicFingerprint {
    /// `quinn`'s own parameters (hysteria's receive windows, no imitation).
    #[default]
    None,
    /// Chrome's transport parameters, plus a 1250-byte Initial packet.
    Chrome,
    /// Firefox's transport parameters, plus a 1252-byte Initial packet.
    Firefox,
}

impl QuicFingerprint {
    /// Parses a configuration value: `chrome`, `firefox` or `none`
    /// (case-insensitive; an empty value means `none`).
    pub fn parse(value: &str) -> Result<Self, FingerprintError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "none" => Ok(Self::None),
            "chrome" => Ok(Self::Chrome),
            "firefox" => Ok(Self::Firefox),
            other => Err(FingerprintError(other.to_owned())),
        }
    }

    /// Configuration value of this profile.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Chrome => "chrome",
            Self::Firefox => "firefox",
        }
    }

    /// Applies the profile to the transport and endpoint configuration.
    ///
    /// `None` leaves every parameter at the Hysteria2 defaults set by
    /// [`super::Hysteria2Outbound::transport_config`].
    pub(crate) fn apply(self, transport: &mut TransportConfig, endpoint: &mut EndpointConfig) {
        match self {
            Self::None => return,
            Self::Chrome => {
                transport.stream_receive_window(VarInt::from_u32(CHROME_STREAM_WINDOW));
                transport.receive_window(VarInt::from_u32(CHROME_CONNECTION_WINDOW));
                transport.max_concurrent_bidi_streams(VarInt::from_u32(CHROME_BIDI_STREAMS));
                transport.max_concurrent_uni_streams(VarInt::from_u32(CHROME_UNI_STREAMS));
                transport.initial_mtu(CHROME_INITIAL_MTU);
                transport.datagram_receive_buffer_size(Some(CHROME_DATAGRAM_FRAME));
            }
            Self::Firefox => {
                transport.stream_receive_window(VarInt::from_u32(FIREFOX_STREAM_WINDOW));
                transport.receive_window(VarInt::from_u32(FIREFOX_CONNECTION_WINDOW));
                transport.max_concurrent_bidi_streams(VarInt::from_u32(FIREFOX_BIDI_STREAMS));
                transport.max_concurrent_uni_streams(VarInt::from_u32(FIREFOX_UNI_STREAMS));
                transport.initial_mtu(FIREFOX_INITIAL_MTU);
                transport.datagram_receive_buffer_size(Some(FIREFOX_DATAGRAM_FRAME));
            }
        }
        transport.max_idle_timeout(idle_timeout());
        self.apply_endpoint(endpoint);
    }

    /// Applies the endpoint-level part of the profile: `max_udp_payload_size`
    /// and the QUIC-bit grease flag.
    pub(crate) fn apply_endpoint(self, endpoint: &mut EndpointConfig) {
        match self {
            Self::None => {}
            Self::Chrome => {
                // Chrome does not send the grease_quic_bit parameter.
                endpoint.grease_quic_bit(false);
                let _ = endpoint.max_udp_payload_size(CHROME_MAX_UDP_PAYLOAD);
            }
            Self::Firefox => {
                endpoint.grease_quic_bit(false);
                let _ = endpoint.max_udp_payload_size(FIREFOX_MAX_UDP_PAYLOAD);
            }
        }
    }
}

impl fmt::Display for QuicFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Unknown QUIC fingerprint name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown QUIC fingerprint {0:?} (expected chrome, firefox or none)")]
pub struct FingerprintError(pub String);

/// The shared 30-second idle timeout as a `quinn` value.
fn idle_timeout() -> Option<quinn::IdleTimeout> {
    quinn::IdleTimeout::try_from(IDLE_TIMEOUT).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn configs(fingerprint: QuicFingerprint) -> (TransportConfig, EndpointConfig) {
        let mut transport = TransportConfig::default();
        let mut endpoint = EndpointConfig::default();
        fingerprint.apply(&mut transport, &mut endpoint);
        (transport, endpoint)
    }

    #[test]
    fn parses_names() {
        assert_eq!(
            QuicFingerprint::parse("chrome"),
            Ok(QuicFingerprint::Chrome)
        );
        assert_eq!(
            QuicFingerprint::parse(" Firefox "),
            Ok(QuicFingerprint::Firefox)
        );
        assert_eq!(QuicFingerprint::parse(""), Ok(QuicFingerprint::None));
        assert_eq!(QuicFingerprint::parse("none"), Ok(QuicFingerprint::None));
        assert!(QuicFingerprint::parse("safari").is_err());
    }

    #[test]
    fn chrome_matches_captured_parameters() {
        let (transport, endpoint) = configs(QuicFingerprint::Chrome);
        let debug = format!("{transport:?}");
        for expected in [
            "stream_receive_window: 6291456",
            "receive_window: 15728640",
            "max_concurrent_bidi_streams: 100",
            "max_concurrent_uni_streams: 103",
            "max_idle_timeout: Some(30000)",
            "initial_mtu: 1250",
        ] {
            assert!(debug.contains(expected), "missing {expected} in {debug}");
        }
        assert_eq!(endpoint.get_max_udp_payload_size(), 1472);
    }

    #[test]
    fn firefox_matches_captured_parameters() {
        let (transport, endpoint) = configs(QuicFingerprint::Firefox);
        let debug = format!("{transport:?}");
        for expected in [
            "stream_receive_window: 12582912",
            "receive_window: 25165824",
            "max_concurrent_bidi_streams: 100",
            "max_concurrent_uni_streams: 100",
            "max_idle_timeout: Some(30000)",
            "initial_mtu: 1252",
        ] {
            assert!(debug.contains(expected), "missing {expected} in {debug}");
        }
        assert_eq!(endpoint.get_max_udp_payload_size(), 65527);
    }

    #[test]
    fn none_keeps_quinn_defaults() {
        let (transport, endpoint) = configs(QuicFingerprint::None);
        let debug = format!("{transport:?}");
        assert!(debug.contains("stream_receive_window: 1250000"), "{debug}");
        assert_eq!(endpoint.get_max_udp_payload_size(), 1472);
    }
}
