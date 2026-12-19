//! Shared QUIC transport tuning for the Hysteria2 and TUIC outbounds.
//!
//! The defaults `quinn` ships with target a generic server on an unknown
//! path: a 1200-byte initial MTU (one slow-start round of path-MTU discovery
//! to reach 1500) and a 333 ms initial RTT (the worst-case handshake the CC
//! and pacer budget for). A proxy client on a mobile link with a 1500-byte
//! path does better with both values closer to reality:
//!
//! - [`QUIC_MTU`] is the UDP payload of a 1500-byte path minus the IPv4/IPv6
//!   and UDP headers, with headroom for tunnel encapsulation. It skips the
//!   PMTUD ramp without risking black holes, because `quinn` still lowers the
//!   MTU on repeated loss ([`MIN_MTU`] bounds that).
//! - [`INITIAL_RTT`] is the RTT the CC/pacer assume until the first sample;
//!   100 ms is the order of a mobile path, and it keeps the initial cwnd
//!   drain (pacing) from being spread over a third of a second.
//! - segmentation offload (GSO) is enabled explicitly. `quinn-proto` defaults
//!   it on, but the value travels in `TransportConfig`, and a future default
//!   flip would silently cost ~30% of QUIC throughput, so the two outbounds
//!   pin it.
//!
//! Pacing itself has no `TransportConfig` switch in `quinn` 0.11: the
//! token-bucket pacer in `quinn-proto::connection::pacing` is always active
//! and derives its rate from the congestion window, the MTU and the
//! smoothed RTT. Tuning `initial_rtt`/MTU is what tunes the pacer at
//! connection start; the congestion controller (BBR by default) takes over
//! after the first RTT sample.

use std::time::Duration;

use quinn::{EndpointConfig, TransportConfig};

/// UDP payload size for a 1500-byte path: 1500 - 20 (IPv4) - 8 (UDP) = 1472,
/// minus headroom for encapsulation (WireGuard, TUN, salamander).
pub const QUIC_MTU: u16 = 1460;

/// Smallest UDP payload QUIC permits (RFC 9000 §14.1). `quinn` also floors
/// `initial_mtu` at this value, so a black-holed path can always fall back.
pub const MIN_MTU: u16 = 1200;

/// RTT assumed before the first RTT sample.
pub const INITIAL_RTT: Duration = Duration::from_millis(100);

/// Transport-side tuning: MTU bounds, initial RTT, GSO.
///
/// `overhead` is the number of bytes a lower layer adds to every QUIC
/// datagram (the salamander obfuscation prefix, [super::obfs::SALT_LEN]); it
/// is subtracted from the QUIC MTU so the *UDP* payload still fits the path.
pub(crate) fn apply_transport(transport: &mut TransportConfig, overhead: u16) {
    let mtu = mtu(overhead);
    transport.initial_mtu(mtu);
    transport.min_mtu(MIN_MTU);
    transport.initial_rtt(INITIAL_RTT);
    transport.enable_segmentation_offload(true);
}

/// Endpoint-side tuning: the largest datagram accepted from the peer, which
/// must fit the same path budget.
pub(crate) fn apply_endpoint(endpoint: &mut EndpointConfig, overhead: u16) {
    let _ = endpoint.max_udp_payload_size(mtu(overhead));
}

fn mtu(overhead: u16) -> u16 {
    QUIC_MTU.saturating_sub(overhead).max(MIN_MTU)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tuned(overhead: u16) -> (TransportConfig, EndpointConfig) {
        let mut transport = TransportConfig::default();
        let mut endpoint = EndpointConfig::default();
        apply_transport(&mut transport, overhead);
        apply_endpoint(&mut endpoint, overhead);
        (transport, endpoint)
    }

    #[test]
    fn sets_mtu_pacing_and_segmentation() {
        let (transport, endpoint) = tuned(0);
        let debug = format!("{transport:?}");
        for expected in [
            "initial_mtu: 1460",
            "min_mtu: 1200",
            "initial_rtt: 100ms",
            "enable_segmentation_offload: true",
        ] {
            assert!(debug.contains(expected), "missing {expected} in {debug}");
        }
        assert_eq!(endpoint.get_max_udp_payload_size(), u64::from(QUIC_MTU));
    }

    #[test]
    fn encapsulation_overhead_is_subtracted() {
        let (transport, endpoint) = tuned(8);
        let debug = format!("{transport:?}");
        assert!(debug.contains("initial_mtu: 1452"), "{debug}");
        assert_eq!(endpoint.get_max_udp_payload_size(), 1452);
    }

    #[test]
    fn overhead_never_drops_below_the_quic_floor() {
        let (transport, endpoint) = tuned(QUIC_MTU);
        let debug = format!("{transport:?}");
        assert!(debug.contains("initial_mtu: 1200"), "{debug}");
        assert_eq!(endpoint.get_max_udp_payload_size(), u64::from(MIN_MTU));
    }

    #[test]
    fn quinn_reports_socket_gso_capability() {
        // The plain path sends through quinn's own `UdpSocketState`, which
        // probes `UDP_SEGMENT` on the bound socket. Loopback supports GSO on
        // Linux; elsewhere the probe legitimately reports one segment and the
        // assertion only records that fact.
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let state = quinn::udp::UdpSocketState::new((&socket).into()).expect("socket state");
        let segments = state.max_gso_segments();
        eprintln!("quinn-udp max_gso_segments={segments}");
        #[cfg(target_os = "linux")]
        assert!(segments > 1, "loopback UDP GSO unavailable: {segments}");
    }
}
