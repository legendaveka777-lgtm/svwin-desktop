//! UDP port hopping for the Hysteria2 outbound.
//!
//! The reference client rotates the destination port of its UDP socket
//! (`extras/transport/udphop`) so a blocked or throttled port only costs one
//! hop interval. This implementation hops between connection attempts: the
//! current port is used when a QUIC connection is opened, the list advances
//! on a failed attempt, and it also advances on schedule while the client
//! lives. Rotating the port of an established `quinn` connection is not
//! implemented: `quinn` treats packets from a new remote address as a new path
//! and resets the congestion controller and RTT (RFC 9000 path migration),
//! and it has no equivalent of quic-go's `DisablePathManager`. `docs/parity-quic.md`
//! records that decision.

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Default hop interval, matching hysteria's `defaultHopInterval`.
pub const DEFAULT_HOP_INTERVAL: Duration = Duration::from_secs(30);

/// Shared hop cursor.
#[derive(Debug)]
struct HopState {
    index: usize,
    last_hop: Instant,
}

/// A port list plus a hop interval, shared by every clone of an outbound.
#[derive(Clone)]
pub struct PortHopping {
    ports: Arc<[u16]>,
    interval: Duration,
    state: Arc<Mutex<HopState>>,
}

impl PortHopping {
    /// Creates hopping over `ports` every `interval`.
    ///
    /// `ports` must not be empty and `interval` must be non-zero.
    pub fn new(ports: impl Into<Vec<u16>>, interval: Duration) -> Result<Self, PortHopError> {
        let ports: Vec<u16> = ports.into();
        if ports.is_empty() {
            return Err(PortHopError::EmptyPorts);
        }
        if interval.is_zero() {
            return Err(PortHopError::ZeroInterval);
        }
        Ok(Self {
            ports: ports.into(),
            interval,
            state: Arc::new(Mutex::new(HopState {
                index: 0,
                last_hop: Instant::now(),
            })),
        })
    }

    /// Parses a hysteria-style port union (`443`, `20000-30000`,
    /// `1000-2000,3000`) and an optional Go-style interval (`500ms`, `30s`,
    /// `2m`; default 30 s).
    pub fn parse(ports: &str, interval: Option<&str>) -> Result<Self, PortHopError> {
        let ports = parse_port_union(ports)?;
        let interval = match interval {
            Some(value) => parse_duration(value)?,
            None => DEFAULT_HOP_INTERVAL,
        };
        Self::new(ports, interval)
    }

    /// Ports in hop order.
    pub fn ports(&self) -> &[u16] {
        &self.ports
    }

    /// Hop interval.
    pub fn interval(&self) -> Duration {
        self.interval
    }

    /// Port to use now; advances first when the interval elapsed.
    pub fn current(&self, now: Instant) -> u16 {
        let mut state = self.state.lock().expect("port hop state poisoned");
        if now.saturating_duration_since(state.last_hop) >= self.interval {
            state.index = (state.index + 1) % self.ports.len();
            state.last_hop = now;
        }
        self.ports[state.index]
    }

    /// Advances immediately (a connection attempt failed) and returns the
    /// next port.
    pub fn on_failure(&self, now: Instant) -> u16 {
        let mut state = self.state.lock().expect("port hop state poisoned");
        state.index = (state.index + 1) % self.ports.len();
        state.last_hop = now;
        self.ports[state.index]
    }

    /// Port currently selected, without consulting the clock.
    pub fn selected(&self) -> u16 {
        let state = self.state.lock().expect("port hop state poisoned");
        self.ports[state.index]
    }
}

impl fmt::Debug for PortHopping {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortHopping")
            .field("ports", &self.ports)
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

/// Invalid port-hopping configuration.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PortHopError {
    /// The port list was empty.
    #[error("port hopping needs at least one port")]
    EmptyPorts,
    /// The hop interval was zero.
    #[error("port hop interval must be greater than zero")]
    ZeroInterval,
    /// One port entry is not `N` or `A-B` with `1 <= A <= B <= 65535`.
    #[error("invalid port or range {0:?}")]
    InvalidPort(String),
    /// The interval is not a duration with a unit.
    #[error("invalid hop interval {0:?} (expected e.g. 500ms, 30s, 2m)")]
    InvalidInterval(String),
}

/// Parses a comma-separated union of ports and `A-B` ranges.
fn parse_port_union(spec: &str) -> Result<Vec<u16>, PortHopError> {
    let mut ports = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        let invalid = || PortHopError::InvalidPort(part.to_owned());
        if part.is_empty() {
            return Err(invalid());
        }
        match part.split_once('-') {
            Some((start, end)) => {
                let start: u16 = start.trim().parse().map_err(|_| invalid())?;
                let end: u16 = end.trim().parse().map_err(|_| invalid())?;
                if start == 0 || start > end {
                    return Err(invalid());
                }
                ports.extend(start..=end);
            }
            None => {
                let port: u16 = part.parse().map_err(|_| invalid())?;
                if port == 0 {
                    return Err(invalid());
                }
                ports.push(port);
            }
        }
    }
    if ports.is_empty() {
        return Err(PortHopError::EmptyPorts);
    }
    Ok(ports)
}

/// Parses `500ms`, `30s`, `2m` or `1h`.
fn parse_duration(value: &str) -> Result<Duration, PortHopError> {
    let value = value.trim();
    let (number, unit) = if let Some(rest) = value.strip_suffix("ms") {
        (rest, Duration::from_millis(1))
    } else if let Some(rest) = value.strip_suffix('s') {
        (rest, Duration::from_secs(1))
    } else if let Some(rest) = value.strip_suffix('m') {
        (rest, Duration::from_secs(60))
    } else if let Some(rest) = value.strip_suffix('h') {
        (rest, Duration::from_secs(3600))
    } else {
        return Err(PortHopError::InvalidInterval(value.to_owned()));
    };
    let count: u64 = number
        .trim()
        .parse()
        .map_err(|_| PortHopError::InvalidInterval(value.to_owned()))?;
    let duration = unit
        .checked_mul(
            u32::try_from(count).map_err(|_| PortHopError::InvalidInterval(value.to_owned()))?,
        )
        .ok_or_else(|| PortHopError::InvalidInterval(value.to_owned()))?;
    if duration.is_zero() {
        return Err(PortHopError::ZeroInterval);
    }
    Ok(duration)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hop(ports: &[u16], interval: Duration) -> PortHopping {
        PortHopping::new(ports.to_vec(), interval).expect("valid hopping")
    }

    #[test]
    fn parses_single_port() {
        let hopping = PortHopping::parse("443", None).expect("parse");
        assert_eq!(hopping.ports(), &[443]);
        assert_eq!(hopping.interval(), DEFAULT_HOP_INTERVAL);
    }

    #[test]
    fn parses_range_and_union() {
        let hopping = PortHopping::parse("1000-1002,2000", Some("500ms")).expect("parse");
        assert_eq!(hopping.ports(), &[1000, 1001, 1002, 2000]);
        assert_eq!(hopping.interval(), Duration::from_millis(500));
    }

    #[test]
    fn rejects_bad_port_specs() {
        for spec in ["", "0", "70000", "5-3", "1-", "-2", "1,,2", "http"] {
            assert!(PortHopping::parse(spec, None).is_err(), "{spec:?} accepted");
        }
    }

    #[test]
    fn accepts_port_boundaries() {
        let hopping = PortHopping::parse("65535", None).expect("max port");
        assert_eq!(hopping.ports(), &[65535]);
        let hopping = PortHopping::parse("65534-65535", None).expect("max range");
        assert_eq!(hopping.ports(), &[65534, 65535]);
        for spec in ["65536", "0-1", "1-0", "1-65536", "65535-65534"] {
            assert!(PortHopping::parse(spec, None).is_err(), "{spec:?} accepted");
        }
    }

    #[test]
    fn parses_durations() {
        assert_eq!(parse_duration("30s").expect("s"), Duration::from_secs(30));
        assert_eq!(parse_duration("2m").expect("m"), Duration::from_secs(120));
        assert_eq!(parse_duration("1h").expect("h"), Duration::from_secs(3600));
        assert_eq!(
            parse_duration("250ms").expect("ms"),
            Duration::from_millis(250)
        );
        for bad in ["30", "abc", "-1s", "0s", "1.5s"] {
            assert!(parse_duration(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn interval_rotates_ports() {
        let hopping = hop(&[1000, 2000, 3000], Duration::from_secs(1));
        let start = Instant::now();
        assert_eq!(hopping.current(start), 1000);
        assert_eq!(hopping.current(start + Duration::from_millis(999)), 1000);
        assert_eq!(hopping.current(start + Duration::from_secs(1)), 2000);
        assert_eq!(hopping.current(start + Duration::from_secs(2)), 3000);
        assert_eq!(hopping.current(start + Duration::from_secs(3)), 1000);
    }

    #[test]
    fn failure_advances_immediately() {
        let hopping = hop(&[1000, 2000], Duration::from_secs(30));
        let start = Instant::now();
        assert_eq!(hopping.current(start), 1000);
        assert_eq!(hopping.on_failure(start), 2000);
        assert_eq!(hopping.selected(), 2000);
        // The failure resets the interval clock, so no extra hop yet.
        assert_eq!(hopping.current(start), 2000);
        assert_eq!(hopping.on_failure(start + Duration::from_secs(1)), 1000);
    }

    #[test]
    fn clones_share_the_cursor() {
        let hopping = hop(&[1000, 2000], Duration::from_secs(30));
        let clone = hopping.clone();
        let start = Instant::now();
        assert_eq!(hopping.on_failure(start), 2000);
        assert_eq!(clone.selected(), 2000);
    }
}
