//! Firewall marks that keep daemon sockets out of the system tunnel.
//!
//! When a TUN interface is active, an unmarked socket is routed into it. A
//! daemon that itself dials the proxy server through that tunnel loops: the
//! SYN enters the TUN, the relay dials the proxy again and the handshake dies
//! (`reality: handshake failed (io)`). Every daemon socket that leaves the host
//! is therefore marked with the tunnel's firewall mark (`SO_MARK`), which the
//! `fwmark ... lookup main` policy rule sends back to the physical route.
//!
//! The mark is read from the policy rule, falling back to the configured
//! settings value. Marking needs root or `CAP_NET_ADMIN`; without it the
//! daemon keeps working unmarked and logs a warning instead of failing.

#[cfg(target_os = "linux")]
use std::net::Ipv4Addr;
use std::sync::Arc;

use svwin_core::outbound::SharedProtector;

/// How the daemon's own sockets may bypass a system tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonAccess {
    /// No TUN interface with a policy rule: plain sockets.
    Direct,
    /// The system tunnel is active and `SO_MARK` is permitted.
    Marked(u32),
    /// The system tunnel is active but the process may not set `SO_MARK`.
    Unmarked(u32),
}

impl DaemonAccess {
    /// Decides from the detected tunnel mark and the permission to set it.
    pub fn from_state(tunnel_mark: Option<u32>, can_mark: bool) -> Self {
        match tunnel_mark {
            None => Self::Direct,
            Some(mark) if can_mark => Self::Marked(mark),
            Some(mark) => Self::Unmarked(mark),
        }
    }

    /// Detects the system tunnel and the permission on this host.
    pub fn detect(configured_mark: u32) -> Self {
        let tunnel = system_tunnel_mark(configured_mark);
        Self::from_state(tunnel, tunnel.is_some_and(can_mark))
    }

    /// Firewall mark of the daemon sockets, `None` when they stay unmarked.
    pub fn mark(self) -> Option<u32> {
        match self {
            Self::Marked(mark) => Some(mark),
            Self::Direct | Self::Unmarked(_) => None,
        }
    }

    /// Protector for every daemon socket.
    pub fn protector(self) -> SharedProtector {
        match self {
            Self::Marked(mark) => {
                #[cfg(target_os = "linux")]
                {
                    return Arc::new(crate::tun::MarkProtector { mark });
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = mark;
                }
            }
            Self::Direct | Self::Unmarked(_) => {}
        }
        Arc::new(svwin_core::outbound::NoopProtector)
    }

    /// Logs the decision: info when marked, a clear warning when the system
    /// tunnel is active but the process cannot mark its sockets.
    pub fn log(self) {
        match self {
            Self::Direct => {}
            Self::Marked(mark) => {
                log::info!("system tunnel detected: marking daemon sockets with SO_MARK {mark}")
            }
            Self::Unmarked(mark) => log::warn!(
                "system tunnel detected but SO_MARK {mark} is not permitted: daemon sockets \
                 are not marked and may loop into the tunnel; run as root or grant CAP_NET_ADMIN"
            ),
        }
    }
}

/// Mark of the system tunnel when one is active: `None` without a TUN
/// interface, the policy-rule mark otherwise (`configured` when the rule
/// cannot be read).
pub fn system_tunnel_mark(configured: u32) -> Option<u32> {
    if !tun_interface_present() {
        return None;
    }
    Some(resolve_mark(configured, ip_rule_mark()))
}

/// The policy rule describes the running tunnel, so it wins over the saved
/// settings; the settings value is the fallback when `ip` is unavailable.
fn resolve_mark(configured: u32, rule: Option<u32>) -> u32 {
    rule.unwrap_or(configured)
}

/// Whether an interface created by our TUN mode exists.
fn tun_interface_present() -> bool {
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        return false;
    };
    entries.flatten().any(|entry| {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        name.starts_with("tun") || name.starts_with("svwin")
    })
}

/// Firewall mark of the first `fwmark ... lookup main` policy rule.
fn ip_rule_mark() -> Option<u32> {
    let output = std::process::Command::new("ip")
        .args(["rule", "show"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    text.lines()
        .filter(|line| line.contains("lookup main"))
        .find_map(parse_fwmark)
}

/// Mark of a rule line like `100: from all fwmark 0x1 lookup main`.
fn parse_fwmark(line: &str) -> Option<u32> {
    let mut tokens = line.split_whitespace();
    while let Some(token) = tokens.next() {
        if token == "fwmark" {
            let value = tokens.next()?.split('/').next()?;
            let hex = value.strip_prefix("0x").unwrap_or(value);
            return u32::from_str_radix(hex, 16).ok();
        }
    }
    None
}

/// Whether this process may set `SO_MARK` (root or `CAP_NET_ADMIN`).
#[cfg(target_os = "linux")]
pub fn can_mark(mark: u32) -> bool {
    use std::os::fd::AsRawFd as _;
    let Ok(socket) = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)) else {
        return false;
    };
    let value = mark as libc::c_int;
    // SAFETY: `socket` owns a live fd for the whole call and `value` is a
    // stack `c_int` of exactly the length passed to the kernel.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&raw const value).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    result == 0
}

/// Whether this process may set `SO_MARK`; never on non-Linux targets.
#[cfg(not(target_os = "linux"))]
pub fn can_mark(_mark: u32) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::{DaemonAccess, parse_fwmark, resolve_mark};

    #[test]
    fn daemon_access_decides_from_tunnel_and_permission() {
        assert_eq!(DaemonAccess::from_state(None, false), DaemonAccess::Direct);
        assert_eq!(DaemonAccess::from_state(None, true), DaemonAccess::Direct);
        assert_eq!(
            DaemonAccess::from_state(Some(1), true),
            DaemonAccess::Marked(1)
        );
        assert_eq!(
            DaemonAccess::from_state(Some(7), false),
            DaemonAccess::Unmarked(7)
        );
        assert_eq!(DaemonAccess::Marked(3).mark(), Some(3));
        assert_eq!(DaemonAccess::Unmarked(3).mark(), None);
        assert_eq!(DaemonAccess::Direct.mark(), None);
    }

    #[test]
    fn policy_rule_mark_wins_over_the_settings_value() {
        assert_eq!(resolve_mark(1, Some(7)), 7);
        assert_eq!(resolve_mark(3, None), 3);
    }

    #[test]
    fn fwmark_is_parsed_from_a_policy_rule() {
        assert_eq!(
            parse_fwmark("100:	from all fwmark 0x1 lookup main"),
            Some(1)
        );
        assert_eq!(
            parse_fwmark("100:	from all fwmark 0x1/0xff lookup main"),
            Some(1)
        );
        assert_eq!(parse_fwmark("200:	from all lookup 100"), None);
        assert_eq!(parse_fwmark(""), None);
    }
}
