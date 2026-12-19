//! Event-driven default-route watching (T245).
//!
//! The health monitor used to poll a `/proc/net/route*` fingerprint every
//! second inside its probe sleep (T225): a network switch was detected up to
//! a second late, and the monitor task woke up once per second forever, even
//! on a box idle for days.
//!
//! On Linux this module subscribes to `NETLINK_ROUTE` multicast groups
//! (`RTMGRP_LINK | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE` plus the address
//! groups, whose changes accompany every real switch) and hands the monitor
//! an epoll-registered socket: idle means blocked in the kernel, zero wakeups.
//! A burst of route/link notifications is debounced (default 150 ms of quiet)
//! and only then does the monitor re-check the route fingerprint and rebind
//! (T225) - the fingerprint stays the truth, events are only the hint, so a
//! link flap that settles back to the same routes never rebinds.
//!
//! Any failure to open or use the socket (no permission, sandbox without
//! netlink, non-Linux) degrades to [`RouteSource::Polling`], the exact legacy
//! 1 s tick, so old platforms keep working unchanged.
//!
//! The socket is raw `libc` on purpose: the subscription is a `bind` with a
//! group mask and the messages we care about are identified by `nlmsg_type`
//! alone, so no `rtnetlink` dependency is added to the supply chain.

use std::time::{Duration, Instant};

/// How long the route table must be quiet after the last netlink event
/// before the monitor re-checks the fingerprint and rebinds. A network
/// switch produces a burst (link, address, several routes); rebinding on
/// the first notification would act on a half-moved table.
pub const ROUTE_DEBOUNCE: Duration = Duration::from_millis(150);

/// Collapses a burst of route events into one "settled" signal: the event
/// fires only after `window` passed without another event.
#[derive(Debug, Clone)]
pub struct Debouncer {
    window: Duration,
    quiet_since: Option<Instant>,
}

impl Debouncer {
    /// Creates a debouncer with the given quiet window.
    pub fn new(window: Duration) -> Self {
        Self {
            window,
            quiet_since: None,
        }
    }

    /// Records one event at `now`; the previous pending event (if any) is
    /// superseded, so a burst fires once, `window` after its last event.
    pub fn on_event(&mut self, now: Instant) {
        self.quiet_since = Some(now);
    }

    /// Whether an event is pending.
    pub fn is_pending(&self) -> bool {
        self.quiet_since.is_some()
    }

    /// Delay after which the pending event comes due, `None` when idle.
    pub fn due_in(&self, now: Instant) -> Option<Duration> {
        self.quiet_since.map(|since| {
            self.window
                .saturating_sub(now.saturating_duration_since(since))
        })
    }

    /// Drops a pending event without firing (the caller checked the
    /// fingerprint itself, e.g. at the probe deadline).
    pub fn clear(&mut self) {
        self.quiet_since = None;
    }

    /// Takes the pending event when its quiet window has elapsed.
    pub fn take_due(&mut self, now: Instant) -> bool {
        match self.due_in(now) {
            Some(delay) if delay.is_zero() => {
                self.quiet_since = None;
                true
            }
            _ => false,
        }
    }
}

/// Relevant `rtnetlink` message types: link or address up/down/change and
/// route add/delete. Everything else (neighbours, rules, TC) never reaches
/// a default-route fingerprint, so waking the monitor for it would be noise.
#[cfg(target_os = "linux")]
const RELEVANT_TYPES: [u16; 6] = [
    libc::RTM_NEWLINK,
    libc::RTM_DELLINK,
    libc::RTM_NEWADDR,
    libc::RTM_DELADDR,
    libc::RTM_NEWROUTE,
    libc::RTM_DELROUTE,
];

/// Walks one received buffer of `nlmsghdr` frames and reports whether any
/// of them announces a link/address/route change worth a fingerprint
/// re-check. `NLMSG_OVERRUN` and a failed `NLMSG_ERROR` count as relevant:
/// the kernel is telling us state changed (or that we lost some), and the
/// fingerprint check that follows is cheap and authoritative.
#[cfg(target_os = "linux")]
pub fn messages_relevant(buf: &[u8]) -> bool {
    const NLMSG_HDRLEN: usize = 16;
    let mut offset = 0usize;
    while offset + NLMSG_HDRLEN <= buf.len() {
        let len = u32::from_le_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]) as usize;
        let msg_type = u16::from_le_bytes([buf[offset + 4], buf[offset + 5]]);
        if len < NLMSG_HDRLEN {
            return false;
        }
        match msg_type {
            t if t == libc::NLMSG_OVERRUN as u16 => return true,
            t if t == libc::NLMSG_ERROR as u16 => {
                // Payload starts with the (negative) error code; 0 is a
                // pure acknowledgement, anything else is a lost change.
                // A truncated error frame counts as relevant too (the
                // fingerprint re-check that follows is authoritative).
                if offset + NLMSG_HDRLEN + 4 > buf.len() {
                    return true;
                }
                let code = i32::from_le_bytes([
                    buf[offset + NLMSG_HDRLEN],
                    buf[offset + NLMSG_HDRLEN + 1],
                    buf[offset + NLMSG_HDRLEN + 2],
                    buf[offset + NLMSG_HDRLEN + 3],
                ]);
                if code != 0 {
                    return true;
                }
            }
            other if RELEVANT_TYPES.contains(&other) => return true,
            _ => {}
        }
        // NLMSG_ALIGNTO is 4 on every Linux architecture we ship.
        offset += len.div_ceil(4).saturating_mul(4);
    }
    false
}

/// What the monitor waits on between probes.
pub enum RouteSource {
    /// Linux netlink socket, registered with epoll: the monitor sleeps
    /// until the probe deadline *or* a route event, whichever comes first.
    #[cfg(target_os = "linux")]
    Netlink(std::sync::Arc<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>>),
    /// Legacy fallback: fingerprint re-check on a 1 s tick (T225 behaviour).
    Polling,
}

impl RouteSource {
    /// Opens the event-driven source, falling back to polling on any error
    /// (non-Linux, no permission, sandbox). Must be called from within the
    /// tokio runtime (the `AsyncFd` registration needs it).
    pub fn open() -> Self {
        #[cfg(target_os = "linux")]
        {
            match linux::open_socket() {
                Ok(fd) => {
                    log::info!("route watcher: netlink event-driven (NETLINK_ROUTE)");
                    return Self::Netlink(std::sync::Arc::new(fd));
                }
                Err(error) => {
                    log::warn!(
                        "route watcher: netlink unavailable ({error}); falling back to the 1 s route tick"
                    );
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            log::info!("route watcher: polling fallback (legacy 1 s route tick)");
        }
        Self::Polling
    }

    /// Whether this source is the event-driven netlink one.
    pub fn is_netlink(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            matches!(self, Self::Netlink(_))
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    /// Multicast groups subscribed at `bind` time: link state, IPv4/IPv6
    /// routes and the address changes that accompany a real switch.
    const GROUPS: u32 = (libc::RTMGRP_LINK
        | libc::RTMGRP_IPV4_ROUTE
        | libc::RTMGRP_IPV6_ROUTE
        | libc::RTMGRP_IPV4_IFADDR
        | libc::RTMGRP_IPV6_IFADDR) as u32;

    /// Receive buffer hint: a switch burst must not overrun and lose the
    /// route message that matters.
    const RCVBUF: i32 = 256 * 1024;

    const RECV_BUF: usize = 64 * 1024;

    /// Opens a non-blocking `NETLINK_ROUTE` socket subscribed to [`GROUPS`]
    /// and registers it with the runtime's epoll.
    pub fn open_socket() -> io::Result<tokio::io::unix::AsyncFd<OwnedFd>> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // From here the raw fd is owned; every error path closes it.
        // SAFETY: `fd` came from the successful socket() call above and
        // has no other owner.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        // `nl_pad` is an opaque `Padding` in libc; an all-zero
        // `sockaddr_nl` is valid (family set below), so zero-init it.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_groups = GROUPS;
        let rc = unsafe {
            libc::bind(
                owned.as_raw_fd(),
                &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            libc::setsockopt(
                owned.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &RCVBUF as *const i32 as *const libc::c_void,
                std::mem::size_of::<i32>() as libc::socklen_t,
            );
        }
        // SAFETY: the socket was created with SOCK_NONBLOCK|SOCK_CLOEXEC
        // above and is exclusively owned by the returned AsyncFd.
        unsafe { tokio::io::unix::AsyncFd::register(owned) }
            .map_err(|_| io::Error::other("epoll registration failed"))
    }

    /// Outcome of draining the socket after it became readable.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Drain {
        /// Drained; `true` when a relevant change was in the queue.
        Events(bool),
        /// The socket is unusable (closed, fatally errored): the caller
        /// downgrades to polling instead of spinning on a dead fd.
        Fatal,
    }

    /// Reads every queued datagram without blocking and folds them into one
    /// "something relevant changed" flag.
    pub fn drain(fd: &OwnedFd) -> Drain {
        let mut buf = vec![0u8; RECV_BUF];
        let mut relevant = false;
        loop {
            let n = unsafe {
                libc::recv(
                    fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    0,
                )
            };
            if n > 0 {
                relevant |= messages_relevant(&buf[..n as usize]);
                continue;
            }
            if n == 0 {
                return Drain::Fatal;
            }
            match io::Error::last_os_error().raw_os_error() {
                Some(code) if code == libc::EAGAIN || code == libc::EWOULDBLOCK => {
                    return Drain::Events(relevant);
                }
                Some(code) if code == libc::EINTR => continue,
                _ => return Drain::Fatal,
            }
        }
    }
}

/// Outcome of one netlink wait+drain cycle.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteEvent {
    /// A relevant link/address/route change was in the queue.
    Relevant,
    /// The wakeup carried nothing relevant (neighbour/rule chatter).
    Irrelevant,
    /// The socket died; the caller downgrades to polling for the run.
    Fatal,
}

/// Waits until the netlink socket is readable, then drains it.
#[cfg(target_os = "linux")]
pub async fn await_route_event(
    fd: &std::sync::Arc<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>>,
) -> RouteEvent {
    use std::io;
    let Ok(mut guard) = fd.readable().await else {
        return RouteEvent::Fatal;
    };
    // The drain MUST go through `try_io`: `AsyncFd` readiness is tracked
    // in userspace and only cleared when `try_io`'s closure reports
    // `WouldBlock`. Draining via `get_ref()` instead leaves the readiness
    // bit set forever - `readable()` then returns immediately on every
    // poll and the monitor task busy-spins (found by the T245 bench: the
    // runtime starved and detections were missed). So: drain to EAGAIN
    // inside the closure, then report WouldBlock to clear readiness.
    let mut relevant = false;
    let mut fatal = false;
    let result = guard.try_io(|async_fd| match linux::drain(async_fd.get_ref()) {
        linux::Drain::Events(found) => {
            relevant = found;
            Err(io::Error::from(io::ErrorKind::WouldBlock))
        }
        linux::Drain::Fatal => {
            fatal = true;
            Err(io::Error::from(io::ErrorKind::WouldBlock))
        }
    });
    match result {
        // Closure reported WouldBlock: readiness was cleared by try_io.
        Err(_cleared) => {
            if fatal {
                RouteEvent::Fatal
            } else if relevant {
                RouteEvent::Relevant
            } else {
                RouteEvent::Irrelevant
            }
        }
        Ok(Ok(())) => {
            if relevant {
                RouteEvent::Relevant
            } else {
                RouteEvent::Irrelevant
            }
        }
        Ok(Err(_)) => RouteEvent::Fatal,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debouncer_collapses_a_burst_to_one_late_fire() {
        let mut debouncer = Debouncer::new(Duration::from_millis(150));
        let t0 = Instant::now();
        debouncer.on_event(t0);
        debouncer.on_event(t0 + Duration::from_millis(100));
        debouncer.on_event(t0 + Duration::from_millis(200));
        assert!(debouncer.is_pending());
        // 149 ms after the last event: not due yet.
        assert!(!debouncer.take_due(t0 + Duration::from_millis(349)));
        assert_eq!(
            debouncer.due_in(t0 + Duration::from_millis(349)),
            Some(Duration::from_millis(1))
        );
        // Exactly at the window end it fires, once.
        assert!(debouncer.take_due(t0 + Duration::from_millis(350)));
        assert!(!debouncer.is_pending());
        assert!(!debouncer.take_due(t0 + Duration::from_secs(10)));
    }

    #[test]
    fn debouncer_idle_never_fires() {
        let mut debouncer = Debouncer::new(Duration::from_millis(150));
        let now = Instant::now();
        assert_eq!(debouncer.due_in(now), None);
        assert!(!debouncer.take_due(now));
    }

    #[cfg(target_os = "linux")]
    fn frame(msg_type: u16, payload: &[u8]) -> Vec<u8> {
        let len = (16 + payload.len()) as u32;
        let mut out = Vec::new();
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&msg_type.to_le_bytes());
        out.extend_from_slice(&[0u8; 10]);
        out.extend_from_slice(payload);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parser_flags_link_addr_and_route_frames() {
        for msg_type in [
            libc::RTM_NEWLINK,
            libc::RTM_DELLINK,
            libc::RTM_NEWADDR,
            libc::RTM_DELADDR,
            libc::RTM_NEWROUTE,
            libc::RTM_DELROUTE,
        ] {
            assert!(
                messages_relevant(&frame(msg_type, &[0u8; 32])),
                "type {msg_type}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parser_ignores_unrelated_and_done_frames() {
        // RTM_NEWNEIGH (28) and NLMSG_DONE (3) carry no default-route news.
        assert!(!messages_relevant(&frame(28, &[0u8; 32])));
        assert!(!messages_relevant(&frame(libc::NLMSG_DONE as u16, &[])));
        assert!(!messages_relevant(&[]));
        assert!(!messages_relevant(&[2, 0, 0]));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parser_scans_past_irrelevant_frames_and_flags_overrun() {
        let mut buf = frame(28, &[0u8; 8]);
        buf.extend(frame(libc::RTM_NEWROUTE, &[0u8; 8]));
        assert!(messages_relevant(&buf));
        // Overrun means "you lost state" - treat as an event.
        assert!(messages_relevant(&frame(libc::NLMSG_OVERRUN as u16, &[])));
        // A successful NLMSG_ERROR ack is not a change; a failed one is.
        assert!(!messages_relevant(&frame(
            libc::NLMSG_ERROR as u16,
            &0i32.to_le_bytes()
        )));
        assert!(messages_relevant(&frame(
            libc::NLMSG_ERROR as u16,
            &(-1i32).to_le_bytes()
        )));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parser_stops_on_truncated_frame() {
        let mut buf = frame(28, &[0u8; 8]);
        buf.extend_from_slice(&100u32.to_le_bytes()); // claims more than remains
        buf.extend_from_slice(&[0u8; 12]);
        assert!(!messages_relevant(&buf));
    }
}
