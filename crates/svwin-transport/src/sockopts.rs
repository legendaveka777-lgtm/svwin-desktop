//! Best-effort tuning of outbound TCP sockets.
//!
//! Every socket the core dials to a proxy, a direct target or a DoH upstream
//! goes through [`tune_tcp_socket`] right after protection and before
//! `connect`. The tuning is deliberately small and only ever *adds*
//! fail-fast behaviour the kernel otherwise lacks:
//!
//! - `TCP_NOTSENT_LOWAT`: the kernel reports the socket writable once fewer
//!   than this many bytes are still unsent, instead of filling the whole
//!   (auto-tuned, multi-megabyte) send buffer first. The threshold decides how
//!   much kernel-side work one wakeup amortises: a shallow gate parks the
//!   relay after almost every buffer. With the zero-copy adapter out of the
//!   default path (T410) a shallow gate has no upside left - 32 KiB parked
//!   after every 64 KiB relay buffer, and 1 MiB measured at the same CPU as
//!   no limit at all (T423, docs/bench/1.5-upload-real-cpu.md). The queue
//!   only fills while a flow is actively writing; an idle flow keeps it
//!   empty.
//! - `TCP_USER_TIMEOUT`: a connection with unacknowledged data in flight is
//!   aborted after this long without an ACK, instead of the ~15 minute
//!   `tcp_retries2` default. Idle connections are unaffected; only queued,
//!   unacknowledged user data counts.
//! - `SO_KEEPALIVE` with `TCP_KEEPIDLE`/`TCP_KEEPINTVL`/`TCP_KEEPCNT`: a dead
//!   but otherwise idle long-lived tunnel is detected in
//!   idle + probes*interval seconds instead of the 2 hour kernel default,
//!   and the probes keep NAT bindings for idle tunnels alive.
//!
//! `SO_RCVBUF`/`SO_SNDBUF` are intentionally *not* set: an explicit size
//! disables kernel autotuning, and the autotuned ceiling on the hosts this
//! targets (`net.ipv4.tcp_wmem` up to several MiB, `tcp_rmem` far more) is
//! not the bottleneck — measured on loopback the congestion window, not the
//! buffer, limits bulk throughput.
//!
//! Everything here is best-effort: an option the kernel or libc does not
//! know (old kernels, some Android builds) fails silently and the socket
//! keeps its defaults. Tuning must never fail a connection that would
//! otherwise succeed, so [`tune_tcp_socket`] returns nothing.

use std::os::fd::RawFd;

/// Unsent-bytes threshold for `TCP_NOTSENT_LOWAT`, in bytes.
///
/// A representative of a measured region, not a point (the policy is in
/// `docs/theory/hierarchical-search.md` §15). Live FI upload, 20 MiB POSTs,
/// median µs/MiB per window: 32 KiB -> 1026, 256 KiB -> 717, 1 MiB -> 572,
/// no limit -> 538-558, Xray -> 474-535. Loopback upload (1000 MiB):
/// 32 KiB -> 41.7 µs/Mbit, 1 MiB -> 31.0, no limit -> 29.8-37.0, Xray -> 62.0.
/// 1 MiB is the knee: the same CPU as "no limit" while the kernel queue per
/// active flow stays bounded well below the 4 MiB autotuned ceiling.
pub const TCP_NOTSENT_LOWAT_BYTES: u32 = 1024 * 1024;
/// `TCP_USER_TIMEOUT` value, in milliseconds.
pub const TCP_USER_TIMEOUT_MS: u32 = 30_000;
/// Seconds of idleness before the first keepalive probe (`TCP_KEEPIDLE`).
pub const TCP_KEEPALIVE_IDLE_SECS: u32 = 60;
/// Seconds between keepalive probes (`TCP_KEEPINTVL`).
pub const TCP_KEEPALIVE_INTERVAL_SECS: u32 = 10;
/// Unanswered keepalive probes before the connection is dropped
/// (`TCP_KEEPCNT`).
pub const TCP_KEEPALIVE_PROBES: u32 = 3;
/// Largest TCP segment size used and advertised by an outbound socket, in
/// bytes (the `TCP_MAXSEG` clamp).
///
/// The Internet cannot be asked for its path MTU: when a link or tunnel in
/// the middle is narrower than the local interface and the ICMP "fragmentation
/// needed"/"packet too big" of that link is filtered (common on mobile
/// carriers and hardened networks), TCP never learns and retransmits segments
/// that are dropped forever - the connection stalls with zero progress while
/// the proxy is healthy (measured: T312, T484). The clamp removes the
/// dependence on ICMP: 1200 is the packet floor every real path is designed
/// for (QUIC's mandatory minimum datagram is 1200 bytes, RFC 9000 §14), so
/// 1200 - IPv6 header (40) - TCP header (20) = 1140 fits IPv4 (1180) and
/// IPv6 (exactly 1200) on such a path.
///
/// It is a ceiling, not a target: a healthy path keeps its own (smaller)
/// MSS from the route MTU and the peer, and only paths whose MSS was guessed
/// from a larger interface lose anything. Cost of a loopback TCP stream with
/// TSO/GRO (5 alternating pairs, T484 report): about +3% CPU per MiB and
/// -2..3% throughput - the price of not stalling behind a lost ICMP.
pub const TCP_MSS_CLAMP: u32 = 1200 - 40 - 20;

/// Tuning values applied by [`tune_tcp_socket`]; parameterised so benches
/// can sweep one option at a time against the production defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpTuneOptions {
    /// `TCP_NOTSENT_LOWAT` in bytes; `0` leaves the kernel default alone.
    pub notsent_lowat_bytes: u32,
    /// `TCP_USER_TIMEOUT` in milliseconds; `0` disables (kernel default).
    pub user_timeout_ms: u32,
    /// `TCP_KEEPIDLE` in seconds; `0` leaves keepalive timers alone.
    pub keepalive_idle_secs: u32,
    /// `TCP_KEEPINTVL` in seconds.
    pub keepalive_interval_secs: u32,
    /// `TCP_KEEPCNT` probe count.
    pub keepalive_probes: u32,
    /// `TCP_MAXSEG` ceiling in bytes (see [`TCP_MSS_CLAMP`]); `0` leaves the
    /// kernel's MSS from the route MTU and the peer alone.
    pub mss_clamp_bytes: u32,
}

impl Default for TcpTuneOptions {
    fn default() -> Self {
        Self {
            notsent_lowat_bytes: TCP_NOTSENT_LOWAT_BYTES,
            user_timeout_ms: TCP_USER_TIMEOUT_MS,
            keepalive_idle_secs: TCP_KEEPALIVE_IDLE_SECS,
            keepalive_interval_secs: TCP_KEEPALIVE_INTERVAL_SECS,
            keepalive_probes: TCP_KEEPALIVE_PROBES,
            mss_clamp_bytes: TCP_MSS_CLAMP,
        }
    }
}

/// Applies the production outbound tuning ([`TcpTuneOptions::default`]) to
/// `fd`. Never fails: unknown options are skipped, see the module docs.
pub fn tune_tcp_socket(fd: RawFd) {
    tune_tcp_socket_with(fd, &TcpTuneOptions::default());
}

/// Applies `options` to `fd`, skipping every option individually on error.
pub fn tune_tcp_socket_with(fd: RawFd, options: &TcpTuneOptions) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    apply(fd, options);
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (fd, options);
    }
}

// Linux socket-option numbers. These are stable kernel ABI (tcp(7)); they
// are spelled out instead of taken from `libc` because Android's libc does
// not expose every TCP_* constant, and a missing constant must not turn
// into a missing tune.
#[cfg(any(target_os = "linux", target_os = "android"))]
const TCP_USER_TIMEOUT: libc::c_int = 18;
#[cfg(any(target_os = "linux", target_os = "android"))]
const TCP_NOTSENT_LOWAT: libc::c_int = 25;
// TCP_KEEPIDLE/TCP_KEEPINTVL/TCP_KEEPCNT come from libc (present on both
// Linux and Android in the pinned libc version).

#[cfg(any(target_os = "linux", target_os = "android"))]
fn apply(fd: RawFd, options: &TcpTuneOptions) {
    if options.notsent_lowat_bytes > 0 {
        set_opt(
            fd,
            libc::IPPROTO_TCP,
            TCP_NOTSENT_LOWAT,
            options.notsent_lowat_bytes as libc::c_int,
        );
    }
    if options.user_timeout_ms > 0 {
        set_opt(
            fd,
            libc::IPPROTO_TCP,
            TCP_USER_TIMEOUT,
            options.user_timeout_ms as libc::c_int,
        );
    }
    if options.keepalive_idle_secs > 0 {
        set_opt(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
        set_opt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPIDLE,
            options.keepalive_idle_secs as libc::c_int,
        );
        if options.keepalive_interval_secs > 0 {
            set_opt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPINTVL,
                options.keepalive_interval_secs as libc::c_int,
            );
        }
        if options.keepalive_probes > 0 {
            set_opt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPCNT,
                options.keepalive_probes as libc::c_int,
            );
        }
    }
    if options.mss_clamp_bytes > 0 {
        // Before `connect` this caps both the MSS we announce and the one we
        // use; after it, only the kernel's own value stays. Best-effort like
        // every other option: an old kernel keeps its default.
        set_opt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_MAXSEG,
            options.mss_clamp_bytes as libc::c_int,
        );
    }
}

/// One best-effort `setsockopt(fd, level, optname, &value)`; the return code
/// is intentionally ignored so a kernel without the option degrades to the
/// default instead of failing the dial.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_opt(fd: RawFd, level: libc::c_int, optname: libc::c_int, value: libc::c_int) {
    // SAFETY: `value` outlives the call; a bad fd or an unknown option just
    // makes the kernel return an error, which we drop by design.
    unsafe {
        libc::setsockopt(
            fd,
            level,
            optname,
            (&raw const value).cast::<libc::c_void>(),
            std::mem::size_of_val(&value) as libc::socklen_t,
        );
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `getsockopt` as `c_int`, for the verification tests.
    #[cfg(target_os = "linux")]
    fn get_opt(fd: RawFd, level: libc::c_int, optname: libc::c_int) -> libc::c_int {
        let mut value: libc::c_int = 0;
        let mut len = std::mem::size_of_val(&value) as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                level,
                optname,
                (&raw mut value).cast::<libc::c_void>(),
                &mut len,
            )
        };
        assert_eq!(rc, 0, "getsockopt level {level} opt {optname}");
        value
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn production_options_are_applied() {
        use std::os::fd::AsRawFd;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
        let addr = listener.local_addr().expect("local addr");
        let client = std::net::TcpStream::connect(addr).expect("connect");
        let fd = client.as_raw_fd();

        tune_tcp_socket(fd);

        assert_eq!(
            get_opt(fd, libc::IPPROTO_TCP, TCP_NOTSENT_LOWAT),
            TCP_NOTSENT_LOWAT_BYTES as libc::c_int
        );
        assert_eq!(
            get_opt(fd, libc::IPPROTO_TCP, TCP_USER_TIMEOUT),
            TCP_USER_TIMEOUT_MS as libc::c_int
        );
        assert_eq!(get_opt(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE), 1);
        assert_eq!(
            get_opt(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE),
            TCP_KEEPALIVE_IDLE_SECS as libc::c_int
        );
        assert_eq!(
            get_opt(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL),
            TCP_KEEPALIVE_INTERVAL_SECS as libc::c_int
        );
        assert_eq!(
            get_opt(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT),
            TCP_KEEPALIVE_PROBES as libc::c_int
        );
        assert!(client.nodelay().is_ok(), "socket still usable");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn zero_options_leave_kernel_defaults() {
        use std::os::fd::AsRawFd;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
        let addr = listener.local_addr().expect("local addr");
        let client = std::net::TcpStream::connect(addr).expect("connect");
        let fd = client.as_raw_fd();
        let before = get_opt(fd, libc::IPPROTO_TCP, TCP_NOTSENT_LOWAT);

        tune_tcp_socket_with(
            fd,
            &TcpTuneOptions {
                notsent_lowat_bytes: 0,
                user_timeout_ms: 0,
                keepalive_idle_secs: 0,
                keepalive_interval_secs: 0,
                keepalive_probes: 0,
                mss_clamp_bytes: 0,
            },
        );

        assert_eq!(get_opt(fd, libc::IPPROTO_TCP, TCP_NOTSENT_LOWAT), before);
        assert_eq!(get_opt(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mss_clamp_caps_the_advertised_mss() {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
        let addr = listener.local_addr().expect("local addr");

        // A socket tuned *before* connect: TCP_MAXSEG only shapes the SYN (and
        // the segments after it) when it is set before the handshake.
        let clamped = {
            let std::net::SocketAddr::V4(v4) = addr else {
                panic!("the listener is IPv4");
            };
            let sockaddr = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: plain socket creation; the descriptor is owned below.
            let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            assert!(raw >= 0, "socket: {}", std::io::Error::last_os_error());
            // SAFETY: `raw` is a fresh descriptor owned by this test.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            tune_tcp_socket(fd.as_raw_fd());
            // SAFETY: `sockaddr` is a live sockaddr_in and `fd` is a TCP socket.
            let rc = unsafe {
                libc::connect(
                    fd.as_raw_fd(),
                    (&raw const sockaddr).cast(),
                    std::mem::size_of_val(&sockaddr) as libc::socklen_t,
                )
            };
            assert_eq!(rc, 0, "connect: {}", std::io::Error::last_os_error());
            // SAFETY: connected TCP stream, ownership moves into std.
            std::net::TcpStream::from(fd)
        };
        let (accepted, _) = listener.accept().expect("accept");
        let peer_mss = get_opt(accepted.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_MAXSEG);
        // The kernel reports the effective send MSS (wire MSS minus the TCP
        // option bytes it reserves), so the bound is `<= clamp`, and it must
        // be near it, not the loopback default.
        assert!(
            peer_mss <= TCP_MSS_CLAMP as libc::c_int,
            "advertised MSS {peer_mss} exceeds the clamp {TCP_MSS_CLAMP}"
        );
        assert!(
            peer_mss + 40 >= TCP_MSS_CLAMP as libc::c_int,
            "clamp not applied at all: peer MSS {peer_mss}"
        );
        drop(clamped);
    }

    /// Fallback contract: a bad or non-TCP descriptor turns every option
    /// into a kernel error that must be swallowed, not propagated — this is
    /// the Android/old-kernel path where an option may not exist at all.
    #[test]
    fn tuning_bad_fds_is_a_noop() {
        tune_tcp_socket(-1);
        tune_tcp_socket_with(-1, &TcpTuneOptions::default());

        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // A UDP socket rejects IPPROTO_TCP options; tuning must not panic.
            let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("udp");
            use std::os::fd::AsRawFd;
            tune_tcp_socket(udp.as_raw_fd());
        }
    }
}
