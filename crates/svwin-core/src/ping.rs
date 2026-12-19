//! Latency probes for the server list UI.
//!
//! [`ping_tcp`] is the cheap baseline: it opens a TCP connection to
//! `host:port`, protecting the socket exactly like the tunnel's own outbounds,
//! and measures the handshake. [`ping_outbound`] is the realistic probe: it
//! dials through a real outbound (VLESS/TLS/REALITY handshake, VLESS request
//! header), sends the standard captive-portal check `GET /generate_204` and
//! measures the time until the server's first response byte. The JNI layer
//! (`ping`, `pingReal`) adds the timeout and the active tunnel's protector.

use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use svwin_proto::vless::VlessAddress;
use svwin_transport::protect::{ProtectError, SocketProtector};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, lookup_host};

use crate::outbound::{
    HAPPY_EYEBALLS_MAX_CONCURRENT, HappyEyeballs, Outbound, OutboundError, Target,
    interleave_families, race_attempts, sequential_attempts,
};

/// Host of the standard captive-portal check used by [`ping_outbound`].
pub const PROBE_HOST: &str = "www.gstatic.com";
/// Port of the standard captive-portal check used by [`ping_outbound`].
pub const PROBE_PORT: u16 = 80;
/// Path of the standard captive-portal check used by [`ping_outbound`].
pub const PROBE_PATH: &str = "/generate_204";

/// Longest HTTP status line [`ping_outbound`] accepts.
const MAX_STATUS_LINE: usize = 256;

/// Longest probe timeout that is armed as a deadline.
///
/// The JNI boundary accepts any `jlong` of milliseconds, and `Instant +
/// Duration` panics on overflow (`Duration::MAX` used to panic before anything
/// ran). A network probe with a timeout beyond a day is "no timeout" in
/// practice, so longer values are capped instead of rejected; a day also stays
/// inside the exact range of tokio's timer wheel.
pub(crate) const MAX_PROBE_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

/// Deadline for a probe `timeout`, capped at [`MAX_PROBE_TIMEOUT`].
pub(crate) fn probe_deadline(timeout: Duration) -> tokio::time::Instant {
    tokio::time::Instant::now() + timeout.min(MAX_PROBE_TIMEOUT)
}

/// Target of the realistic probe: the `generate_204` endpoint.
///
/// Any HTTP server that answers `204 No Content` works; gstatic is the
/// endpoint Clash and sing-box use for their URL tests.
pub fn probe_target() -> Target {
    Target {
        address: VlessAddress::Domain(PROBE_HOST.into()),
        port: PROBE_PORT,
    }
}

/// Everything that can go wrong while probing a server.
#[derive(Debug, thiserror::Error)]
pub enum PingError {
    /// The host name could not be resolved.
    #[error("cannot resolve host: {0}")]
    Resolve(#[source] std::io::Error),
    /// The socket could not be excluded from the VPN tunnel.
    #[error("socket protection failed: {0}")]
    Protect(#[from] ProtectError),
    /// No connection was established before the deadline.
    #[error("connection timed out")]
    Timeout,
    /// Every resolved address failed to connect.
    #[error("connection failed: {0}")]
    Io(#[source] std::io::Error),
    /// The host resolved to no address at all.
    #[error("host resolved to no address")]
    NoAddress,
    /// The outbound could not open the proxied stream.
    #[error("outbound probe failed: {0}")]
    Outbound(#[source] OutboundError),
    /// The probe answered, but not with the expected HTTP status.
    #[error("unexpected probe response: {0}")]
    UnexpectedResponse(String),
}

/// Connects to `host:port` over TCP and returns the handshake duration.
///
/// The timeout covers name resolution and the connect attempts; the returned
/// duration measures only the successful TCP handshake. Every socket is
/// protected before it connects, like the tunnel's outbounds. A failure on one
/// resolved address (socket creation, protection or connect) does not stop
/// the remaining addresses.
///
/// # Errors
///
/// See [`PingError`]; a refused or unreachable address is [`PingError::Io`],
/// an expired deadline [`PingError::Timeout`].
pub async fn ping_tcp(
    host: &str,
    port: u16,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<Duration, PingError> {
    ping_tcp_with(host, port, timeout, protector, HappyEyeballs::Auto).await
}

/// Like [`ping_tcp`], with an explicit Happy Eyeballs policy: the addresses
/// race (RFC 8305) unless `happy` is [`HappyEyeballs::Off`], which dials
/// them sequentially in resolver order. Losing attempts are dropped (their
/// sockets close); the deadline covers resolution and every attempt.
pub async fn ping_tcp_with(
    host: &str,
    port: u16,
    timeout: Duration,
    protector: &dyn SocketProtector,
    happy: HappyEyeballs,
) -> Result<Duration, PingError> {
    let deadline = probe_deadline(timeout);
    let addresses: Vec<SocketAddr> = tokio::time::timeout_at(deadline, lookup_host((host, port)))
        .await
        .map_err(|_| PingError::Timeout)?
        .map_err(PingError::Resolve)?
        .collect();
    if addresses.is_empty() {
        return Err(PingError::NoAddress);
    }
    let addresses = if happy.races(addresses.len()) {
        interleave_families(addresses)
    } else {
        addresses
    };
    let attempt = |address: SocketAddr| async move {
        let socket = new_socket(address).map_err(PingError::Io)?;
        protector.protect(socket.as_raw_fd())?;
        let started = Instant::now();
        socket
            .connect(address)
            .await
            .map(|_stream| started.elapsed())
            .map_err(PingError::Io)
    };
    let run = async {
        if happy.races(addresses.len()) {
            race_attempts(
                addresses.len(),
                happy.delay(),
                HAPPY_EYEBALLS_MAX_CONCURRENT,
                |index| attempt(addresses[index]),
            )
            .await
        } else {
            sequential_attempts(addresses.len(), |index| attempt(addresses[index])).await
        }
    };
    tokio::time::timeout_at(deadline, run)
        .await
        .map_err(|_| PingError::Timeout)?
}

/// Dials `target` through `outbound` and returns the time until the first
/// response byte of an HTTP `GET /generate_204`.
///
/// This is the latency a user actually sees: it includes the proxy handshake
/// (TCP, TLS or REALITY), the VLESS request header and one round trip to the
/// 204 endpoint. The timeout covers the whole probe; the returned duration
/// stops at the first response byte, and the status line is validated
/// afterwards so a captive portal or an error page is not reported as a
/// healthy server.
///
/// # Errors
///
/// See [`PingError`]: [`PingError::Outbound`] when the outbound cannot open
/// the stream, [`PingError::Timeout`] when no byte arrives in time,
/// [`PingError::UnexpectedResponse`] when the answer is not `204 No Content`.
pub async fn ping_outbound(
    outbound: &dyn Outbound,
    target: Target,
    timeout: Duration,
) -> Result<Duration, PingError> {
    tokio::time::timeout_at(probe_deadline(timeout), probe_http(outbound, target, true))
        .await
        .map_err(|_| PingError::Timeout)?
}

/// Dials `target` through `outbound` and measures the first response byte
/// of an HTTP request, accepting any HTTP status line.
///
/// Used by capability probes (for example "can this server reach IPv6?"),
/// where the question is whether a round trip completes at all, not whether
/// the target is a healthy `generate_204` endpoint. The target must still
/// answer HTTP; a bare TCP connect would not prove anything through proxies
/// that do not acknowledge the target connection.
///
/// # Errors
///
/// See [`PingError`]: [`PingError::Outbound`] when the stream cannot be
/// opened, [`PingError::Timeout`] when no byte arrives in time,
/// [`PingError::UnexpectedResponse`] when the answer is not HTTP.
pub async fn probe_outbound_http(
    outbound: &dyn Outbound,
    target: Target,
    timeout: Duration,
) -> Result<Duration, PingError> {
    tokio::time::timeout_at(probe_deadline(timeout), probe_http(outbound, target, false))
        .await
        .map_err(|_| PingError::Timeout)?
}

async fn probe_http(
    outbound: &dyn Outbound,
    target: Target,
    require_204: bool,
) -> Result<Duration, PingError> {
    let host = probe_host(&target.address);
    let request = format!(
        "GET {PROBE_PATH} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: SvWin/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    let started = Instant::now();
    let mut stream = outbound
        .connect(target)
        .await
        .map_err(PingError::Outbound)?;
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(PingError::Io)?;
    stream.flush().await.map_err(PingError::Io)?;

    // Time ends at the first byte: everything after it is validation.
    let mut byte = [0u8; 1];
    stream.read_exact(&mut byte).await.map_err(PingError::Io)?;
    let first_byte = started.elapsed();

    let mut line = Vec::with_capacity(32);
    line.push(byte[0]);
    while !line.ends_with(b"\n") && line.len() < MAX_STATUS_LINE {
        stream.read_exact(&mut byte).await.map_err(PingError::Io)?;
        line.push(byte[0]);
    }
    if require_204 {
        validate_status_line(&line)?;
    } else {
        validate_any_status_line(&line)?;
    }
    Ok(first_byte)
}

/// Accepts any HTTP/1.x status line: the path answered, the code is irrelevant.
fn validate_any_status_line(line: &[u8]) -> Result<(), PingError> {
    let line = std::str::from_utf8(line)
        .map_err(|_| PingError::UnexpectedResponse("non-UTF-8 status line".to_owned()))?
        .trim_end();
    if line.starts_with("HTTP/1.") {
        Ok(())
    } else {
        Err(PingError::UnexpectedResponse(line.to_owned()))
    }
}

fn probe_host(address: &VlessAddress) -> String {
    match address {
        VlessAddress::Domain(domain) => domain.to_string(),
        VlessAddress::Ipv4(ip) => ip.to_string(),
        VlessAddress::Ipv6(ip) => format!("[{ip}]"),
    }
}

fn validate_status_line(line: &[u8]) -> Result<(), PingError> {
    let line = std::str::from_utf8(line)
        .map_err(|_| PingError::UnexpectedResponse("non-UTF-8 status line".to_owned()))?
        .trim_end();
    let mut parts = line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    let status = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") || status != "204" {
        return Err(PingError::UnexpectedResponse(line.to_owned()));
    }
    Ok(())
}

fn new_socket(address: SocketAddr) -> std::io::Result<TcpSocket> {
    match address {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => TcpSocket::new_v6(),
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::BytesMut;
    use svwin_proto::config::Endpoint;
    use svwin_proto::vless::{
        VLESS_VERSION, VlessCommand, VlessError, VlessRequestHeader, VlessResponseHeader,
    };
    use tokio::io::AsyncRead;
    use tokio::net::TcpListener as TokioListener;
    use tokio::sync::{Barrier, oneshot};
    use uuid::Uuid;

    use super::*;
    use crate::outbound::vless::{VlessOutbound, VlessSecurity};
    use crate::outbound::{NoopProtector, SharedProtector};

    const TIMEOUT: Duration = Duration::from_secs(2);

    fn noop() -> SharedProtector {
        std::sync::Arc::new(NoopProtector)
    }

    fn test_uuid() -> Uuid {
        Uuid::from_bytes([
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ])
    }

    fn vless_outbound(addr: SocketAddr) -> VlessOutbound {
        VlessOutbound::new_with_endpoint_security(
            Endpoint {
                host: addr.ip().to_string(),
                port: addr.port(),
            },
            test_uuid(),
            None,
            VlessSecurity::None,
            noop(),
        )
    }

    #[tokio::test]
    async fn ping_reaches_a_local_listener() {
        let server = spawn_mock(Reply::Http204 {
            delay: Duration::ZERO,
        })
        .await;

        let elapsed = ping_tcp("127.0.0.1", server.addr.port(), TIMEOUT, &NoopProtector)
            .await
            .expect("loopback connects");
        assert!(elapsed <= TIMEOUT, "measured {elapsed:?}");
    }

    #[tokio::test]
    async fn ping_refused_port_is_an_io_error() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("address").port();
        drop(listener);

        let error = ping_tcp("127.0.0.1", port, TIMEOUT, &NoopProtector)
            .await
            .expect_err("nothing listens");
        assert!(matches!(error, PingError::Io(_)), "unexpected: {error:?}");
    }

    #[derive(Debug, Default)]
    struct RecordingProtector {
        calls: AtomicUsize,
        fds: Mutex<Vec<i32>>,
    }

    impl SocketProtector for RecordingProtector {
        fn protect(&self, fd: std::os::fd::RawFd) -> Result<(), ProtectError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.fds.lock().expect("test mutex").push(fd);
            Ok(())
        }
    }

    #[tokio::test]
    async fn ping_protects_the_socket_before_connecting() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("address").port();
        let protector = RecordingProtector::default();

        ping_tcp("127.0.0.1", port, TIMEOUT, &protector)
            .await
            .expect("loopback connects");

        assert_eq!(protector.calls.load(Ordering::Relaxed), 1);
        let fds = protector.fds.lock().expect("test mutex");
        assert_eq!(fds.len(), 1);
        assert!(fds[0] >= 0, "a real descriptor was protected: {fds:?}");
    }

    #[derive(Debug)]
    struct RefusingProtector;

    impl SocketProtector for RefusingProtector {
        fn protect(&self, fd: std::os::fd::RawFd) -> Result<(), ProtectError> {
            Err(ProtectError::new(fd, "test refuses"))
        }
    }

    #[tokio::test]
    async fn ping_reports_protect_failures() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("address").port();

        let error = ping_tcp("127.0.0.1", port, TIMEOUT, &RefusingProtector)
            .await
            .expect_err("protection fails");
        assert!(
            matches!(error, PingError::Protect(_)),
            "unexpected: {error:?}"
        );
    }

    /// How the mock VLESS server answers the HTTP request.
    #[derive(Clone, Copy)]
    enum Reply {
        /// VLESS response header + `HTTP/1.1 204 No Content`, after `delay`.
        Http204 { delay: Duration },
        /// VLESS response header + `HTTP/1.1 200 OK`.
        Http200,
        /// Accept the request and never answer.
        Silent,
    }

    struct MockServer {
        addr: SocketAddr,
        seen: oneshot::Receiver<VlessRequestHeader>,
    }

    /// Local VLESS server: parses the request header, reads the HTTP request
    /// and answers per [`Reply`]. Connections that close before a complete
    /// header are ignored, so a plain TCP probe may share the port.
    async fn spawn_mock(reply: Reply) -> MockServer {
        spawn_mock_with(reply, None).await
    }

    async fn spawn_mock_with(reply: Reply, barrier: Option<std::sync::Arc<Barrier>>) -> MockServer {
        let listener = TokioListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        let (tx, seen) = oneshot::channel();
        tokio::spawn(async move {
            let mut tx = Some(tx);
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let Some(header) = read_request(&mut stream).await else {
                    continue;
                };
                if let Some(tx) = tx.take() {
                    let _ = tx.send(header);
                }
                if !read_http_request(&mut stream).await {
                    continue;
                }
                if let Some(barrier) = barrier.as_ref() {
                    barrier.wait().await;
                }
                match reply {
                    Reply::Http204 { delay } => {
                        tokio::time::sleep(delay).await;
                        let mut response = BytesMut::new();
                        VlessResponseHeader {
                            version: VLESS_VERSION,
                            addons: Vec::new(),
                        }
                        .encode(&mut response)
                        .expect("encode response header");
                        response.extend_from_slice(
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
                        );
                        let _ = stream.write_all(&response).await;
                    }
                    Reply::Http200 => {
                        let mut response = BytesMut::new();
                        VlessResponseHeader {
                            version: VLESS_VERSION,
                            addons: Vec::new(),
                        }
                        .encode(&mut response)
                        .expect("encode response header");
                        response
                            .extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                        let _ = stream.write_all(&response).await;
                    }
                    Reply::Silent => {
                        // Hold the connection open without answering.
                        let mut byte = [0u8; 1];
                        let _ = stream.read_exact(&mut byte).await;
                    }
                }
            }
        });
        MockServer { addr, seen }
    }

    async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> Option<VlessRequestHeader> {
        let mut buf = BytesMut::new();
        let mut byte = [0u8; 1];
        loop {
            let mut candidate = buf.clone().freeze();
            match VlessRequestHeader::decode(&mut candidate) {
                Ok(header) => return Some(header),
                Err(VlessError::Short) => {
                    stream.read_exact(&mut byte).await.ok()?;
                    buf.extend_from_slice(&byte);
                }
                Err(error) => panic!("invalid VLESS request: {error}"),
            }
        }
    }

    async fn read_http_request<S: AsyncRead + Unpin>(stream: &mut S) -> bool {
        let mut request = Vec::new();
        let mut byte = [0u8; 1];
        while !request.ends_with(b"\r\n\r\n") {
            if stream.read_exact(&mut byte).await.is_err() || request.len() > 8192 {
                return false;
            }
            request.push(byte[0]);
        }
        true
    }

    #[tokio::test]
    async fn ping_outbound_measures_until_the_204_reply() {
        let delay = Duration::from_millis(80);
        let server = spawn_mock(Reply::Http204 { delay }).await;

        let elapsed = ping_outbound(&vless_outbound(server.addr), probe_target(), TIMEOUT)
            .await
            .expect("real probe answers");

        assert!(
            elapsed >= delay,
            "real {elapsed:?} must include the server delay {delay:?}"
        );
        let header = server.seen.await.expect("server saw the request");
        assert_eq!(header.command, VlessCommand::Tcp);
        assert_eq!(header.port, PROBE_PORT);
        assert_eq!(header.address, VlessAddress::Domain(PROBE_HOST.into()));
    }

    #[tokio::test]
    async fn ping_outbound_times_out_on_a_silent_server() {
        let server = spawn_mock(Reply::Silent).await;
        let timeout = Duration::from_millis(150);

        let started = Instant::now();
        let error = ping_outbound(&vless_outbound(server.addr), probe_target(), timeout)
            .await
            .expect_err("silent server must time out");

        assert!(matches!(error, PingError::Timeout), "unexpected: {error:?}");
        assert!(started.elapsed() >= timeout);
    }

    #[tokio::test]
    async fn ping_outbound_reports_a_refused_server() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("address");
        drop(listener);

        let error = ping_outbound(&vless_outbound(addr), probe_target(), TIMEOUT)
            .await
            .expect_err("nothing listens");
        assert!(
            matches!(error, PingError::Outbound(_)),
            "unexpected: {error:?}"
        );
    }

    #[tokio::test]
    async fn ping_outbound_rejects_a_non_204_answer() {
        let server = spawn_mock(Reply::Http200).await;

        let error = ping_outbound(&vless_outbound(server.addr), probe_target(), TIMEOUT)
            .await
            .expect_err("200 is not a healthy 204 endpoint");
        assert!(
            matches!(error, PingError::UnexpectedResponse(_)),
            "unexpected: {error:?}"
        );
    }

    #[tokio::test]
    async fn probe_outbound_http_accepts_a_non_204_answer() {
        let server = spawn_mock(Reply::Http200).await;

        let elapsed = probe_outbound_http(&vless_outbound(server.addr), probe_target(), TIMEOUT)
            .await
            .expect("any HTTP status proves the path");

        assert!(elapsed <= TIMEOUT, "measured {elapsed:?}");
        server.seen.await.expect("server saw the request");
    }

    #[tokio::test]
    async fn probe_outbound_http_times_out_on_a_silent_server() {
        let server = spawn_mock(Reply::Silent).await;
        let timeout = Duration::from_millis(150);

        let error = probe_outbound_http(&vless_outbound(server.addr), probe_target(), timeout)
            .await
            .expect_err("silent server must time out");

        assert!(matches!(error, PingError::Timeout), "unexpected: {error:?}");
    }

    #[tokio::test]
    async fn real_probe_is_never_faster_than_tcp() {
        let server = spawn_mock(Reply::Http204 {
            delay: Duration::from_millis(100),
        })
        .await;
        let port = server.addr.port();
        let outbound = vless_outbound(server.addr);

        // Both probes start in the same run, so scheduler noise hits them
        // equally; the real probe additionally waits for the 204 answer.
        let (tcp, real) = tokio::join!(
            ping_tcp("127.0.0.1", port, TIMEOUT, &NoopProtector),
            ping_outbound(&outbound, probe_target(), TIMEOUT),
        );
        let tcp = tcp.expect("tcp probe");
        let real = real.expect("real probe");

        assert!(
            real + Duration::from_millis(10) >= tcp,
            "real {real:?} is much faster than tcp {tcp:?}"
        );
    }

    #[tokio::test]
    async fn huge_timeouts_do_not_overflow_the_deadline() {
        // The JNI boundary passes any jlong of milliseconds: Duration::MAX
        // used to panic in `Instant + Duration` before the probe ran.
        let server = spawn_mock(Reply::Http204 {
            delay: Duration::ZERO,
        })
        .await;
        let elapsed = ping_tcp(
            "127.0.0.1",
            server.addr.port(),
            Duration::MAX,
            &NoopProtector,
        )
        .await
        .expect("loopback connects");
        assert!(elapsed <= TIMEOUT, "measured {elapsed:?}");

        let elapsed = ping_outbound(&vless_outbound(server.addr), probe_target(), Duration::MAX)
            .await
            .expect("real probe answers");
        assert!(elapsed <= TIMEOUT, "measured {elapsed:?}");
    }

    #[test]
    fn probe_deadline_caps_only_absurd_timeouts() {
        let now = tokio::time::Instant::now();
        let capped = probe_deadline(Duration::MAX) - now;
        assert!(
            capped <= MAX_PROBE_TIMEOUT + Duration::from_secs(1),
            "{capped:?}"
        );
        assert!(capped >= MAX_PROBE_TIMEOUT - Duration::from_secs(1));
        let small = probe_deadline(Duration::from_millis(5)) - now;
        assert!(small <= Duration::from_millis(6), "{small:?}");
    }

    #[tokio::test]
    async fn probes_run_in_parallel() {
        // Every server waits until all three probes have arrived: a serial
        // pool would deadlock until the timeout instead of answering.
        let barrier = std::sync::Arc::new(Barrier::new(3));
        let mut servers = Vec::new();
        for _ in 0..3 {
            servers.push(
                spawn_mock_with(
                    Reply::Http204 {
                        delay: Duration::ZERO,
                    },
                    Some(barrier.clone()),
                )
                .await,
            );
        }
        let outbounds: Vec<VlessOutbound> =
            servers.iter().map(|s| vless_outbound(s.addr)).collect();

        let started = Instant::now();
        let (a, b, c) = tokio::join!(
            ping_outbound(&outbounds[0], probe_target(), TIMEOUT),
            ping_outbound(&outbounds[1], probe_target(), TIMEOUT),
            ping_outbound(&outbounds[2], probe_target(), TIMEOUT),
        );

        assert!(a.is_ok(), "first probe: {a:?}");
        assert!(b.is_ok(), "second probe: {b:?}");
        assert!(c.is_ok(), "third probe: {c:?}");
        assert!(started.elapsed() < TIMEOUT, "probes were serialized");
    }
}
