//! Direct outbound: a plain TCP connection to the target (design §1.4).
//!
//! This is the `freedom`/`direct` path: no proxy server is involved, so the
//! connector only carries the socket protector. Domain targets are resolved by
//! the operating system resolver through tokio; the pluggable DNS layer is a
//! separate task.

use std::future::Future;
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use svwin_proto::vless::VlessAddress;
use tokio::net::{TcpStream, UdpSocket};

use super::{
    BoxedStream, DialStrategy, MAX_UDP_PAYLOAD, OpenUdpFuture, Outbound, OutboundError,
    SharedProtector, Target, UdpSession,
};

/// Connects straight to the target without a proxy.
#[derive(Debug, Clone)]
pub struct DirectOutbound {
    /// Excludes outbound sockets from the VPN tunnel.
    protector: SharedProtector,
    /// Address families kept when resolving the target
    /// (`sockopt.domainStrategy`).
    domain_strategy: DialStrategy,
    /// Happy Eyeballs policy for the target dial.
    happy_eyeballs: super::HappyEyeballs,
}

impl DirectOutbound {
    /// Creates a direct outbound whose sockets are protected by `protector`.
    pub fn new(protector: SharedProtector) -> Self {
        Self {
            protector,
            domain_strategy: DialStrategy::AsIs,
            happy_eyeballs: super::HappyEyeballs::Auto,
        }
    }

    /// Applies `sockopt.domainStrategy` to the target resolution.
    pub fn with_domain_strategy(mut self, strategy: DialStrategy) -> Self {
        self.domain_strategy = strategy;
        self
    }

    /// Applies the Happy Eyeballs policy to the target dial.
    pub fn with_happy_eyeballs(mut self, happy: super::HappyEyeballs) -> Self {
        self.happy_eyeballs = happy;
        self
    }

    /// Opens a plain TCP connection to `target` and enables `TCP_NODELAY`.
    ///
    /// Every candidate socket is protected before it connects
    /// (`super::connect_tcp_with`): a socket that is not excluded from the tunnel
    /// would loop back into our own TUN.
    pub async fn connect_tcp(&self, target: &Target) -> Result<TcpStream, OutboundError> {
        let host = target_host(&target.address);
        super::connect_tcp_with(
            &host,
            target.port,
            self.protector.as_ref(),
            self.domain_strategy,
            self.happy_eyeballs,
            super::DEFAULT_DIAL_TIMEOUT,
        )
        .await
    }

    /// Opens a connected UDP socket to `target`.
    ///
    /// The socket is protected before it talks to the peer: an unprotected
    /// socket would send its datagrams back into our own TUN. Connecting makes
    /// the kernel filter replies to the target, so the session never needs an
    /// address on receive.
    pub async fn connect_udp(&self, target: &Target) -> Result<UdpSocket, OutboundError> {
        let host = target_host(&target.address);
        // An IP literal needs no resolver, and Xray applies `domainStrategy`
        // only to domain destinations: filtering a literal would reject a
        // dialable address (an IPv4 literal under `UseIPv6`).
        let addresses = match host.parse::<std::net::IpAddr>() {
            Ok(ip) => vec![std::net::SocketAddr::new(ip, target.port)],
            Err(_) => self.domain_strategy.filter(
                tokio::net::lookup_host((host.as_str(), target.port))
                    .await?
                    .collect(),
            ),
        };
        let mut last_error = None;
        for address in addresses {
            let bind = if address.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            // A family this host cannot open (IPv6 disabled in the kernel)
            // must not abort the whole session: the next address may be of
            // the other family and would work.
            let socket = match UdpSocket::bind(bind).await {
                Ok(socket) => socket,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };
            // A protect failure is a platform error, not a per-address one.
            self.protector.protect(socket.as_raw_fd())?;
            match socket.connect(address).await {
                Ok(()) => return Ok(socket),
                Err(error) => last_error = Some(error),
            }
        }
        match last_error {
            Some(error) => Err(error.into()),
            None => Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("{host}:{} resolved to no addresses", target.port),
            )
            .into()),
        }
    }
}

/// Host part of a target as a string the resolver accepts.
fn target_host(address: &VlessAddress) -> String {
    match address {
        VlessAddress::Ipv4(address) => address.to_string(),
        VlessAddress::Ipv6(address) => address.to_string(),
        VlessAddress::Domain(domain) => domain.to_string(),
    }
}

/// A plain TCP socket returned as a boxed stream, marker for the relay.
///
/// The relay downcasts boxed streams to this type to learn that the stream is
/// an OS socket it may hand to `splice(2)` (T217). It is a transparent
/// wrapper: reads, writes and shutdown go straight to the socket, so every
/// other consumer behaves exactly as with the bare `TcpStream`.
pub struct PlainTcpStream(TcpStream);

impl PlainTcpStream {
    /// The wrapped plain socket.
    pub(crate) fn as_tcp(&self) -> &TcpStream {
        &self.0
    }

    /// The wrapped plain socket, mutably (the io_uring relay fast path takes
    /// over its read side).
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    pub(crate) fn as_tcp_mut(&mut self) -> &mut TcpStream {
        &mut self.0
    }
}

impl tokio::io::AsyncRead for PlainTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for PlainTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl Outbound for DirectOutbound {
    fn connect<'a>(
        &'a self,
        target: Target,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            let stream: BoxedStream = Box::new(PlainTcpStream(self.connect_tcp(&target).await?));
            Ok(stream)
        })
    }

    fn open_udp<'a>(&'a self, target: Target) -> OpenUdpFuture<'a> {
        Box::pin(async move {
            let socket = self.connect_udp(&target).await?;
            let session: Box<dyn UdpSession> = Box::new(DirectUdpSession {
                socket,
                // Reused across datagrams: one 64 KiB zero-fill per session,
                // not per packet (games send mostly small datagrams).
                buffer: vec![0u8; MAX_UDP_PAYLOAD],
            });
            Ok(session)
        })
    }
}

/// One connected UDP socket: the plain `freedom` datagram path.
struct DirectUdpSession {
    socket: UdpSocket,
    buffer: Vec<u8>,
}

impl UdpSession for DirectUdpSession {
    fn send<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            self.socket.send(payload).await?;
            Ok(())
        })
    }

    fn recv(&mut self) -> Pin<Box<dyn Future<Output = Result<Bytes, OutboundError>> + Send + '_>> {
        Box::pin(async move {
            let read = self.socket.recv(&mut self.buffer).await?;
            Ok(Bytes::copy_from_slice(&self.buffer[..read]))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use svwin_proto::vless::VlessAddress;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    use super::DirectOutbound;
    use crate::outbound::{NoopProtector, Outbound, ProtectError, SocketProtector, Target};

    async fn spawn_echo_server() -> std::net::SocketAddr {
        spawn_echo_server_on("127.0.0.1:0").await.expect("bind")
    }

    /// TCP echo server on `bind`; `None` when the address is unavailable
    /// (the test then skips, e.g. a host without IPv6).
    async fn spawn_echo_server_on(bind: &str) -> Option<std::net::SocketAddr> {
        let listener = TcpListener::bind(bind).await.ok()?;
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 1024];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(read) => {
                        if stream.write_all(&buf[..read]).await.is_err() {
                            return;
                        }
                    }
                }
            }
        });
        Some(addr)
    }

    fn target(port: u16) -> Target {
        Target {
            address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
            port,
        }
    }

    /// Records protected descriptors; optionally fails.
    #[derive(Debug, Default)]
    struct RecordingProtector {
        fds: Mutex<Vec<i32>>,
        fail: bool,
    }

    impl SocketProtector for RecordingProtector {
        fn protect(&self, fd: std::os::fd::RawFd) -> Result<(), ProtectError> {
            self.fds.lock().expect("lock").push(fd);
            if self.fail {
                return Err(ProtectError::new(fd, "denied by test"));
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn echoes_data_through_direct_connection() {
        let addr = spawn_echo_server().await;
        let mut stream = DirectOutbound::new(Arc::new(NoopProtector))
            .connect(target(addr.port()))
            .await
            .expect("connect");
        stream.write_all(b"ping").await.expect("write");
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"ping");
    }

    #[tokio::test]
    async fn sets_tcp_nodelay() {
        let addr = spawn_echo_server().await;
        let stream = DirectOutbound::new(Arc::new(NoopProtector))
            .connect_tcp(&target(addr.port()))
            .await
            .expect("connect");
        assert!(stream.nodelay().expect("query TCP_NODELAY"));
    }

    /// T215: the dial path applies the bounded-queue / fail-fast tuning.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tunes_outbound_socket_options() {
        use std::os::fd::AsRawFd;

        use svwin_transport::sockopts::{
            TCP_KEEPALIVE_IDLE_SECS, TCP_NOTSENT_LOWAT_BYTES, TCP_USER_TIMEOUT_MS,
        };

        fn get_opt(
            fd: std::os::fd::RawFd,
            level: libc::c_int,
            optname: libc::c_int,
        ) -> libc::c_int {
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
            assert_eq!(rc, 0, "getsockopt {optname}");
            value
        }

        let addr = spawn_echo_server().await;
        let stream = DirectOutbound::new(Arc::new(NoopProtector))
            .connect_tcp(&target(addr.port()))
            .await
            .expect("connect");
        let fd = stream.as_raw_fd();
        // Option numbers (tcp(7) ABI), not libc constants, matching sockopts.rs.
        assert_eq!(
            get_opt(fd, libc::IPPROTO_TCP, 25),
            TCP_NOTSENT_LOWAT_BYTES as libc::c_int,
            "TCP_NOTSENT_LOWAT"
        );
        assert_eq!(
            get_opt(fd, libc::IPPROTO_TCP, 18),
            TCP_USER_TIMEOUT_MS as libc::c_int,
            "TCP_USER_TIMEOUT"
        );
        assert_eq!(get_opt(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE), 1);
        assert_eq!(
            get_opt(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE),
            TCP_KEEPALIVE_IDLE_SECS as libc::c_int
        );
    }

    #[tokio::test]
    async fn refused_connection_is_io_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        drop(listener);

        let err = DirectOutbound::new(Arc::new(NoopProtector))
            .connect(target(addr.port()))
            .await
            .err()
            .expect("connect to a closed port must fail");
        assert!(
            matches!(err, crate::outbound::OutboundError::Io(_)),
            "unexpected: {err:?}"
        );
    }

    #[tokio::test]
    async fn protects_the_socket_before_connecting() {
        let addr = spawn_echo_server().await;
        let protector = Arc::new(RecordingProtector::default());
        let stream = DirectOutbound::new(protector.clone())
            .connect_tcp(&target(addr.port()))
            .await
            .expect("connect");
        use std::os::fd::AsRawFd;
        assert_eq!(
            protector.fds.lock().expect("lock").as_slice(),
            &[stream.as_raw_fd()],
            "exactly the connected socket is protected, exactly once"
        );
    }

    #[tokio::test]
    async fn protect_failure_prevents_the_connection() {
        // Nothing listens: if `connect` were attempted anyway the test would
        // be indistinguishable from success, so the protector fails and the
        // listener proves no SYN was sent.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let protector = Arc::new(RecordingProtector {
            fds: Mutex::new(Vec::new()),
            fail: true,
        });
        let error = DirectOutbound::new(protector.clone())
            .connect_tcp(&target(addr.port()))
            .await
            .expect_err("protect failure must fail the connect");
        assert!(
            matches!(error, crate::outbound::OutboundError::Protect(_)),
            "unexpected: {error:?}"
        );
        assert_eq!(protector.fds.lock().expect("lock").len(), 1);
        let accepted = tokio::time::timeout(Duration::from_millis(100), listener.accept()).await;
        assert!(accepted.is_err(), "the connection must not be opened");
    }

    async fn spawn_udp_echo() -> std::net::SocketAddr {
        spawn_udp_echo_on("127.0.0.1:0").await.expect("bind")
    }

    /// UDP echo server on `bind`; `None` when the address is unavailable.
    async fn spawn_udp_echo_on(bind: &str) -> Option<std::net::SocketAddr> {
        let socket = UdpSocket::bind(bind).await.ok()?;
        let addr = socket.local_addr().expect("local addr");
        tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            loop {
                let Ok((read, peer)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                if socket.send_to(&buffer[..read], peer).await.is_err() {
                    return;
                }
            }
        });
        Some(addr)
    }

    #[tokio::test]
    async fn udp_echoes_through_direct_session() {
        let addr = spawn_udp_echo().await;
        let mut session = DirectOutbound::new(Arc::new(NoopProtector))
            .open_udp(target(addr.port()))
            .await
            .expect("open udp");
        session.send(b"ping").await.expect("send");
        assert_eq!(&session.recv().await.expect("recv")[..], b"ping");
        session.send(b"second").await.expect("send");
        assert_eq!(&session.recv().await.expect("recv")[..], b"second");
    }

    #[tokio::test]
    async fn second_udp_session_to_the_same_peer_works() {
        let addr = spawn_udp_echo().await;
        let outbound = DirectOutbound::new(Arc::new(NoopProtector));
        let mut first = outbound.open_udp(target(addr.port())).await.expect("first");
        first.send(b"one").await.expect("send");
        assert_eq!(&first.recv().await.expect("recv")[..], b"one");
        drop(first);
        let mut second = outbound
            .open_udp(target(addr.port()))
            .await
            .expect("second");
        second.send(b"two").await.expect("send");
        assert_eq!(&second.recv().await.expect("recv")[..], b"two");
    }

    #[tokio::test]
    async fn udp_domain_target_is_resolved() {
        let addr = spawn_udp_echo().await;
        let target = Target {
            address: VlessAddress::Domain("127.0.0.1".into()),
            port: addr.port(),
        };
        let mut session = DirectOutbound::new(Arc::new(NoopProtector))
            .open_udp(target)
            .await
            .expect("open udp");
        session.send(b"domain").await.expect("send");
        assert_eq!(&session.recv().await.expect("recv")[..], b"domain");
    }

    /// Xray applies `domainStrategy` only to domain targets; an IP literal
    /// needs no resolution, so `UseIPv6` must not drop an IPv4 literal (the
    /// old code resolved the literal and then filtered it to nothing).
    #[tokio::test]
    async fn udp_literal_target_is_not_filtered_by_the_domain_strategy() {
        let addr = spawn_udp_echo().await;
        let outbound = DirectOutbound::new(Arc::new(NoopProtector))
            .with_domain_strategy(crate::outbound::DialStrategy::UseIpv6);
        let mut session = outbound
            .open_udp(target(addr.port()))
            .await
            .expect("open udp to an IPv4 literal under UseIPv6");
        session.send(b"literal").await.expect("send");
        assert_eq!(&session.recv().await.expect("recv")[..], b"literal");
    }

    #[tokio::test]
    async fn udp_socket_is_protected_before_the_session_opens() {
        let addr = spawn_udp_echo().await;
        let protector = Arc::new(RecordingProtector::default());
        let _session = DirectOutbound::new(protector.clone())
            .open_udp(target(addr.port()))
            .await
            .expect("open udp");
        assert_eq!(protector.fds.lock().expect("lock").len(), 1);
    }

    #[tokio::test]
    async fn udp_protect_failure_prevents_the_session() {
        let addr = spawn_udp_echo().await;
        let protector = Arc::new(RecordingProtector {
            fds: Mutex::new(Vec::new()),
            fail: true,
        });
        let error = DirectOutbound::new(protector)
            .open_udp(target(addr.port()))
            .await
            .err()
            .expect("protect failure must fail the session");
        assert!(
            matches!(error, crate::outbound::OutboundError::Protect(_)),
            "unexpected: {error:?}"
        );
    }

    #[tokio::test]
    async fn dropping_the_stream_does_not_protect_again() {
        let addr = spawn_echo_server().await;
        let protector = Arc::new(RecordingProtector::default());
        let stream = DirectOutbound::new(protector.clone())
            .connect_tcp(&target(addr.port()))
            .await
            .expect("connect");
        drop(stream);
        assert_eq!(protector.fds.lock().expect("lock").len(), 1);
    }

    /// The dialer hands `VlessAddress::Ipv6` to the resolver as a bare
    /// literal (`::1`): `host.parse::<IpAddr>()` accepts it, a bracketed
    /// `[::1]` would not, and `lookup_host` would then have to guess.
    #[test]
    fn target_host_renders_ipv6_without_brackets() {
        let host = super::target_host(&VlessAddress::Ipv6(Ipv6Addr::LOCALHOST));
        assert_eq!(host, "::1");
        assert!(host.parse::<std::net::IpAddr>().is_ok());
    }

    #[tokio::test]
    async fn ipv6_tcp_target_connects_and_is_protected() {
        let Some(addr) = spawn_echo_server_on("[::1]:0").await else {
            return;
        };
        let protector = Arc::new(RecordingProtector::default());
        let target = Target {
            address: VlessAddress::Ipv6(Ipv6Addr::LOCALHOST),
            port: addr.port(),
        };
        let mut stream = DirectOutbound::new(protector.clone())
            .connect(target)
            .await
            .expect("connect to ::1");
        stream.write_all(b"ping6").await.expect("write");
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"ping6");
        assert_eq!(protector.fds.lock().expect("lock").len(), 1);
    }

    #[tokio::test]
    async fn ipv6_udp_target_connects_and_echoes() {
        let Some(addr) = spawn_udp_echo_on("[::1]:0").await else {
            return;
        };
        let target = Target {
            address: VlessAddress::Ipv6(Ipv6Addr::LOCALHOST),
            port: addr.port(),
        };
        let mut session = DirectOutbound::new(Arc::new(NoopProtector))
            .open_udp(target)
            .await
            .expect("open udp6");
        session.send(b"ping6").await.expect("send");
        assert_eq!(&session.recv().await.expect("recv")[..], b"ping6");
    }
}
