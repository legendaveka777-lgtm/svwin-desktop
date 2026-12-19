//! Rebindable UDP socket for QUIC connection migration (T225).
//!
//! A quinn endpoint owns its socket for its whole lifetime, and a QUIC
//! connection keeps its streams, keys and congestion state inside that
//! endpoint. When the device switches networks (Wi-Fi <-> LTE) the local
//! IP dies, so a socket bound to it blackholes every packet of every live
//! connection — even though QUIC was designed for exactly this (RFC 9000
//! §9: the connection migrates when packets arrive from a new address).
//!
//! [`RebindableUdpSocket`] sits between quinn and the kernel socket: the
//! endpoint holds this wrapper forever, and [`RebindableUdpSocket::rebind`]
//! swaps the inner socket for a freshly bound (and protected) one. Quinn
//! keeps sending on the same connection; the server sees the same
//! connection IDs from a new source address, validates the path and the
//! connection continues — no handshake, no stream loss.
//!
//! The swap is failure-atomic: the new socket is bound and protected
//! first, and only then replaces the old one, so a failed rebind keeps
//! the old socket (and reports the error) instead of breaking a
//! connection that might still work on the old path.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::task::{Context, Poll};

#[cfg(not(any(target_os = "linux", target_os = "android")))]
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;

use super::SharedProtector;

/// Maximum datagrams one batched `sendmmsg`/`recvmmsg` carries on Linux.
///
/// quinn hands the socket at most `quinn_udp::BATCH_SIZE` (32) receive buffers
/// per poll and coalesces at most `max_transmit_segments` datagrams into one
/// transmit, so 32 covers a full quinn batch in both directions while keeping
/// the stack `mmsghdr`/`iovec` arrays small. The kernel's own cap is
/// `UDP_MAX_SEGMENTS` (64).
#[cfg(any(target_os = "linux", target_os = "android"))]
const MAX_BATCH_SEGMENTS: usize = 32;

/// Binds one fresh non-blocking UDP socket on `bind` and protects it, so
/// its packets leave through the underlying network and not the TUN.
fn bind_fresh(bind: SocketAddr, protector: &SharedProtector) -> io::Result<UdpSocket> {
    let socket = std::net::UdpSocket::bind(bind)?;
    socket.set_nonblocking(true)?;
    protector
        .protect(socket.as_raw_fd())
        .map_err(io::Error::other)?;
    UdpSocket::from_std(socket)
}

/// UDP socket whose inner kernel socket can be reopened in place.
///
/// Quinn sees one stable [`quinn::AsyncUdpSocket`]; the device network
/// changing is reduced to swapping the socket underneath it.
pub struct RebindableUdpSocket {
    /// The socket quinn currently sends/receives on. Behind an `Arc` so a
    /// poll already in flight keeps the old socket alive until it
    /// returns; the swap itself is a pointer write.
    current: RwLock<Arc<UdpSocket>>,
    /// Template address every fresh socket binds (unspecified, ephemeral
    /// port): the family matches the dialed server address.
    bind: SocketAddr,
    protector: SharedProtector,
    /// Successful rebinds so far; also the poller's staleness check.
    generation: AtomicU64,
    /// Receive batch in use: starts at one datagram (the ping-pong case,
    /// the same cost as a plain `recvfrom`) and doubles up to
    /// [`MAX_BATCH_SEGMENTS`] while polls come back full. A burst reaches
    /// full batching in a few polls; a single-datagram flow never pays for
    /// 32 unused `mmsghdr` entries.
    #[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
    recv_batch: AtomicUsize,
}

impl RebindableUdpSocket {
    /// Current receive batch ceiling (see the `recv_batch` field).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn recv_batch(&self) -> usize {
        self.recv_batch.load(Ordering::Relaxed).max(1)
    }

    /// Folds one receive result into the batch ceiling: a full poll doubles
    /// it up to [`MAX_BATCH_SEGMENTS`], a short one drops back to what
    /// actually arrived.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn observe_recv_batch(&self, count: usize, received: usize) {
        let next = if received == count {
            (count * 2).min(MAX_BATCH_SEGMENTS)
        } else {
            received.max(1)
        };
        self.recv_batch.store(next, Ordering::Relaxed);
    }
}

impl RebindableUdpSocket {
    /// Binds a fresh protected socket on `bind` and wraps it.
    ///
    /// # Errors
    ///
    /// Bind, non-blocking setup, protection or tokio registration
    /// failure, in that order — the same failures the outbound's first
    /// dial already reports.
    pub fn bind_new(bind: SocketAddr, protector: SharedProtector) -> io::Result<Self> {
        let socket = bind_fresh(bind, &protector)?;
        Ok(Self {
            current: RwLock::new(Arc::new(socket)),
            bind,
            protector,
            generation: AtomicU64::new(0),
            recv_batch: AtomicUsize::new(1),
        })
    }

    /// Wraps an already bound socket (tests, and callers that bind their
    /// own). Rebinds bind `bind` and protect with `protector`.
    pub fn wrap(socket: UdpSocket, bind: SocketAddr, protector: SharedProtector) -> Self {
        Self {
            current: RwLock::new(Arc::new(socket)),
            bind,
            protector,
            generation: AtomicU64::new(0),
            recv_batch: AtomicUsize::new(1),
        }
    }

    /// The socket quinn should use right now.
    pub fn current(&self) -> Arc<UdpSocket> {
        self.current
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Number of successful rebinds.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Local address of the socket quinn currently uses.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.current().local_addr()
    }

    /// Reopens the physical socket on the (new) attachment point.
    ///
    /// The fresh socket is bound and protected before the swap; on any
    /// error the old socket stays in place and the error is returned.
    /// The old socket is dropped with the swap (in-flight polls keep
    /// their own reference until they return), so the old source
    /// address disappears and the server observes the migration.
    ///
    /// Returns the new local address.
    ///
    /// # Errors
    ///
    /// The fresh socket could not be bound, made non-blocking,
    /// protected or registered with tokio.
    pub fn rebind(&self) -> io::Result<SocketAddr> {
        let fresh = bind_fresh(self.bind, &self.protector)?;
        let address = fresh.local_addr()?;
        *self
            .current
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Arc::new(fresh);
        self.generation.fetch_add(1, Ordering::AcqRel);
        Ok(address)
    }
}

impl fmt::Debug for RebindableUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RebindableUdpSocket")
            .field("local_addr", &self.local_addr().ok())
            .field("generation", &self.generation())
            .finish_non_exhaustive()
    }
}

impl quinn::AsyncUdpSocket for RebindableUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(RebindPoller { socket: self })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        send_transmit(&self.current(), transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || metas.is_empty() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "rebindable socket received no buffer",
            )));
        }
        let socket = self.current();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            self.recv_datagrams(&socket, cx, bufs, metas)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let mut read = ReadBuf::new(&mut bufs[0]);
            match socket.poll_recv_from(cx, &mut read) {
                Poll::Ready(Ok(address)) => {
                    let len = read.filled().len();
                    metas[0] = quinn::udp::RecvMeta {
                        addr: address,
                        len,
                        stride: len,
                        ecn: None,
                        dst_ip: None,
                    };
                    Poll::Ready(Ok(1))
                }
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                Poll::Pending => Poll::Pending,
            }
        }
    }

    fn max_transmit_segments(&self) -> usize {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            MAX_BATCH_SEGMENTS
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            1
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.current().local_addr()
    }
}

/// Sends one quinn transmit, batching its GSO segments into one syscall where
/// the platform supports it.
///
/// With one segment (no GSO) this is exactly the old single `send_to`; with
/// several it is one `sendmsg` carrying `UDP_SEGMENT` (or one `sendmmsg` on a
/// kernel without it) instead of one syscall per datagram.
fn send_transmit(socket: &UdpSocket, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
    let segment = transmit
        .segment_size
        .unwrap_or(transmit.contents.len())
        .max(1);
    if segment >= transmit.contents.len() {
        socket.try_send_to(transmit.contents, transmit.destination)?;
        return Ok(());
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        send_segments(socket, transmit.destination, transmit.contents, segment)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        for chunk in transmit.contents.chunks(segment) {
            socket.try_send_to(chunk, transmit.destination)?;
        }
        Ok(())
    }
}

/// One `sendmsg` with a `UDP_SEGMENT` control message for a whole GSO burst.
///
/// The kernel builds one skb and segments it, which is where most of GSO's
/// win over sending each datagram separately comes from (measured on the raw
/// QUIC upload: ~3.4x over per-datagram sends, while plain `sendmmsg` gave
/// ~1.3x). Falls back to `sendmmsg` when the kernel lacks `UDP_SEGMENT`
/// (pre-4.18): the control message is then rejected with `EINVAL`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn send_segments(
    socket: &UdpSocket,
    destination: SocketAddr,
    contents: &[u8],
    segment: usize,
) -> io::Result<()> {
    match send_gso(socket, destination, contents, segment) {
        Ok(()) => Ok(()),
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::EINVAL) | Some(libc::ENOPROTOOPT) | Some(libc::EOPNOTSUPP)
            ) =>
        {
            send_mmsg(socket, destination, contents, segment)
        }
        Err(error) => Err(error),
    }
}

/// `SOL_UDP`/`UDP_SEGMENT` (Linux `udp.h`): stable kernel ABI, not exposed by
/// every libc version.
#[cfg(any(target_os = "linux", target_os = "android"))]
const UDP_SEGMENT: libc::c_int = 103;

/// One `sendmsg` carrying a `UDP_SEGMENT` control message.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn send_gso(
    socket: &UdpSocket,
    destination: SocketAddr,
    contents: &[u8],
    segment: usize,
) -> io::Result<()> {
    let (storage, addr_len) = sockaddr(destination);
    let iov = libc::iovec {
        iov_base: contents.as_ptr().cast_mut().cast(),
        iov_len: contents.len(),
    };
    // CMSG_SPACE(size_of::<u16>()) on a 64-bit platform.
    let mut control = [0u8; 32];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = (&storage as *const libc::sockaddr_storage)
        .cast_mut()
        .cast();
    msg.msg_namelen = addr_len;
    msg.msg_iov = &iov as *const libc::iovec as *mut libc::iovec;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(2) } as usize;
    // SAFETY: `msg` has room for exactly one cmsg (32 bytes of control
    // buffer); the segment size fits a u16 (a QUIC packet is at most 64 KiB).
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_UDP;
        (*cmsg).cmsg_type = UDP_SEGMENT;
        (*cmsg).cmsg_len = libc::CMSG_LEN(2) as usize;
        (libc::CMSG_DATA(cmsg) as *mut u16).write_unaligned(segment as u16);
    }
    let fd = socket.as_raw_fd();
    socket.try_io(tokio::io::Interest::WRITABLE, || {
        // SAFETY: every pointer in `msg` refers to a live local of this frame;
        // the kernel only reads them.
        let sent = unsafe { libc::sendmsg(fd, &msg, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })
}

/// One `sendmmsg` for a whole GSO burst, one message per datagram.
///
/// Used on kernels without `UDP_SEGMENT`. A partial send (the UDP send queue
/// filled mid-batch) drops the remaining datagrams, exactly as a full queue
/// would for a kernel GSO batch; QUIC treats that as loss. `try_io` clears
/// the readiness token on `WouldBlock`, so quinn re-arms its poller instead
/// of spinning on a stale `Ready`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn send_mmsg(
    socket: &UdpSocket,
    destination: SocketAddr,
    contents: &[u8],
    segment: usize,
) -> io::Result<()> {
    let (storage, addr_len) = sockaddr(destination);
    let mut iovs: [libc::iovec; MAX_BATCH_SEGMENTS] = [libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    }; MAX_BATCH_SEGMENTS];
    let mut msgs: [libc::mmsghdr; MAX_BATCH_SEGMENTS] = [libc::mmsghdr {
        msg_hdr: libc::msghdr {
            msg_name: std::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: std::ptr::null_mut(),
            msg_iovlen: 0,
            msg_control: std::ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
        },
        msg_len: 0,
    }; MAX_BATCH_SEGMENTS];
    let mut count = 0;
    for (index, chunk) in contents
        .chunks(segment)
        .take(MAX_BATCH_SEGMENTS)
        .enumerate()
    {
        iovs[index] = libc::iovec {
            iov_base: chunk.as_ptr().cast_mut().cast(),
            iov_len: chunk.len(),
        };
        msgs[index].msg_hdr = libc::msghdr {
            msg_name: (&storage as *const libc::sockaddr_storage)
                .cast_mut()
                .cast(),
            msg_namelen: addr_len,
            msg_iov: &raw mut iovs[index],
            msg_iovlen: 1,
            msg_control: std::ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
        };
        count += 1;
    }
    debug_assert!(
        contents.chunks(segment).count() <= MAX_BATCH_SEGMENTS,
        "quinn ignored max_transmit_segments()"
    );
    let fd = socket.as_raw_fd();
    socket.try_io(tokio::io::Interest::WRITABLE, || {
        // SAFETY: every iovec points into `contents` (alive for the call) and
        // `msgs` has `count` initialized entries owned by this frame.
        let sent = unsafe {
            libc::sendmmsg(
                fd,
                msgs.as_mut_ptr(),
                count as libc::c_uint,
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        if (sent as usize) < count {
            log::debug!("quic udp: queued {sent}/{count} datagrams, dropping the tail");
        }
        Ok(())
    })
}

/// One `recvmmsg` filling every buffer quinn offered.
///
/// The stock `quinn-udp` receive path does exactly this; the single-datagram
/// wrapper it replaced cost one syscall and one readiness check per datagram.
#[cfg(any(target_os = "linux", target_os = "android"))]
impl RebindableUdpSocket {
    fn recv_datagrams(
        &self,
        socket: &UdpSocket,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // The batch ceiling adapts to the observed burst: see `recv_batch`.
        let count = bufs.len().min(metas.len()).min(self.recv_batch());
        // Zeroed once per poll: the kernel overwrites the entries it fills and
        // only those are read back.
        let mut addresses: [libc::sockaddr_storage; MAX_BATCH_SEGMENTS] =
            unsafe { std::mem::zeroed() };
        let mut iovs: [libc::iovec; MAX_BATCH_SEGMENTS] = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; MAX_BATCH_SEGMENTS];
        let mut msgs: [libc::mmsghdr; MAX_BATCH_SEGMENTS] = [libc::mmsghdr {
            msg_hdr: libc::msghdr {
                msg_name: std::ptr::null_mut(),
                msg_namelen: 0,
                msg_iov: std::ptr::null_mut(),
                msg_iovlen: 0,
                msg_control: std::ptr::null_mut(),
                msg_controllen: 0,
                msg_flags: 0,
            },
            msg_len: 0,
        }; MAX_BATCH_SEGMENTS];
        for index in 0..count {
            let buf = &mut bufs[index];
            iovs[index] = libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            };
            msgs[index].msg_hdr = libc::msghdr {
                msg_name: (&raw mut addresses[index]).cast(),
                msg_namelen: std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t,
                msg_iov: &raw mut iovs[index],
                msg_iovlen: 1,
                msg_control: std::ptr::null_mut(),
                msg_controllen: 0,
                msg_flags: 0,
            };
        }
        let fd = socket.as_raw_fd();
        let received = loop {
            match socket.poll_recv_ready(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
            // `try_io` clears the readiness token when the syscall reports
            // `WouldBlock`, so the next poll re-arms the waker instead of
            // returning a stale `Ready` forever.
            let result = socket.try_io(tokio::io::Interest::READABLE, || {
                // SAFETY: every message points at one live buffer and one
                // address slot of this frame; the kernel writes at most `count`
                // of them.
                let received = unsafe {
                    libc::recvmmsg(
                        fd,
                        msgs.as_mut_ptr(),
                        count as libc::c_uint,
                        libc::MSG_DONTWAIT,
                        std::ptr::null_mut(),
                    )
                };
                if received < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(received as usize)
            });
            match result {
                Ok(received) => break received,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(error) => return Poll::Ready(Err(error)),
            }
        };
        self.observe_recv_batch(count, received);
        for index in 0..received {
            let len = msgs[index].msg_len as usize;
            // SAFETY: the kernel filled this address slot for a received message.
            metas[index] = quinn::udp::RecvMeta {
                addr: unsafe { socket_addr(&addresses[index]) },
                len,
                stride: len,
                ecn: None,
                dst_ip: None,
            };
        }
        Poll::Ready(Ok(received))
    }
}

/// Converts a `SocketAddr` into the raw `sockaddr` a `sendmsg` expects.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn sockaddr(address: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match address {
        SocketAddr::V4(v4) => {
            let sin = unsafe { &mut *(&raw mut storage).cast::<libc::sockaddr_in>() };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = v4.port().to_be();
            sin.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.ip().octets()),
            };
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        }
        SocketAddr::V6(v6) => {
            let sin6 = unsafe { &mut *(&raw mut storage).cast::<libc::sockaddr_in6>() };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = v6.port().to_be();
            sin6.sin6_addr = libc::in6_addr {
                s6_addr: v6.ip().octets(),
            };
            sin6.sin6_flowinfo = v6.flowinfo();
            sin6.sin6_scope_id = v6.scope_id();
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        }
    }
}

/// Converts the `sockaddr` filled by `recvmmsg` back into a `SocketAddr`.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) unsafe fn socket_addr(storage: &libc::sockaddr_storage) -> SocketAddr {
    match libc::c_int::from(storage.ss_family) {
        libc::AF_INET => {
            // SAFETY: the family says this is a `sockaddr_in`, written by the
            // kernel into the same storage.
            let sin =
                unsafe { &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            SocketAddr::from((
                std::net::Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes()),
                u16::from_be(sin.sin_port),
            ))
        }
        libc::AF_INET6 => {
            // SAFETY: same, for `sockaddr_in6`.
            let sin6 = unsafe {
                &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
            };
            SocketAddr::from((
                std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr),
                u16::from_be(sin6.sin6_port),
            ))
        }
        _ => SocketAddr::from(([0, 0, 0, 0], 0)),
    }
}

/// Readiness poller that always delegates to the *current* socket, so a
/// rebind is picked up at the next poll instead of waiting on the dead
/// socket's readiness forever.
#[derive(Debug)]
struct RebindPoller {
    socket: Arc<RebindableUdpSocket>,
}

impl quinn::UdpPoller for RebindPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.socket.current().poll_send_ready(cx)
    }
}

/// Registry of the live endpoints' sockets of one outbound.
///
/// Every QUIC dial registers its [`RebindableUdpSocket`] together with
/// the endpoint built on it; a network-change rebind reopens each live
/// socket and calls [`quinn::Endpoint::rebind_abstract`] with the same
/// wrapper, which wakes the endpoint driver parked on the old socket's
/// readiness (without the wake the driver would only retry at the next
/// keep-alive timer). Dead entries (finished connections: the endpoint
/// dropped the connection) are pruned on the next rebind or register, so
/// the registry never pins a finished connection's socket. Callers register
/// only after the connection exists, so "no open connections" is exactly
/// "nothing left to migrate".
#[derive(Debug)]
struct LiveSocket {
    socket: Weak<RebindableUdpSocket>,
    endpoint: quinn::Endpoint,
    endpoint_socket: Arc<dyn quinn::AsyncUdpSocket>,
}

impl LiveSocket {
    /// Whether the connection behind this entry is finished: the endpoint
    /// has no open connections left. The registry's strong endpoint handle
    /// would otherwise keep a finished connection's socket (and its receive
    /// buffers) alive until the outbound itself is dropped.
    fn is_finished(&self) -> bool {
        self.endpoint.open_connections() == 0
    }
}

#[derive(Debug, Default)]
pub struct LiveSocketRegistry {
    sockets: Mutex<Vec<LiveSocket>>,
}

impl LiveSocketRegistry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Tracks `socket`/`endpoint` until the connection is dropped.
    ///
    /// Must be called once the connection exists (right after `connect_with`
    /// returned), not before: the entry is pruned as soon as its endpoint has
    /// no open connections, and an endpoint without a connection has nothing
    /// to migrate.
    ///
    /// `endpoint_socket` must be the exact `Arc<dyn AsyncUdpSocket>` the
    /// endpoint was built with (the rebindable itself, or an obfuscation
    /// wrapper above it): `rebind_abstract` hands it back to the
    /// endpoint, and handing a different layer would silently bypass
    /// the codec (plain hy2 passes its own test but breaks obfuscated).
    pub fn register(
        &self,
        socket: &Arc<RebindableUdpSocket>,
        endpoint: quinn::Endpoint,
        endpoint_socket: Arc<dyn quinn::AsyncUdpSocket>,
    ) {
        let mut sockets = self
            .sockets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        sockets.retain(|live| !live.is_finished());
        sockets.push(LiveSocket {
            socket: Arc::downgrade(socket),
            endpoint,
            endpoint_socket,
        });
    }

    /// Reopens every live socket; returns `(rebound, failed)`.
    ///
    /// A socket whose reopen fails keeps its old inner socket (see
    /// [`RebindableUdpSocket::rebind`]) and is counted as failed, so the
    /// caller can fall back to a full restart for that connection.
    pub fn rebind_all(&self) -> (usize, usize) {
        let mut sockets = self
            .sockets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut rebound = 0usize;
        let mut failed = 0usize;
        sockets.retain_mut(|live| match (live.is_finished(), live.socket.upgrade()) {
            (true, _) => false,
            (false, Some(socket)) => {
                match socket.rebind() {
                    Ok(_) => {
                        rebound += 1;
                        // Wake the driver parked on the old socket's
                        // readiness and update the connections' sender:
                        // harmless no-op states when the same wrapper is
                        // handed back, essential for prompt migration.
                        if let Err(error) =
                            live.endpoint.rebind_abstract(live.endpoint_socket.clone())
                        {
                            log::warn!(
                                "QUIC endpoint rebind wake failed (socket already swapped): {error}"
                            );
                        }
                    }
                    Err(error) => {
                        failed += 1;
                        log::warn!("QUIC socket rebind failed, keeping old socket: {error}");
                    }
                }
                true
            }
            (false, None) => false,
        });
        (rebound, failed)
    }

    /// Number of tracked entries (including not-yet-pruned dead ones).
    pub fn tracked(&self) -> usize {
        self.sockets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use svwin_transport::protect::{NoopProtector, ProtectError, SocketProtector};

    fn noop() -> SharedProtector {
        Arc::new(NoopProtector)
    }

    /// A rebindable wrapper over a fresh loopback socket.
    async fn loopback() -> (Arc<RebindableUdpSocket>, SocketAddr) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let address = socket.local_addr().expect("local addr");
        let rebindable = Arc::new(RebindableUdpSocket::wrap(
            socket,
            "127.0.0.1:0".parse().unwrap(),
            noop(),
        ));
        (rebindable, address)
    }

    /// Waits until quinn's poller reports the socket writable, as the quinn
    /// driver does before its first send.
    async fn writable(socket: &Arc<RebindableUdpSocket>) {
        use quinn::AsyncUdpSocket as _;
        let mut poller = Arc::clone(socket).create_io_poller();
        std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
            .await
            .expect("writable");
    }

    /// One batched receive drains every datagram quinn would offer buffers
    /// for, instead of one per poll (the stock `quinn-udp` behaviour).
    #[tokio::test]
    async fn batched_recv_drains_several_datagrams() {
        use quinn::AsyncUdpSocket as _;

        let (rebindable, address) = loopback().await;
        let peer = UdpSocket::bind("127.0.0.1:0").await.expect("peer");
        for payload in [b"one".as_slice(), b"two", b"three"] {
            peer.send_to(payload, address).await.expect("send");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;

        let mut storage = vec![0u8; 3 * 2048];
        let mut iovs: Vec<IoSliceMut<'_>> = storage.chunks_mut(2048).map(IoSliceMut::new).collect();
        let mut metas = vec![quinn::udp::RecvMeta::default(); iovs.len()];
        // The batch ceiling ramps from one: 1 datagram, then the remaining 2.
        let mut payloads: Vec<Vec<u8>> = Vec::new();
        for expected in [1usize, 2] {
            let received =
                std::future::poll_fn(|cx| rebindable.poll_recv(cx, &mut iovs, &mut metas))
                    .await
                    .expect("recv batch");
            assert_eq!(received, expected, "a poll drains its whole batch");
            payloads.extend(metas[..received].iter().zip(&iovs).map(|(meta, buf)| {
                assert_eq!(meta.stride, meta.len);
                buf[..meta.len].to_vec()
            }));
        }
        payloads.sort();
        assert_eq!(
            payloads,
            vec![b"one".to_vec(), b"three".to_vec(), b"two".to_vec()]
        );
    }

    /// One segmented transmit leaves as separate datagrams, in order, with
    /// the last one carrying the short tail.
    #[tokio::test]
    async fn segmented_transmit_sends_every_segment() {
        use quinn::AsyncUdpSocket as _;

        let (rebindable, _address) = loopback().await;
        let receiver = UdpSocket::bind("127.0.0.1:0").await.expect("receiver");
        let destination = receiver.local_addr().expect("receiver addr");

        let payload = vec![0xAB_u8; 3 * 100 + 40];
        let transmit = quinn::udp::Transmit {
            destination,
            ecn: None,
            contents: &payload,
            segment_size: Some(100),
            src_ip: None,
        };
        writable(&rebindable).await;
        rebindable.try_send(&transmit).expect("send batch");

        let mut lengths = Vec::new();
        for _ in 0..4 {
            let mut buf = vec![0u8; 2048];
            let (len, _) = receiver.recv_from(&mut buf).await.expect("recv");
            assert!(buf[..len].iter().all(|byte| *byte == 0xAB));
            lengths.push(len);
        }
        assert_eq!(lengths, vec![100, 100, 100, 40]);
    }

    /// The `sendmmsg` fallback (kernels without `UDP_SEGMENT`) sends every
    /// segment as its own datagram too.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn mmsg_fallback_sends_every_segment() {
        let (rebindable, _address) = loopback().await;
        let receiver = UdpSocket::bind("127.0.0.1:0").await.expect("receiver");
        let destination = receiver.local_addr().expect("receiver addr");

        let payload = vec![0xCD_u8; 2 * 64 + 10];
        writable(&rebindable).await;
        let socket = rebindable.current();
        send_mmsg(&socket, destination, &payload, 64).expect("send mmsg");

        let mut lengths = Vec::new();
        for _ in 0..3 {
            let mut buf = vec![0u8; 512];
            let (len, _) = receiver.recv_from(&mut buf).await.expect("recv");
            assert!(buf[..len].iter().all(|byte| *byte == 0xCD));
            lengths.push(len);
        }
        assert_eq!(lengths, vec![64, 64, 10]);
    }

    /// The receive batch ceiling follows the observed burst: full polls
    /// double it (up to the cap), a short one drops it back. A ping-pong flow
    /// therefore pays for one datagram (as with a plain `recvfrom`) while a
    /// burst reaches full batching within a few polls.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn recv_batch_follows_the_observed_burst() {
        use quinn::AsyncUdpSocket as _;

        let (rebindable, address) = loopback().await;
        let peer = UdpSocket::bind("127.0.0.1:0").await.expect("peer");
        assert_eq!(rebindable.recv_batch(), 1);

        // Eight queued datagrams: 1 + 2 + 4 leave seven after three full
        // polls, and the ceiling doubles on each of them.
        for index in 0..8u8 {
            peer.send_to(&[index], address).await.expect("send");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut storage = vec![0u8; 16 * 64];
        let mut iovs: Vec<IoSliceMut<'_>> = storage.chunks_mut(64).map(IoSliceMut::new).collect();
        let mut metas = vec![quinn::udp::RecvMeta::default(); iovs.len()];
        for expected in [1usize, 2, 4] {
            let received =
                std::future::poll_fn(|cx| rebindable.poll_recv(cx, &mut iovs, &mut metas))
                    .await
                    .expect("recv");
            assert_eq!(received, expected, "a full poll receives its whole batch");
            assert_eq!(rebindable.recv_batch(), expected * 2);
        }
        // One datagram left: a short poll drops the ceiling back to one.
        let received = std::future::poll_fn(|cx| rebindable.poll_recv(cx, &mut iovs, &mut metas))
            .await
            .expect("recv");
        assert_eq!(received, 1);
        assert_eq!(rebindable.recv_batch(), 1);
    }

    /// A hundred queued datagrams drain through the adaptive batch without
    /// losing or reordering any: the ceiling ramps 1, 2, 4, 8, 16, 32 and then
    /// stays at the cap, and every datagram arrives exactly once.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn hundred_datagrams_drain_through_the_adaptive_batch() {
        use quinn::AsyncUdpSocket as _;

        let (rebindable, address) = loopback().await;
        let peer = UdpSocket::bind("127.0.0.1:0").await.expect("peer");
        for index in 0..100u8 {
            peer.send_to(&[index], address).await.expect("send");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut storage = vec![0u8; 100 * 64];
        let mut iovs: Vec<IoSliceMut<'_>> = storage.chunks_mut(64).map(IoSliceMut::new).collect();
        let mut metas = vec![quinn::udp::RecvMeta::default(); iovs.len()];
        let mut seen = Vec::new();
        while seen.len() < 100 {
            let received =
                std::future::poll_fn(|cx| rebindable.poll_recv(cx, &mut iovs, &mut metas))
                    .await
                    .expect("recv batch");
            assert!(received > 0, "empty batch before all datagrams arrived");
            for (meta, buf) in metas[..received].iter().zip(&iovs) {
                assert_eq!(meta.stride, meta.len);
                seen.push(buf[..meta.len][0]);
            }
        }
        assert_eq!(
            seen,
            (0..100u8).collect::<Vec<_>>(),
            "datagrams lost or reordered"
        );
        // The last (short) poll drops the ceiling back to what arrived; the
        // ramp itself is covered by recv_batch_follows_the_observed_burst.
        assert!(rebindable.recv_batch() >= 1);
    }

    /// The batched socket advertises what it can actually do; the default
    /// of one segment is what silently disabled QUIC GSO.
    #[tokio::test]
    async fn socket_advertises_its_batching() {
        use quinn::AsyncUdpSocket as _;

        let (rebindable, _address) = loopback().await;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert!(rebindable.max_transmit_segments() > 1);
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        assert_eq!(rebindable.max_transmit_segments(), 1);
        // One buffer still describes one datagram (no GRO coalescing yet).
        assert_eq!(rebindable.max_receive_segments(), 1);
    }

    /// Protector that can be told to start failing (the second bind of a
    /// rebind after a network change that never came up).
    #[derive(Debug)]
    struct FlakyProtector {
        fail: AtomicBool,
    }

    impl SocketProtector for FlakyProtector {
        fn protect(&self, _fd: std::os::fd::RawFd) -> Result<(), ProtectError> {
            if self.fail.load(Ordering::Relaxed) {
                return Err(ProtectError::new(-1, "network not ready".to_owned()));
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn rebind_swaps_the_source_address_and_generation() {
        let socket = RebindableUdpSocket::bind_new("127.0.0.1:0".parse().unwrap(), noop()).unwrap();
        let before = socket.local_addr().unwrap();
        assert_eq!(socket.generation(), 0);

        let after = socket.rebind().unwrap();
        assert_eq!(after.ip(), before.ip());
        assert_ne!(after.port(), before.port(), "fresh ephemeral port");
        assert_eq!(socket.local_addr().unwrap(), after);
        assert_eq!(socket.generation(), 1);

        let third = socket.rebind().unwrap();
        assert_ne!(third.port(), after.port());
        assert_eq!(socket.generation(), 2);
    }

    #[tokio::test]
    async fn failed_rebind_keeps_the_old_socket_working() {
        let protector = Arc::new(FlakyProtector {
            fail: AtomicBool::new(false),
        });
        let shared: SharedProtector = protector.clone();
        let socket = RebindableUdpSocket::bind_new("127.0.0.1:0".parse().unwrap(), shared).unwrap();
        let before = socket.local_addr().unwrap();

        // A listening peer proves the old socket still sends after the
        // failed rebind.
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();

        protector.fail.store(true, Ordering::Relaxed);
        assert!(socket.rebind().is_err(), "protection must fail the swap");
        assert_eq!(socket.local_addr().unwrap(), before, "old socket kept");
        assert_eq!(socket.generation(), 0);

        socket
            .current()
            .send_to(b"still alive", peer_addr)
            .await
            .unwrap();
        let mut buffer = [0u8; 64];
        let (len, from) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            peer.recv_from(&mut buffer),
        )
        .await
        .expect("peer receives")
        .unwrap();
        assert_eq!(&buffer[..len], b"still alive");
        assert_eq!(from, before);
    }

    fn endpoint_for(socket: &Arc<RebindableUdpSocket>) -> quinn::Endpoint {
        quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socket.clone(),
            Arc::new(quinn::TokioRuntime),
        )
        .expect("endpoint")
    }

    /// Verifier for the throwaway handshake below: it never completes, so no
    /// certificate is ever checked.
    #[derive(Debug)]
    struct AcceptAny;

    impl rustls::client::danger::ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![rustls::SignatureScheme::RSA_PKCS1_SHA256]
        }
    }

    /// Client config for a handshake that never completes.
    fn throwaway_client_config() -> quinn::ClientConfig {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny))
            .with_no_client_auth();
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("QUIC client");
        quinn::ClientConfig::new(Arc::new(crypto))
    }

    #[tokio::test]
    async fn registry_prunes_dead_sockets_and_counts_failures() {
        let registry = LiveSocketRegistry::new();
        let live = Arc::new(
            RebindableUdpSocket::bind_new("127.0.0.1:0".parse().unwrap(), noop()).unwrap(),
        );
        let live_endpoint = endpoint_for(&live);
        // A connection keeps the entry alive: register is called after
        // connect, so an endpoint without one is finished by definition. A
        // dial to a silent address stays in flight (and counted) for the
        // duration of the test.
        let silent = UdpSocket::bind("127.0.0.1:0").await.expect("silent peer");
        let connecting = live_endpoint
            .connect_with(
                throwaway_client_config(),
                silent.local_addr().unwrap(),
                "localhost",
            )
            .expect("start connection");
        registry.register(&live, live_endpoint, live.clone());
        {
            let dead = Arc::new(
                RebindableUdpSocket::bind_new("127.0.0.1:0".parse().unwrap(), noop()).unwrap(),
            );
            let dead_endpoint = endpoint_for(&dead);
            registry.register(&dead, dead_endpoint, dead.clone());
        }
        assert_eq!(registry.tracked(), 2);

        let (rebound, failed) = registry.rebind_all();
        assert_eq!((rebound, failed), (1, 0));
        assert_eq!(registry.tracked(), 1, "connection-less entry pruned");
        assert_eq!(live.generation(), 1);
        drop(connecting);
    }
}
