//! "Salamander" obfuscation for Hysteria2 (protocol spec §"Salamander").
//!
//! Every QUIC datagram is wrapped as `salt || (payload XOR keystream)` where
//! the 8-byte salt is random per packet and
//! `keystream = BLAKE2b-256(password || salt)`, repeated to the payload
//! length. The salt travels in the clear, so the receiver derives the same
//! keystream and reverses the XOR.
//!
//! [`ObfsUdpSocket`] applies the codec to every datagram quinn sends or
//! receives, so the obfuscation sits below QUIC exactly as the protocol
//! requires (it must not touch individual QUIC frames).

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use blake2::{Blake2b256, Digest};
use thiserror::Error;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;

/// Length of the per-packet salt prefix.
pub const SALT_LEN: usize = 8;
/// Minimum accepted obfs password length.
pub const MIN_PSK_LEN: usize = 4;

/// Errors of the Salamander codec.
#[derive(Debug, Error)]
pub enum ObfsError {
    /// The datagram is too short to contain a salt and a payload.
    #[error("salamander datagram too short: {0} bytes")]
    TooShort(usize),
    /// The obfs password is too short to be a useful key.
    #[error("salamander password too short: {0} bytes (minimum {MIN_PSK_LEN})")]
    WeakKey(usize),
    /// The system random number generator failed.
    #[error("cannot generate salamander salt: {0}")]
    Random(#[from] getrandom::Error),
}

/// Salamander obfuscator keyed by the user password.
///
/// The key never appears in `Debug` output.
#[derive(Clone)]
pub struct Salamander {
    key: Vec<u8>,
}

impl Salamander {
    /// Creates an obfuscator from the Hysteria2 `obfs-password`.
    ///
    /// Passwords shorter than `MIN_PSK_LEN` are rejected: the XOR keystream
    /// is the only protection this layer provides.
    pub fn new(password: &str) -> Result<Self, ObfsError> {
        let key = password.as_bytes();
        if key.len() < MIN_PSK_LEN {
            return Err(ObfsError::WeakKey(key.len()));
        }
        Ok(Self { key: key.to_vec() })
    }

    /// Derives the 32-byte keystream for one packet.
    fn keystream(&self, salt: &[u8]) -> [u8; 32] {
        let mut hasher = Blake2b256::new();
        hasher.update(&self.key);
        hasher.update(salt);
        let digest = hasher.finalize();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&digest);
        hash
    }

    /// Encodes `payload` as `salt || obfuscated` into `out`.
    pub fn obfuscate_into(&self, payload: &[u8], out: &mut Vec<u8>) -> Result<(), ObfsError> {
        out.clear();
        self.obfuscate_append(payload, out)
    }

    /// Appends `salt || obfuscated` for `payload` to `out`.
    ///
    /// Used to pack a GSO batch of datagrams into one buffer: every segment
    /// needs its own salt, and the segments are sent as separate UDP
    /// datagrams in a single `sendmmsg` call.
    pub fn obfuscate_append(&self, payload: &[u8], out: &mut Vec<u8>) -> Result<(), ObfsError> {
        let mut salt = [0u8; SALT_LEN];
        getrandom::fill(&mut salt)?;
        let hash = self.keystream(&salt);
        out.reserve(SALT_LEN + payload.len());
        out.extend_from_slice(&salt);
        out.extend(
            payload
                .iter()
                .enumerate()
                .map(|(index, byte)| byte ^ hash[index % hash.len()]),
        );
        Ok(())
    }

    /// Decodes one datagram in place and returns the payload length.
    ///
    /// The payload is moved to the front of `packet`.
    pub fn deobfuscate(&self, packet: &mut [u8]) -> Result<usize, ObfsError> {
        if packet.len() <= SALT_LEN {
            return Err(ObfsError::TooShort(packet.len()));
        }
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&packet[..SALT_LEN]);
        let hash = self.keystream(&salt);
        let payload_len = packet.len() - SALT_LEN;
        for index in 0..payload_len {
            packet[index] = packet[SALT_LEN + index] ^ hash[index % hash.len()];
        }
        Ok(payload_len)
    }
}

impl fmt::Debug for Salamander {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Salamander")
            .field("key", &"[redacted]")
            .finish()
    }
}

/// UDP socket that Salamander-obfuscates every datagram for quinn.
///
/// Used with [`quinn::Endpoint::new_with_abstract_socket`] when the Hysteria2
/// configuration enables `obfs`.
///
/// The socket implements the two batching hooks of [`quinn::AsyncUdpSocket`]
/// that plain `quinn-udp` gets from the kernel for free:
///
/// - **send (GSO)**: quinn hands over up to [`MAX_TRANSMIT_SEGMENTS`]
///   coalesced QUIC datagrams in one [`quinn::udp::Transmit`]. Each is
///   obfuscated separately (its own salt) but all of them leave in one
///   `sendmmsg(2)` syscall. Without this the quinn default of one segment per
///   call costs one syscall, one salt hashing round and one obfuscation pass
///   per datagram.
/// - **receive (batching)**: all receive buffers quinn offers are filled with
///   one `recvmmsg(2)` syscall instead of one `recvfrom(2)` per datagram.
pub struct ObfsUdpSocket {
    /// Rebindable inner socket (T225): a network change swaps the kernel
    /// socket underneath the obfuscation layer, so the QUIC connection
    /// above it migrates with its streams intact.
    inner: Arc<crate::outbound::quic_rebind::RebindableUdpSocket>,
    obfs: Salamander,
    /// Reused send buffer: obfuscating a batch of datagrams must not
    /// allocate per packet.
    send_buf: Mutex<SendBatch>,
}

/// Receive/send batch bound. The kernel's `UDP_MAX_SEGMENTS` is 64; 32 keeps
/// the stack-sized `mmsghdr` arrays small and already amortises the syscall.
const MAX_TRANSMIT_SEGMENTS: usize = 32;

/// Obfuscated datagrams of one `Transmit`, back to back.
#[derive(Default)]
struct SendBatch {
    /// `salt || ciphertext` for every segment, concatenated.
    bytes: Vec<u8>,
    /// `(start, end)` of each datagram inside `bytes`.
    ranges: Vec<(usize, usize)>,
}

impl SendBatch {
    fn clear(&mut self) {
        self.bytes.clear();
        self.ranges.clear();
    }
}

impl ObfsUdpSocket {
    /// Wraps `inner`, obfuscating every datagram with `obfs`.
    ///
    /// The wrapper is rebindable with a no-op protector and the socket's
    /// own local address as the rebind template; production dials use
    /// [`Self::new_rebindable`] with the outbound's protector.
    pub fn new(inner: UdpSocket, obfs: Salamander) -> Self {
        let bind = inner.local_addr().unwrap_or_else(|_| {
            if inner.local_addr().is_ok_and(|addr| addr.is_ipv6()) {
                "[::]:0".parse().unwrap()
            } else {
                "0.0.0.0:0".parse().unwrap()
            }
        });
        Self::new_rebindable(
            Arc::new(crate::outbound::quic_rebind::RebindableUdpSocket::wrap(
                inner,
                bind,
                Arc::new(crate::outbound::NoopProtector),
            )),
            obfs,
        )
    }

    /// Wraps a shared rebindable socket (T225): the outbound keeps the
    /// same `Arc` in its live-socket registry and reopens the inner
    /// socket on a network change.
    pub fn new_rebindable(
        inner: Arc<crate::outbound::quic_rebind::RebindableUdpSocket>,
        obfs: Salamander,
    ) -> Self {
        Self {
            inner,
            obfs,
            send_buf: Mutex::new(SendBatch::default()),
        }
    }

    /// Packs `transmit` into `batch`, obfuscating every segment on its own.
    fn pack(&self, transmit: &quinn::udp::Transmit<'_>, batch: &mut SendBatch) -> io::Result<()> {
        let segment = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        for chunk in transmit.contents.chunks(segment) {
            let start = batch.bytes.len();
            self.obfs
                .obfuscate_append(chunk, &mut batch.bytes)
                .map_err(io::Error::other)?;
            batch.ranges.push((start, batch.bytes.len()));
        }
        Ok(())
    }
}

impl fmt::Debug for ObfsUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The send buffer holds obfuscated QUIC bytes; never print it.
        f.debug_struct("ObfsUdpSocket")
            .field("inner", &self.inner)
            .field("obfs", &self.obfs)
            .finish_non_exhaustive()
    }
}

impl quinn::AsyncUdpSocket for ObfsUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(ObfsPoller { socket: self })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        let mut batch = match self.send_buf.lock() {
            Ok(buffer) => buffer,
            // The buffer holds no invariants, so a poisoned lock is usable.
            Err(poisoned) => poisoned.into_inner(),
        };
        batch.clear();
        self.pack(transmit, &mut batch)?;
        debug_assert!(
            batch.ranges.len() <= MAX_TRANSMIT_SEGMENTS,
            "quinn ignored max_transmit_segments()"
        );
        send_batch(&self.inner.current(), transmit.destination, &batch)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            self.poll_recv_batch(cx, bufs, metas)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            self.poll_recv_sequential(cx, bufs, metas)
        }
    }

    fn max_transmit_segments(&self) -> usize {
        MAX_TRANSMIT_SEGMENTS
    }

    fn max_receive_segments(&self) -> usize {
        // Also the receive-buffer multiplier: quinn sizes each buffer as
        // `max_udp_payload_size * max_receive_segments`, and a Salamander
        // datagram is `SALT_LEN` bytes longer than the QUIC payload quinn
        // advertised it would accept. Two segments give that headroom.
        2
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

impl ObfsUdpSocket {
    /// Linux receive path: one `recvmmsg(2)` fills every buffer quinn offered.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn poll_recv_batch(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = bufs.len().min(metas.len()).min(MAX_TRANSMIT_SEGMENTS);
        if count == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "salamander socket received no buffer",
            )));
        }
        let mut addresses: [libc::sockaddr_storage; MAX_TRANSMIT_SEGMENTS] =
            unsafe { std::mem::zeroed() };
        let mut iovs: [libc::iovec; MAX_TRANSMIT_SEGMENTS] = unsafe { std::mem::zeroed() };
        let mut msgs: [libc::mmsghdr; MAX_TRANSMIT_SEGMENTS] = unsafe { std::mem::zeroed() };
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
        let socket = self.inner.current();
        let fd = socket.as_raw_fd();
        let received = loop {
            match socket.poll_recv_ready(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
            // `try_io` clears the readiness token when the syscall reports
            // `WouldBlock`, so the next `poll_recv_ready` re-arms the waker
            // instead of returning a stale `Ready` forever.
            let result = socket.try_io(tokio::io::Interest::READABLE, || {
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
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Poll::Ready(Err(error)),
            }
        };
        for index in 0..received {
            let len = msgs[index].msg_len as usize;
            let addr = unsafe { socket_addr(&addresses[index]) };
            let mut meta = quinn::udp::RecvMeta {
                addr,
                len: 0,
                stride: 0,
                ecn: None,
                dst_ip: None,
            };
            // Datagrams too short to carry salt + payload are not ours:
            // report them as empty and let quinn drop them.
            if let Ok(payload_len) = self.obfs.deobfuscate(&mut bufs[index][..len]) {
                meta.len = payload_len;
                meta.stride = payload_len;
            }
            metas[index] = meta;
        }
        Poll::Ready(Ok(received))
    }

    /// Non-Linux receive path: drain every ready buffer without blocking.
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn poll_recv_sequential(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = bufs.len().min(metas.len());
        let socket = self.inner.current();
        let mut filled = 0;
        while filled < count {
            let mut read = ReadBuf::new(&mut bufs[filled]);
            let addr = match socket.poll_recv_from(cx, &mut read) {
                Poll::Ready(Ok(addr)) => addr,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending if filled == 0 => return Poll::Pending,
                Poll::Pending => break,
            };
            let len = read.filled().len();
            let mut meta = quinn::udp::RecvMeta {
                addr,
                len: 0,
                stride: 0,
                ecn: None,
                dst_ip: None,
            };
            if let Ok(payload_len) = self.obfs.deobfuscate(&mut bufs[filled][..len]) {
                meta.len = payload_len;
                meta.stride = payload_len;
            }
            metas[filled] = meta;
            filled += 1;
        }
        Poll::Ready(Ok(filled))
    }
}

/// Sends every obfuscated datagram of `batch` with one `sendmmsg(2)`.
///
/// A partial send (the UDP send queue filled mid-batch) drops the remaining
/// datagrams, exactly as a full queue would for a kernel GSO batch; QUIC
/// treats that as loss.
fn send_batch(socket: &UdpSocket, destination: SocketAddr, batch: &SendBatch) -> io::Result<()> {
    let count = batch.ranges.len().min(MAX_TRANSMIT_SEGMENTS);
    if count == 0 {
        return Ok(());
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        send_batch_mmsg(socket, destination, batch, count)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = count;
        for &(start, end) in &batch.ranges {
            socket.try_send_to(&batch.bytes[start..end], destination)?;
        }
        Ok(())
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn send_batch_mmsg(
    socket: &UdpSocket,
    destination: SocketAddr,
    batch: &SendBatch,
    count: usize,
) -> io::Result<()> {
    let (storage, addr_len) = sockaddr(destination);
    let mut iovs: [libc::iovec; MAX_TRANSMIT_SEGMENTS] = unsafe { std::mem::zeroed() };
    let mut msgs: [libc::mmsghdr; MAX_TRANSMIT_SEGMENTS] = unsafe { std::mem::zeroed() };
    for (index, &(start, end)) in batch.ranges.iter().take(count).enumerate() {
        iovs[index] = libc::iovec {
            iov_base: batch.bytes[start..end].as_ptr().cast_mut().cast(),
            iov_len: end - start,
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
    }
    let fd = socket.as_raw_fd();
    loop {
        let sent = unsafe {
            libc::sendmmsg(
                fd,
                msgs.as_mut_ptr(),
                count as libc::c_uint,
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        if sent < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if (sent as usize) < count {
            log::debug!("salamander: queued {sent}/{count} datagrams, dropping the tail");
        }
        return Ok(());
    }
}

/// Converts a `SocketAddr` into the raw `sockaddr` a `sendmsg` expects.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn sockaddr(address: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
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
unsafe fn socket_addr(storage: &libc::sockaddr_storage) -> SocketAddr {
    match libc::c_int::from(storage.ss_family) {
        libc::AF_INET => {
            let sin =
                unsafe { &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            SocketAddr::from((
                Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes()),
                u16::from_be(sin.sin_port),
            ))
        }
        libc::AF_INET6 => {
            let sin6 = unsafe {
                &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
            };
            SocketAddr::from((
                Ipv6Addr::from(sin6.sin6_addr.s6_addr),
                u16::from_be(sin6.sin6_port),
            ))
        }
        _ => SocketAddr::from(([0, 0, 0, 0], 0)),
    }
}

/// Wakes quinn when the wrapped socket becomes writable.
#[derive(Debug)]
struct ObfsPoller {
    socket: Arc<ObfsUdpSocket>,
}

impl quinn::UdpPoller for ObfsPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Delegate to the current inner socket so a rebind (T225) is
        // picked up at the next poll.
        self.socket.inner.current().poll_send_ready(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quinn::AsyncUdpSocket as _;

    #[tokio::test]
    async fn segmented_transmit_is_split_and_salted_per_segment() {
        let sender = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("sender bind");
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("receiver bind");
        let destination = receiver.local_addr().expect("receiver addr");
        let obfs = Salamander::new("batch secret").expect("obfs key");
        let socket = ObfsUdpSocket::new(sender, obfs.clone());

        // Four segments: GSO pads all but the last to `segment_size`.
        let payload = vec![0xAB_u8; 3 * 100 + 40];
        let transmit = quinn::udp::Transmit {
            destination,
            ecn: None,
            contents: &payload,
            segment_size: Some(100),
            src_ip: None,
        };
        socket.try_send(&transmit).expect("send batch");

        for expected in [100, 100, 100, 40] {
            let mut buf = vec![0u8; 2048];
            let (len, _) = receiver.recv_from(&mut buf).await.expect("recv");
            assert_eq!(len, expected + SALT_LEN, "wire length includes the salt");
            let payload_len = obfs.deobfuscate(&mut buf[..len]).expect("deobfuscate");
            assert_eq!(payload_len, expected);
            assert!(buf[..payload_len].iter().all(|byte| *byte == 0xAB));
        }
    }

    #[tokio::test]
    async fn single_datagram_without_segment_size_is_unchanged() {
        let sender = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("sender bind");
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("receiver bind");
        let destination = receiver.local_addr().expect("receiver addr");
        let obfs = Salamander::new("batch secret").expect("obfs key");
        let socket = ObfsUdpSocket::new(sender, obfs.clone());

        let payload = b"one datagram";
        let transmit = quinn::udp::Transmit {
            destination,
            ecn: None,
            contents: payload,
            segment_size: None,
            src_ip: None,
        };
        socket.try_send(&transmit).expect("send");

        let mut buf = vec![0u8; 2048];
        let (len, _) = receiver.recv_from(&mut buf).await.expect("recv");
        let payload_len = obfs.deobfuscate(&mut buf[..len]).expect("deobfuscate");
        assert_eq!(&buf[..payload_len], payload);
    }

    #[test]
    fn socket_advertises_batch_and_salt_headroom() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let inner = runtime
            .block_on(tokio::net::UdpSocket::bind("127.0.0.1:0"))
            .expect("bind");
        let socket = ObfsUdpSocket::new(inner, Salamander::new("batch secret").expect("obfs key"));
        assert!(socket.max_transmit_segments() > 1);
        assert_eq!(socket.max_receive_segments(), 2);
    }
}

#[cfg(test)]
mod recv_tests {
    use super::*;
    use quinn::AsyncUdpSocket as _;

    #[tokio::test]
    async fn poll_recv_batches_several_datagrams() {
        let plain = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("plain bind");
        let listener = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("listener bind");
        let destination = listener.local_addr().expect("listener addr");
        let peer = plain.local_addr().expect("peer addr");
        let obfs = Salamander::new("recv secret").expect("obfs key");
        let socket = ObfsUdpSocket::new(listener, obfs.clone());

        for payload in [b"one".as_slice(), b"two".as_slice(), b"three".as_slice()] {
            let mut packet = Vec::new();
            obfs.obfuscate_into(payload, &mut packet)
                .expect("obfuscate");
            plain.send_to(&packet, destination).await.expect("send");
        }
        // Give the loopback queue a moment to hold all three datagrams.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        let mut storage = vec![0u8; 64 * 1024];
        let mut iovs: Vec<IoSliceMut<'_>> =
            storage.chunks_mut(8 * 1024).map(IoSliceMut::new).collect();
        let mut metas = vec![quinn::udp::RecvMeta::default(); iovs.len()];
        let received = std::future::poll_fn(|cx| socket.poll_recv(cx, &mut iovs, &mut metas))
            .await
            .expect("recv batch");
        assert_eq!(received, 3, "one poll should drain all queued datagrams");
        let mut payloads: Vec<Vec<u8>> = metas[..received]
            .iter()
            .zip(&iovs)
            .map(|(meta, buf)| {
                assert_eq!(meta.addr, peer);
                buf[..meta.len].to_vec()
            })
            .collect();
        payloads.sort();
        assert_eq!(
            payloads,
            vec![b"one".to_vec(), b"three".to_vec(), b"two".to_vec()]
        );
    }

    #[tokio::test]
    async fn poll_recv_drops_foreign_short_datagrams() {
        let plain = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("plain bind");
        let listener = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("listener bind");
        let destination = listener.local_addr().expect("listener addr");
        let obfs = Salamander::new("recv secret").expect("obfs key");
        let socket = ObfsUdpSocket::new(listener, obfs);

        plain.send_to(b"tiny", destination).await.expect("send");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        let mut storage = vec![0u8; 8 * 1024];
        let mut iovs: Vec<IoSliceMut<'_>> = storage.chunks_mut(1024).map(IoSliceMut::new).collect();
        let mut metas = vec![quinn::udp::RecvMeta::default(); iovs.len()];
        let received = std::future::poll_fn(|cx| socket.poll_recv(cx, &mut iovs, &mut metas))
            .await
            .expect("recv");
        assert_eq!(received, 1);
        assert_eq!(metas[0].len, 0, "a datagram without a salt is dropped");
    }
}

#[cfg(test)]
mod wake_tests {
    use super::*;
    use quinn::AsyncUdpSocket as _;
    use std::time::Duration;

    #[tokio::test]
    async fn poll_recv_wakes_after_pending() {
        let plain = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("plain bind");
        let listener = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("listener bind");
        let destination = listener.local_addr().expect("listener addr");
        let obfs = Salamander::new("wake secret").expect("obfs key");
        let socket = ObfsUdpSocket::new(listener, obfs.clone());

        let mut storage = vec![0u8; 8 * 1024];
        let mut iovs: Vec<IoSliceMut<'_>> = storage.chunks_mut(1024).map(IoSliceMut::new).collect();
        let mut metas = vec![quinn::udp::RecvMeta::default(); iovs.len()];
        let pending = tokio::time::timeout(
            Duration::from_millis(50),
            std::future::poll_fn(|cx| socket.poll_recv(cx, &mut iovs, &mut metas)),
        )
        .await;
        assert!(pending.is_err(), "empty socket must stay pending");

        let mut packet = Vec::new();
        obfs.obfuscate_into(b"later", &mut packet)
            .expect("obfuscate");
        plain.send_to(&packet, destination).await.expect("send");
        let received = tokio::time::timeout(
            Duration::from_secs(2),
            std::future::poll_fn(|cx| socket.poll_recv(cx, &mut iovs, &mut metas)),
        )
        .await
        .expect("wake after data")
        .expect("recv");
        assert_eq!(received, 1);
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod send_bench {
    use super::*;
    use quinn::AsyncUdpSocket as _;
    use std::time::Instant;

    /// Manual measurement of the Salamander send path with and without GSO:
    /// `cargo test -p svwin-core --release --lib measure_obfs_send -- --ignored --nocapture`.
    ///
    /// `QUIC_OBFS=batched|single` selects one arm so `strace -c` can count the
    /// syscalls of that arm alone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "manual measurement, not a correctness test"]
    async fn measure_obfs_send_batching() {
        const SEGMENT: usize = 1200;
        const BATCH: usize = MAX_TRANSMIT_SEGMENTS;
        let datagrams: usize = std::env::var("QUIC_OBFS_DATAGRAMS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(200_000);
        // Under `strace` the receiver cannot keep up with 200k datagrams and
        // the kernel drops the tail; the syscall counts stay valid.
        let allow_drop = std::env::var_os("QUIC_OBFS_ALLOW_DROP").is_some();

        let selection = std::env::var("QUIC_OBFS").unwrap_or_default();
        let receiver = bind_with_buffers().await;
        let destination = receiver.local_addr().expect("receiver addr");
        let sender = bind_with_buffers().await;
        let obfs = Salamander::new("bench secret").expect("obfs key");
        let socket = ObfsUdpSocket::new(sender, obfs);

        let drain = tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            let mut seen = 0usize;
            while seen < datagrams {
                match tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    receiver.recv_from(&mut buf),
                )
                .await
                {
                    Ok(Ok(_)) => seen += 1,
                    Ok(Err(_)) => break,
                    // No progress for 3 s: the tail was dropped (strace runs).
                    Err(_) => break,
                }
            }
            seen
        });

        let mut results = Vec::new();
        for batched in [true, false] {
            let label = if batched { "batched" } else { "single" };
            if !selection.is_empty() && selection != label {
                continue;
            }
            let single = vec![0x5Au8; SEGMENT];
            let coalesced = vec![0x5Au8; SEGMENT * BATCH];
            let (contents, segment_size, calls) = if batched {
                (
                    coalesced.as_slice(),
                    Some(SEGMENT),
                    datagrams.div_ceil(BATCH),
                )
            } else {
                (single.as_slice(), None, datagrams)
            };
            let transmit = quinn::udp::Transmit {
                destination,
                ecn: None,
                contents,
                segment_size,
                src_ip: None,
            };
            let start = Instant::now();
            for _ in 0..calls {
                loop {
                    match socket.try_send(&transmit) {
                        Ok(()) => break,
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            let _ = std::future::poll_fn(|cx| {
                                socket.inner.current().poll_send_ready(cx)
                            })
                            .await;
                        }
                        Err(error) => panic!("send: {error}"),
                    }
                }
            }
            let elapsed = start.elapsed();
            results.push((label, calls, elapsed));
        }
        let seen = drain.await.expect("drain task");
        if allow_drop {
            eprintln!("receiver saw {seen} of {datagrams} datagrams");
        } else {
            assert_eq!(seen, datagrams, "receiver lost datagrams");
        }
        for (label, calls, elapsed) in results {
            eprintln!(
                "salamander send {label:>7}: {:.0} kdatagram/s, {:.2} us/datagram, \
                 {calls} try_send calls ({:.3} send syscalls/datagram)",
                datagrams as f64 / elapsed.as_secs_f64() / 1e3,
                elapsed.as_secs_f64() * 1e6 / datagrams as f64,
                calls as f64 / datagrams as f64,
            );
        }
    }

    async fn bind_with_buffers() -> tokio::net::UdpSocket {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let size: libc::c_int = 8 * 1024 * 1024;
        let fd = std::os::fd::AsRawFd::as_raw_fd(&socket);
        for option in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
            let _ = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    option,
                    (&raw const size).cast(),
                    std::mem::size_of_val(&size) as libc::socklen_t,
                )
            };
        }
        socket
    }
}
