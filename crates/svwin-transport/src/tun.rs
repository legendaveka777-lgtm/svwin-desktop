//! TUN file-descriptor primitives.
//!
//! [`RawTunFd`] owns a duplicated descriptor (the original stays with the
//! caller, e.g. Android's `VpnService`), exposes `readv`/`writev` for batched
//! packet I/O and can be registered with tokio via [`AsyncTunFd`].
//! [`TunPacketDevice`] layers packet-preserving [`AsyncRead`]/[`AsyncWrite`]
//! semantics on top: one read returns exactly one IP packet, one write sends
//! exactly one packet.
//!
//! All `unsafe` FFI lives here; the rest of the crate sees safe methods.

use std::io::{self, IoSlice, IoSliceMut};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// An owned TUN descriptor.
///
/// Closing it never affects the descriptor it was duplicated from. Note that
/// `O_NONBLOCK` is different: it lives in the shared file description, so
/// setting it on one duplicate (see [`RawTunFd::set_nonblocking`]) changes the
/// mode of every duplicate, including the original owned by Java. All users of
/// one TUN device must agree on a single mode.
#[derive(Debug)]
pub struct RawTunFd {
    fd: OwnedFd,
}

impl RawTunFd {
    /// Takes ownership of an already-owned descriptor.
    pub fn from_owned(fd: OwnedFd) -> Self {
        Self { fd }
    }

    /// Duplicates `raw` with `F_DUPFD_CLOEXEC`.
    ///
    /// `raw` stays owned by the caller: this never closes it. The returned
    /// descriptor is independent, so closing either one leaves the other
    /// usable.
    pub fn duplicate_fd(raw: RawFd) -> io::Result<Self> {
        // SAFETY: `raw` is a descriptor supplied by the caller; `fcntl` only
        // reads it and, on success, returns a brand-new descriptor. No memory
        // is involved.
        let dup = unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `dup` is a fresh descriptor returned by the kernel. Nothing
        // else owns it, so `OwnedFd` can take exclusive ownership.
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(dup) },
        })
    }

    /// Raw descriptor number.
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Gives up ownership and returns the descriptor.
    pub fn into_owned(self) -> OwnedFd {
        self.fd
    }

    /// Whether `O_NONBLOCK` is set.
    pub fn is_nonblocking(&self) -> io::Result<bool> {
        let flags = get_flags(self.fd.as_raw_fd())?;
        Ok(flags & libc::O_NONBLOCK != 0)
    }

    /// Sets or clears `O_NONBLOCK`.
    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        let fd = self.fd.as_raw_fd();
        let flags = get_flags(fd)?;
        let new_flags = if nonblocking {
            flags | libc::O_NONBLOCK
        } else {
            flags & !libc::O_NONBLOCK
        };
        if new_flags != flags {
            set_flags(fd, new_flags)?;
        }
        Ok(())
    }

    /// Reads into several buffers with a single `readv` syscall.
    ///
    /// Returns the number of bytes read (0 for an empty iovec or EOF). The
    /// call is retried when a signal interrupts it.
    pub fn readv_into(&self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        let count = iov_count(bufs.len())?;
        retry_on_eintr(|| {
            // SAFETY: `self.fd` is a valid owned descriptor. `bufs` is borrowed
            // for the whole call, and `IoSliceMut` is ABI-compatible with
            // `libc::iovec`, so the pointer/length pair describes `count`
            // initialized entries pointing at live writable memory.
            let rc = unsafe { libc::readv(self.fd.as_raw_fd(), bufs.as_ptr().cast(), count) };
            if rc >= 0 {
                Ok(rc as usize)
            } else {
                Err(io::Error::last_os_error())
            }
        })
    }

    /// Writes from several buffers with a single `writev` syscall.
    ///
    /// Returns the number of bytes written (0 for an empty iovec). The call is
    /// retried when a signal interrupts it.
    pub fn writev_from(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        let count = iov_count(bufs.len())?;
        retry_on_eintr(|| {
            // SAFETY: `self.fd` is a valid owned descriptor. `bufs` is borrowed
            // for the whole call, and `IoSlice` is ABI-compatible with
            // `libc::iovec`, so the pointer/length pair describes `count`
            // initialized entries pointing at live readable memory.
            let rc = unsafe { libc::writev(self.fd.as_raw_fd(), bufs.as_ptr().cast(), count) };
            if rc >= 0 {
                Ok(rc as usize)
            } else {
                Err(io::Error::last_os_error())
            }
        })
    }
}

/// A multi-queue TUN interface: one descriptor per queue plus the interface
/// name the kernel assigned.
///
/// All descriptors belong to the same interface and exchange the same packet
/// format (with or without the virtio-net header); the interface disappears
/// when the last one is closed.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct MultiQueueTun {
    name: String,
    queues: Vec<RawTunFd>,
}

#[cfg(target_os = "linux")]
impl MultiQueueTun {
    /// Interface name (the requested one, or `tun%d` assigned by the kernel).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// One descriptor per queue.
    pub fn queues(&self) -> &[RawTunFd] {
        &self.queues
    }

    /// Number of queues.
    pub fn len(&self) -> usize {
        self.queues.len()
    }

    /// Whether no queue is attached (never true for a successfully opened
    /// interface, there is always at least one).
    pub fn is_empty(&self) -> bool {
        self.queues.is_empty()
    }

    /// Splits into the name and the queue descriptors.
    pub fn into_parts(self) -> (String, Vec<RawTunFd>) {
        (self.name, self.queues)
    }
}

/// Opens `queues` queues of one multi-queue TUN interface (Linux), without a
/// virtio-net header.
///
/// # Errors
///
/// Same as [`open_multi_queue_with`].
#[cfg(target_os = "linux")]
pub fn open_multi_queue(name: &str, queues: usize) -> io::Result<Vec<RawTunFd>> {
    Ok(open_multi_queue_with(name, queues, false)?.queues)
}

/// Opens `queues` queues of one multi-queue TUN interface (Linux).
///
/// The first descriptor creates the interface `name` (empty lets the kernel
/// pick `tun%d`; the assigned name is read back from the ioctl) with
/// `IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE`, plus `IFF_VNET_HDR` when
/// `vnet_hdr` is set; every further one attaches to the same interface as an
/// additional queue. The kernel spreads flows over the queues by their
/// 5-tuple hash, so one stack per queue shards the data plane without shared
/// state. All queues must be created with the same flags: the kernel rejects
/// a descriptor that asks for different options with `EINVAL`.
///
/// Needs `CAP_NET_ADMIN` (root, or a user+network namespace with
/// `unshare -Urn`). The interface is not configured here: addresses, MTU and
/// `up` are the caller's job. A `vnet_hdr` interface also needs
/// [`crate::gso::apply_offload`] on every queue before it exchanges packets.
///
/// # Errors
///
/// Any failure of `open`/`ioctl`, `EINVAL` for an over-long name or zero
/// queues, and `ENODEV` when `/dev/net/tun` is missing.
#[cfg(target_os = "linux")]
pub fn open_multi_queue_with(
    name: &str,
    queues: usize,
    vnet_hdr: bool,
) -> io::Result<MultiQueueTun> {
    // From linux/if_tun.h and linux/if.h; kept local so the constants are
    // exactly the kernel ABI regardless of the libc crate's exports.
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;
    const IFF_MULTI_QUEUE: libc::c_short = 0x0100;
    const IFF_VNET_HDR: libc::c_short = 0x4000;

    if name.len() >= libc::IFNAMSIZ {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    if queues == 0 {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let mut fds = Vec::with_capacity(queues);
    let mut assigned: Option<String> = None;
    for _ in 0..queues {
        // SAFETY: the path is a static NUL-terminated string and `open` only
        // reads it; the returned descriptor is checked before use.
        let raw = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a fresh descriptor owned by this function; on the
        // error paths below it is closed exactly once by `OwnedFd`.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: `ifreq` is plain-old-data, zero is a valid bit pattern.
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        let requested = assigned.as_deref().unwrap_or(name);
        for (slot, byte) in request.ifr_name.iter_mut().zip(requested.bytes()) {
            *slot = byte as libc::c_char;
        }
        let mut flags = IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE;
        if vnet_hdr {
            flags |= IFF_VNET_HDR;
        }
        request.ifr_ifru.ifru_flags = flags;
        // SAFETY: `fd` is live for the call and `request` is a valid,
        // writable `ifreq` of the size the ioctl expects.
        let rc = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF, &mut request) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        // The kernel fills the name back in (it assigns `tun%d` when the
        // request was empty); every queue must have attached to that same
        // interface.
        let got = request.ifr_name[..request
            .ifr_name
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(request.ifr_name.len())]
            .iter()
            .map(|&c| c as u8 as char)
            .collect::<String>();
        match &assigned {
            None => assigned = Some(got),
            Some(first) if first != &got => {
                return Err(io::Error::other(format!(
                    "queue attached to {got}, expected {first}"
                )));
            }
            Some(_) => {}
        }
        fds.push(RawTunFd { fd });
    }
    Ok(MultiQueueTun {
        name: assigned.unwrap_or_default(),
        queues: fds,
    })
}

/// MTU of the interface behind an attached TUN descriptor (Linux).
///
/// The descriptor's owner is not always the side that chose the MTU: Android's
/// `VpnService` creates the interface from `Builder.setMtu`, while the native
/// core only receives the fd and a config that may disagree (a jumbo request
/// the system clamped, an old config). Reading the real value back from the
/// kernel lets the stack match the interface instead of emitting packets the
/// TUN rejects.
///
/// `TUNGETIFF` yields the interface name attached to the fd, then
/// `SIOCGIFMTU` on an ordinary socket yields its MTU. Works for any TUN fd,
/// whatever process created it.
///
/// # Errors
///
/// `ENOTTY`/`EINVAL` for a descriptor that is not a TUN, or the OS error of
/// either ioctl.
#[cfg(target_os = "linux")]
pub fn interface_mtu(fd: RawFd) -> io::Result<usize> {
    /// `TUNGETIFF`.
    const TUNGETIFF: libc::c_ulong = 0x8004_54d2;

    // SAFETY: `request` is a full `ifreq` buffer and `fd` is live for the call.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is a live descriptor; `request` is a valid writable ifreq.
    let rc = unsafe { libc::ioctl(fd, TUNGETIFF, &mut request) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `socket` is only a handle for the MTU query, closed below.
    let socket = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if socket < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `request` still carries the name TUNGETIFF filled in; the ioctl
    // only reads it and writes the MTU field.
    let rc = unsafe { libc::ioctl(socket, libc::SIOCGIFMTU, &mut request) };
    let error = io::Error::last_os_error();
    // SAFETY: `socket` is owned by this function and closed exactly once.
    unsafe { libc::close(socket) };
    if rc < 0 {
        return Err(error);
    }
    // SAFETY: a successful SIOCGIFMTU wrote `ifru_mtu` (a plain int).
    Ok(unsafe { request.ifr_ifru.ifru_mtu } as usize)
}

/// Non-Linux hosts have no TUN interface to ask; the caller keeps its config.
#[cfg(not(target_os = "linux"))]
pub fn interface_mtu(_fd: RawFd) -> io::Result<usize> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TUN interface MTU is Linux-only",
    ))
}

/// Runs `op` until it is not interrupted by a signal.
///
/// `readv`/`writev` return `EINTR` when a signal arrives before any data is
/// transferred; the operation itself is still valid, so it is retried.
fn retry_on_eintr<T>(mut op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match op() {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

impl AsRawFd for RawTunFd {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl AsFd for RawTunFd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// A [`RawTunFd`] registered with the tokio reactor for async I/O.
///
/// Construction switches the descriptor to non-blocking mode. `O_NONBLOCK` is
/// a property of the shared file description, so this affects every duplicate
/// of the same TUN, including the original owned by Java: mixing
/// `AsyncTunFd` with blocking readers/writers on the same TUN is forbidden
/// (the blocking side would observe `EAGAIN`). The main SvWin data plane uses
/// blocking TUN threads (design §1.2); `AsyncTunFd` is only for host tests and
/// opt-in async modes.
#[derive(Debug)]
pub struct AsyncTunFd {
    inner: AsyncFd<RawTunFd>,
}

impl AsyncTunFd {
    /// Registers `fd` with the current tokio reactor.
    ///
    /// Must be called from within a tokio runtime context.
    pub fn new(fd: RawTunFd) -> io::Result<Self> {
        fd.set_nonblocking(true)?;
        debug_assert!(
            fd.is_nonblocking().unwrap_or(false),
            "AsyncTunFd requires O_NONBLOCK on the shared file description"
        );
        // SAFETY: `fd` is owned by `RawTunFd` and stays open, unchanged, for
        // the entire lifetime of the `AsyncFd` (it is moved inside and only
        // dropped together with it).
        let inner = unsafe { AsyncFd::register(fd) }.map_err(io::Error::from)?;
        Ok(Self { inner })
    }

    /// Registers an owned descriptor with the current tokio reactor.
    pub fn from_owned(fd: OwnedFd) -> io::Result<Self> {
        Self::new(RawTunFd::from_owned(fd))
    }

    /// The registered descriptor.
    pub fn get_ref(&self) -> &RawTunFd {
        self.inner.get_ref()
    }

    /// Deregisters from the reactor and returns the descriptor.
    pub fn into_inner(self) -> RawTunFd {
        self.inner.into_inner()
    }

    /// Async version of [`RawTunFd::readv_into`].
    pub async fn readv(&self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        loop {
            let mut guard = self.inner.readable().await?;
            match guard.try_io(|inner| inner.get_ref().readv_into(bufs)) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }

    /// Async version of [`RawTunFd::writev_from`].
    pub async fn writev(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        loop {
            let mut guard = self.inner.writable().await?;
            match guard.try_io(|inner| inner.get_ref().writev_from(bufs)) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }
}

/// Counters of a [`TunPacketDevice`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TunPacketStats {
    /// Packets returned by reads.
    pub rx_packets: u64,
    /// Packets fully written.
    pub tx_packets: u64,
    /// Reads whose packet was strictly larger than the packet buffer.
    ///
    /// The kernel truncates such a packet and discards the rest; the truncated
    /// prefix is still returned, never split across reads and never a reason
    /// to panic. A packet that exactly fills the buffer is not counted: the
    /// kernel does not distinguish an exact fit from truncation, so counting
    /// it would be a false positive. When the caller offers only the buffer
    /// size, truncation is therefore not observable and not counted.
    pub oversized: u64,
    /// `writev` calls that accepted only part of a packet.
    ///
    /// A real TUN writes a packet atomically; this only happens on
    /// stream-like fakes, where the caller retries the remainder.
    pub partial_writes: u64,
    /// `readv` attempts; a diagnostic for busy-loop regressions.
    pub read_syscalls: u64,
    /// `writev` attempts.
    pub write_syscalls: u64,
}

/// Packet-oriented async I/O over a TUN descriptor.
///
/// TUN is a packet device: every read returns exactly one IP packet and every
/// write sends exactly one packet. This adapter preserves that contract on top
/// of [`AsyncTunFd`]:
///
/// * reads use one `readv` iovec capped at `mtu + headroom` bytes; the tail of
///   a strictly oversized packet is discarded by the kernel and counted in
///   [`TunPacketStats::oversized`];
/// * writes pass the packet in one `writev` iovec; a short write (only
///   possible on stream-like fakes, a real TUN writes a packet atomically) is
///   retried immediately and, if the descriptor would block, reported as a
///   short `Ok` so the caller retries the remainder. No state survives a
///   `Pending` return, so cancelling a write future cannot corrupt the next
///   packet;
/// * `EINTR` is retried inside [`RawTunFd::readv_into`]/[`RawTunFd::writev_from`],
///   `EAGAIN` waits for tokio readiness;
/// * a read of 0 bytes is EOF; a closed descriptor is reported as `EBADF`
///   instead of waiting forever in the reactor.
///
/// The device is non-blocking; see [`AsyncTunFd`] for the `O_NONBLOCK`
/// side effects on other duplicates of the same TUN.
#[derive(Debug)]
pub struct TunPacketDevice {
    tun: AsyncTunFd,
    mtu: usize,
    headroom: usize,
    stats: TunPacketStats,
}

impl TunPacketDevice {
    /// Registers `fd` and creates a packet device with the given MTU.
    ///
    /// Must be called from within a tokio runtime context.
    pub fn new(fd: RawTunFd, mtu: usize, headroom: usize) -> io::Result<Self> {
        if mtu == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN MTU must be positive",
            ));
        }
        Ok(Self {
            tun: AsyncTunFd::new(fd)?,
            mtu,
            headroom,
            stats: TunPacketStats::default(),
        })
    }

    /// Registers an owned descriptor and creates a packet device.
    pub fn from_owned(fd: OwnedFd, mtu: usize, headroom: usize) -> io::Result<Self> {
        Self::new(RawTunFd::from_owned(fd), mtu, headroom)
    }

    /// The registered descriptor.
    pub fn get_ref(&self) -> &RawTunFd {
        self.tun.get_ref()
    }

    /// Deregisters from the reactor and returns the descriptor.
    pub fn into_inner(self) -> RawTunFd {
        self.tun.into_inner()
    }

    /// IP MTU of the device.
    pub fn mtu(&self) -> usize {
        self.mtu
    }

    /// Header space reserved in front of a packet.
    pub fn headroom(&self) -> usize {
        self.headroom
    }

    /// Current counters.
    pub fn stats(&self) -> TunPacketStats {
        self.stats
    }

    fn capacity(&self) -> usize {
        self.mtu.saturating_add(self.headroom)
    }

    /// Completes one read into `buf`.
    ///
    /// `len` is what `readv` returned; `capacity` is the packet buffer size
    /// (`mtu + headroom`).
    fn finish_read(
        &mut self,
        len: usize,
        capacity: usize,
        buf: &mut ReadBuf<'_>,
    ) -> io::Result<()> {
        if len == 0 {
            return Ok(()); // EOF
        }
        // Truncation is only observable when the iovec had one byte more than
        // the packet buffer: then a full read means the packet did not fit.
        // An exact fit is never counted (see `TunPacketStats::oversized`).
        let fill = len.min(capacity);
        // `fill <= len`, and at least `len` bytes of the unfilled region were
        // initialized before the read, so `advance` cannot panic.
        buf.advance(fill);
        self.stats.rx_packets += 1;
        if len > capacity {
            self.stats.oversized += 1;
        }
        Ok(())
    }

    /// Records one `writev` result and returns it to the caller.
    fn finish_write(&mut self, written: usize, total: usize) -> io::Result<usize> {
        if written == 0 {
            return Err(io::Error::from(io::ErrorKind::WriteZero));
        }
        if written == total {
            self.stats.tx_packets += 1;
        } else {
            self.stats.partial_writes += 1;
        }
        Ok(written)
    }
}

impl AsyncRead for TunPacketDevice {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let capacity = this.capacity();
        // One byte more than the packet buffer makes truncation observable: a
        // full read of `capacity + 1` means the packet did not fit, while a
        // read of exactly `capacity` is an exact fit.
        let read_limit = buf.remaining().min(capacity.saturating_add(1));

        loop {
            // Fast path: the descriptor is non-blocking, so the syscall either
            // returns a packet or `EAGAIN`. A closed descriptor is reported
            // here as `EBADF` instead of hanging in the reactor.
            this.stats.read_syscalls += 1;
            let direct = {
                let dst = buf.initialize_unfilled_to(read_limit);
                let mut iovec = [IoSliceMut::new(dst)];
                this.tun.get_ref().readv_into(&mut iovec)
            };
            match direct {
                Ok(len) => {
                    return Poll::Ready(this.finish_read(len, capacity, buf));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => return Poll::Ready(Err(err)),
            }

            let result = {
                let mut guard = match this.tun.inner.poll_read_ready(cx) {
                    Poll::Ready(Ok(guard)) => guard,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                };
                this.stats.read_syscalls += 1;
                let dst = buf.initialize_unfilled_to(read_limit);
                let iovec = [IoSliceMut::new(dst)];
                match guard.try_io(|inner| inner.get_ref().readv_into(&mut { iovec })) {
                    Ok(result) => result,
                    // Spurious readiness: wait for the next event.
                    Err(_would_block) => continue,
                }
            };
            return Poll::Ready(this.finish_read(result?, capacity, buf));
        }
    }
}

impl AsyncWrite for TunPacketDevice {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if buf.len() > this.capacity() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "packet exceeds the TUN MTU",
            )));
        }

        let mut written = 0;
        loop {
            this.stats.write_syscalls += 1;
            let result = match this
                .tun
                .get_ref()
                .writev_from(&[IoSlice::new(&buf[written..])])
            {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    if written > 0 {
                        // Report progress instead of `Pending`: nothing is
                        // remembered across the return, so a cancelled future
                        // cannot glue the rest of a new packet to this prefix.
                        return Poll::Ready(this.finish_write(written, buf.len()));
                    }
                    let mut guard = match this.tun.inner.poll_write_ready(cx) {
                        Poll::Ready(Ok(guard)) => guard,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Pending => return Poll::Pending,
                    };
                    this.stats.write_syscalls += 1;
                    match guard.try_io(|inner| inner.get_ref().writev_from(&[IoSlice::new(buf)])) {
                        Ok(result) => result,
                        // The guard cleared a stale readiness. Poll again so
                        // the waker is registered: tokio only stores it when
                        // readiness is empty, and returning `Pending` here
                        // would sleep until an unrelated wakeup.
                        Err(_would_block) => continue,
                    }
                }
                result => result,
            };
            match result {
                Ok(0) if written == 0 => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Ok(0) => return Poll::Ready(this.finish_write(written, buf.len())),
                Ok(n) => {
                    written += n;
                    if written == buf.len() {
                        return Poll::Ready(this.finish_write(written, buf.len()));
                    }
                    // Keep writing while the descriptor accepts data.
                }
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // `poll_write` never returns `Pending` after handing bytes to the
        // kernel, so there is no partially written packet to flush.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The descriptor is owned by this device and closed on Drop; the TUN
        // itself is owned by the caller (Java), so there is nothing to shut
        // down here.
        Poll::Ready(Ok(()))
    }
}

/// Single-packet async I/O over a descriptor that exchanges virtio-net-headed
/// packets, without the MTU-sized framing of [`TunPacketDevice`].
///
/// [`crate::gso::GsoDevice`] wraps this when vnet headers were negotiated; a
/// plain `TunPacketDevice` is the fallback.
#[derive(Debug)]
pub struct RawTunIo {
    tun: AsyncTunFd,
}

impl RawTunIo {
    /// Registers `fd` with the tokio reactor and switches it to non-blocking
    /// mode.
    pub fn new(fd: RawTunFd) -> io::Result<Self> {
        Ok(Self {
            tun: AsyncTunFd::new(fd)?,
        })
    }

    /// Raw descriptor, for ioctls issued after construction.
    pub fn as_raw_fd(&self) -> RawFd {
        self.tun.get_ref().as_raw_fd()
    }

    /// The registered descriptor.
    pub fn get_ref(&self) -> &RawTunFd {
        self.tun.get_ref()
    }
}

impl AsyncRead for RawTunIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            let dst = buf.initialize_unfilled();
            let mut iovec = [IoSliceMut::new(dst)];
            match this.tun.get_ref().readv_into(&mut iovec) {
                Ok(len) => {
                    buf.advance(len);
                    return Poll::Ready(Ok(()));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => return Poll::Ready(Err(err)),
            }
            let mut guard = match this.tun.inner.poll_read_ready(cx) {
                Poll::Ready(Ok(guard)) => guard,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            };
            let dst = buf.initialize_unfilled();
            let iovec = [IoSliceMut::new(dst)];
            match guard.try_io(|inner| inner.get_ref().readv_into(&mut { iovec })) {
                Ok(Ok(len)) => {
                    buf.advance(len);
                    return Poll::Ready(Ok(()));
                }
                Ok(Err(err)) => return Poll::Ready(Err(err)),
                Err(_would_block) => continue,
            }
        }
    }
}

impl AsyncWrite for RawTunIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut written = 0;
        loop {
            match this
                .tun
                .get_ref()
                .writev_from(&[IoSlice::new(&buf[written..])])
            {
                Ok(n) => {
                    written += n;
                    if written == buf.len() || n == 0 {
                        return Poll::Ready(Ok(written));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    if written > 0 {
                        return Poll::Ready(Ok(written));
                    }
                    let mut guard = match this.tun.inner.poll_write_ready(cx) {
                        Poll::Ready(Ok(guard)) => guard,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Pending => return Poll::Pending,
                    };
                    match guard.try_io(|inner| inner.get_ref().writev_from(&[IoSlice::new(buf)])) {
                        Ok(result) => match result? {
                            n if n == buf.len() => return Poll::Ready(Ok(n)),
                            0 => {
                                return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                            }
                            n => written = n,
                        },
                        Err(_would_block) => continue,
                    }
                }
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // TUN writes are datagrams: a short write is reported, not resumed.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

// The default GSO traits: the plain path keeps the copy through `rx_in` and
// the per-packet staging write.
impl crate::gso::StableRead for RawTunIo {}
impl crate::gso::OwnedWrite for RawTunIo {}

/// Packet device handed to [`crate::stack::NetStack`].
///
/// [`TunDevice::Plain`] is the historical per-packet path; [`TunDevice::Gso`]
/// batches virtio-net headed reads and writes for `tun_gso = auto|on`. The
/// `Uring*` variants (Linux, `io-uring` feature, `SVWIN_IO_URING` set) use the
/// io_uring fast path from [`crate::uring`] and fall back to the epoll device
/// on their own when a ring fails.
#[derive(Debug)]
pub enum TunDevice {
    /// One packet per read/write, no virtio header.
    Plain(TunPacketDevice),
    /// vnet-hdr descriptor with GSO/GRO batching.
    Gso(Box<crate::gso::GsoDevice<RawTunIo>>),
    /// io_uring fast path, no virtio header.
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    Uring(Box<crate::uring::UringTun>),
    /// io_uring fast path under the GSO/GRO batcher.
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    UringGso(Box<crate::gso::GsoDevice<crate::uring::UringTun>>),
    /// Data plane v2: the shared io_uring reactor (one ring per worker).
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    Dp2(Box<crate::dp2::Dp2Tun>),
    /// Data plane v2 under the GSO/GRO batcher.
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    Dp2Gso(Box<crate::gso::GsoDevice<crate::dp2::Dp2Tun>>),
}

impl TunDevice {
    /// Per-packet device over `fd`.
    pub fn plain(fd: RawTunFd, mtu: usize, headroom: usize) -> io::Result<Self> {
        Ok(Self::Plain(TunPacketDevice::new(fd, mtu, headroom)?))
    }

    /// GSO device over a descriptor that already has `IFF_VNET_HDR` and
    /// `TUNSETOFFLOAD` applied. `offload` is the accepted mask; writes are
    /// only coalesced when it has a TSO or USO bit.
    pub fn gso(fd: RawTunFd, mtu: usize, offload: u32) -> io::Result<Self> {
        Ok(Self::Gso(Box::new(crate::gso::GsoDevice::with_offload(
            RawTunIo::new(fd)?,
            mtu,
            offload,
        ))))
    }

    /// Opens the best device for `fd`: the io_uring fast path when it is
    /// enabled (`SVWIN_IO_URING`), supported by the kernel and accepted by the
    /// descriptor; the GSO or plain epoll path otherwise.
    ///
    /// `offload` is the vnet-hdr offload mask when the descriptor negotiated
    /// one (the GSO path), `None` for plain packets.
    pub fn open(
        fd: RawTunFd,
        mtu: usize,
        headroom: usize,
        offload: Option<u32>,
    ) -> io::Result<Self> {
        #[cfg(all(target_os = "linux", feature = "io-uring"))]
        if crate::dp2::Mode::from_env().enabled()
            && let Some(reactor) = crate::dp2::global_reactor()
        {
            // Under GSO the device sees virtio-net headed packets up to
            // `GSO_MAX_SIZE`; the reactor pool must have a slot that big.
            let slot = match offload {
                Some(_) => crate::gso::MAX_GSO_BUFFER + crate::gso::VNET_HDR_LEN,
                None => mtu.saturating_add(headroom).max(64),
            };
            if slot <= reactor.tun_pool().slot() {
                let dup = RawTunFd::duplicate_fd(fd.as_raw_fd())?;
                // Under GSO the device is read into one long-lived buffer by
                // the splitter: direct reads there skip the provided-buffer
                // copy of every super-packet. Without GSO the stack reads
                // into ring slots that may be recycled after a cancelled
                // poll, so only the provided-buffer path is safe.
                let device = match offload {
                    Some(_) => crate::dp2::Dp2Tun::new_stable(reactor, dup, slot, mtu, headroom),
                    None => crate::dp2::Dp2Tun::new(reactor, dup, slot, mtu, headroom),
                };
                match device {
                    Ok(device) => {
                        return Ok(match offload {
                            Some(mask) => Self::Dp2Gso(Box::new(
                                crate::gso::GsoDevice::with_offload(device, mtu, mask),
                            )),
                            None => Self::Dp2(Box::new(device)),
                        });
                    }
                    Err(error) => {
                        log::warn!(
                            "data plane v2 TUN unavailable, using the current path: {error}"
                        );
                    }
                }
            } else {
                log::info!(
                    "data plane v2 TUN pool slot {} is too small for {slot}; using the current path",
                    reactor.tun_pool().slot()
                );
            }
        }
        #[cfg(all(target_os = "linux", feature = "io-uring"))]
        if crate::uring::UringMode::from_env().wants_ring() && crate::uring::probe().available() {
            match Self::try_uring(&fd, mtu, headroom, offload) {
                Ok(device) => return Ok(device),
                Err(error) => {
                    log::warn!("io_uring TUN path unavailable, using epoll: {error}");
                }
            }
        }
        match offload {
            Some(mask) => Self::gso(fd, mtu, mask),
            None => Self::plain(fd, mtu, headroom),
        }
    }

    /// Builds the io_uring fast path over a duplicate of `fd`.
    ///
    /// The ring gets a duplicate: on failure the original descriptor goes to
    /// the epoll path untouched.
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    pub fn try_uring(
        fd: &RawTunFd,
        mtu: usize,
        headroom: usize,
        offload: Option<u32>,
    ) -> io::Result<Self> {
        // A full GSO packet plus the virtio header, or one MTU packet.
        let slot = match offload {
            Some(_) => crate::gso::MAX_GSO_BUFFER + crate::gso::VNET_HDR_LEN,
            None => mtu.saturating_add(headroom).max(64),
        };
        let dup = RawTunFd::duplicate_fd(fd.as_raw_fd())?;
        let device = crate::uring::UringTun::new(dup, slot, mtu, headroom)?;
        Ok(match offload {
            Some(mask) => Self::UringGso(Box::new(crate::gso::GsoDevice::with_offload(
                device, mtu, mask,
            ))),
            None => Self::Uring(Box::new(device)),
        })
    }

    /// GSO counters when this is the GSO device.
    pub fn gso_stats(&self) -> Option<crate::gso::GsoStats> {
        match self {
            Self::Gso(device) => Some(device.stats()),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::UringGso(device) => Some(device.stats()),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::Dp2Gso(device) => Some(device.stats()),
            _ => None,
        }
    }

    /// Largest single packet this device may deliver, when it batches whole
    /// super-packets (GSO); the receive ring sizes its slot for it.
    pub fn largest_packet(&self) -> Option<usize> {
        match self {
            Self::Plain(_) => None,
            Self::Gso(_) => Some(crate::gso::MAX_GSO_BUFFER),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::Uring(_) => None,
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::UringGso(_) => Some(crate::gso::MAX_GSO_BUFFER),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::Dp2(_) => None,
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::Dp2Gso(_) => Some(crate::gso::MAX_GSO_BUFFER),
        }
    }

    /// Per-packet counters when this is the plain device.
    pub fn packet_stats(&self) -> Option<TunPacketStats> {
        match self {
            Self::Plain(device) => Some(device.stats()),
            _ => None,
        }
    }

    /// io_uring counters when the fast path is active.
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    pub fn uring_stats(&self) -> Option<crate::uring::UringStats> {
        match self {
            Self::Uring(device) => Some(device.stats()),
            Self::UringGso(device) => Some(device.get_ref().stats()),
            _ => None,
        }
    }

    /// Why the data plane v2 fell back to the epoll device, when it did.
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    pub fn dp2_degrade_reason(&self) -> Option<&str> {
        match self {
            Self::Dp2(device) => device.degrade_reason(),
            Self::Dp2Gso(device) => device.get_ref().degrade_reason(),
            _ => None,
        }
    }
}

impl AsyncRead for TunDevice {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(device) => Pin::new(device).poll_read(cx, buf),
            Self::Gso(device) => Pin::new(device).poll_read(cx, buf),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::Uring(device) => Pin::new(device).poll_read(cx, buf),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::UringGso(device) => Pin::new(device).poll_read(cx, buf),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::Dp2(device) => Pin::new(device).poll_read(cx, buf),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::Dp2Gso(device) => Pin::new(device).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TunDevice {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(device) => Pin::new(device).poll_write(cx, buf),
            Self::Gso(device) => Pin::new(device).poll_write(cx, buf),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::Uring(device) => Pin::new(device).poll_write(cx, buf),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::UringGso(device) => Pin::new(device).poll_write(cx, buf),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::Dp2(device) => Pin::new(device).poll_write(cx, buf),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::Dp2Gso(device) => Pin::new(device).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(device) => Pin::new(device).poll_flush(cx),
            Self::Gso(device) => Pin::new(device).poll_flush(cx),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::Uring(device) => Pin::new(device).poll_flush(cx),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::UringGso(device) => Pin::new(device).poll_flush(cx),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::Dp2(device) => Pin::new(device).poll_flush(cx),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::Dp2Gso(device) => Pin::new(device).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(device) => Pin::new(device).poll_shutdown(cx),
            Self::Gso(device) => Pin::new(device).poll_shutdown(cx),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::Uring(device) => Pin::new(device).poll_shutdown(cx),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::UringGso(device) => Pin::new(device).poll_shutdown(cx),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::Dp2(device) => Pin::new(device).poll_shutdown(cx),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::Dp2Gso(device) => Pin::new(device).poll_shutdown(cx),
        }
    }
}

fn iov_count(len: usize) -> io::Result<libc::c_int> {
    if len > libc::UIO_MAXIOV as usize {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    libc::c_int::try_from(len).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
}

fn get_flags(fd: RawFd) -> io::Result<libc::c_int> {
    fcntl(fd, libc::F_GETFL, 0)
}

fn set_flags(fd: RawFd, flags: libc::c_int) -> io::Result<()> {
    fcntl(fd, libc::F_SETFL, flags).map(|_| ())
}

fn fcntl(fd: RawFd, cmd: libc::c_int, arg: libc::c_int) -> io::Result<libc::c_int> {
    loop {
        // SAFETY: `fd` is a valid owned descriptor for the duration of the
        // call; `fcntl` does not retain pointers or take ownership.
        let rc = unsafe { libc::fcntl(fd, cmd, arg) };
        if rc >= 0 {
            return Ok(rc);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pipe() -> (OwnedFd, OwnedFd) {
        let mut fds: [RawFd; 2] = [0; 2];
        // SAFETY: `fds` has room for two descriptors and `pipe2` initializes
        // both on success.
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
        assert_eq!(rc, 0, "pipe2 failed: {}", io::Error::last_os_error());
        // SAFETY: on success `pipe2` returns two fresh descriptors that
        // nothing else owns.
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    fn write_all(fd: RawFd, data: &[u8]) {
        let mut written = 0;
        while written < data.len() {
            // SAFETY: the caller keeps `fd` open for the duration of the call;
            // the pointer/len pair describes the live remainder of `data`.
            let rc =
                unsafe { libc::write(fd, data[written..].as_ptr().cast(), data.len() - written) };
            assert!(rc > 0, "write failed: {}", io::Error::last_os_error());
            written += rc as usize;
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs CAP_NET_ADMIN; run inside `unshare -Urn`"]
    fn multi_queue_attaches_several_fds_to_one_interface() {
        let name = format!("t230t{}", std::process::id() % 100_000);
        let queues = open_multi_queue(&name, 3).expect("create 3 queues");
        assert_eq!(queues.len(), 3);
        let mut seen = std::collections::HashSet::new();
        for queue in &queues {
            assert!(seen.insert(queue.as_raw_fd()), "queues are distinct fds");
        }
        // A zero-queue request is rejected before touching the kernel.
        assert_eq!(
            open_multi_queue(&name, 0)
                .expect_err("no queues")
                .raw_os_error(),
            Some(libc::EINVAL)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs CAP_NET_ADMIN; run inside `unshare -Urn`"]
    fn multi_queue_reports_the_kernel_assigned_name() {
        // An empty request lets the kernel pick `tun%d`; later queues attach
        // to the name read back from the first ioctl.
        let tun = open_multi_queue_with("", 2, false).expect("create 2 queues");
        assert_eq!(tun.len(), 2);
        assert!(
            tun.name().starts_with("tun") && !tun.name().is_empty(),
            "unexpected name {:?}",
            tun.name()
        );
        // The read-back name attaches another queue to the same interface.
        let named =
            open_multi_queue_with(tun.name(), 1, false).expect("attach by the reported name");
        assert_eq!(named.name(), tun.name());
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs CAP_NET_ADMIN; run inside `unshare -Urn`"]
    fn multi_queue_vnet_header_and_offload_on_every_queue() {
        let name = format!("t241g{}", std::process::id() % 100_000);
        let tun = open_multi_queue_with(&name, 3, true).expect("create 3 vnet queues");
        let mut masks = Vec::new();
        for queue in tun.queues() {
            assert!(
                crate::gso::vnet_header_enabled(queue.as_raw_fd()).expect("TUNGETIFF"),
                "IFF_VNET_HDR missing on a queue"
            );
            masks.push(
                crate::gso::apply_offload(queue.as_raw_fd())
                    .expect("TUNSETOFFLOAD")
                    .mask,
            );
        }
        assert_eq!(masks[0], masks[1]);
        assert_eq!(masks[0], masks[2]);
        assert_ne!(masks[0], 0, "no offload bits accepted");
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs CAP_NET_ADMIN; run inside `unshare -Urn`"]
    fn multi_queue_open_close_leaks_no_fds() {
        fn open_fds() -> usize {
            std::fs::read_dir("/proc/self/fd").expect("procfs").count()
        }
        let name = format!("t241l{}", std::process::id() % 100_000);
        // Warm-up: the first open may lazily allocate process-wide resources
        // (reactor, procfs handles) that would count as a false leak.
        drop(open_multi_queue(&name, 2).expect("warm-up"));
        let before = open_fds();
        for _ in 0..8 {
            let queues = open_multi_queue(&name, 4).expect("create queues");
            assert_eq!(queues.len(), 4);
            drop(queues);
        }
        assert_eq!(open_fds(), before, "queue descriptors leaked");
    }

    #[test]
    fn readv_reads_multiple_iovecs() {
        let (read_end, write_end) = pipe();
        write_all(write_end.as_raw_fd(), b"0123456789");

        let tun = RawTunFd::from_owned(read_end);
        let mut a = [0u8; 4];
        let mut b = [0u8; 6];
        let mut bufs = [IoSliceMut::new(&mut a), IoSliceMut::new(&mut b)];

        assert_eq!(tun.readv_into(&mut bufs).expect("readv"), 10);
        assert_eq!(&a, b"0123");
        assert_eq!(&b, b"456789");
    }

    #[test]
    fn writev_writes_multiple_iovecs() {
        let (read_end, write_end) = pipe();
        let tun = RawTunFd::from_owned(write_end);
        let bufs = [IoSlice::new(b"abc"), IoSlice::new(b"def")];

        assert_eq!(tun.writev_from(&bufs).expect("writev"), 6);

        let mut buf = [0u8; 6];
        // SAFETY: `read_end` is a valid owned descriptor in this test.
        let rc = unsafe { libc::read(read_end.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        assert_eq!(rc, 6);
        assert_eq!(&buf, b"abcdef");
    }

    #[test]
    fn empty_iovec_returns_zero() {
        let (read_end, write_end) = pipe();
        let reader = RawTunFd::from_owned(read_end);
        let writer = RawTunFd::from_owned(write_end);

        assert_eq!(reader.readv_into(&mut []).expect("readv"), 0);
        assert_eq!(writer.writev_from(&[]).expect("writev"), 0);
    }

    #[test]
    fn duplicated_fd_survives_original_close() {
        let (read_end, write_end) = pipe();
        let original = read_end.as_raw_fd();
        let dup = RawTunFd::duplicate_fd(original).expect("dup");
        assert_ne!(dup.as_raw_fd(), original);

        drop(read_end);
        write_all(write_end.as_raw_fd(), b"hello");

        let mut buf = [0u8; 5];
        let mut bufs = [IoSliceMut::new(&mut buf)];
        assert_eq!(dup.readv_into(&mut bufs).expect("readv"), 5);
        assert_eq!(&buf, b"hello");
    }

    #[test]
    fn duplicate_fd_leaves_original_open() {
        let (read_end, write_end) = pipe();
        let original = read_end.as_raw_fd();
        let dup = RawTunFd::duplicate_fd(original).expect("dup");
        drop(dup);

        write_all(write_end.as_raw_fd(), b"x");
        let mut buf = [0u8; 1];
        // SAFETY: `read_end` still owns the descriptor we borrowed above.
        let rc = unsafe { libc::read(original, buf.as_mut_ptr().cast(), buf.len()) };
        assert_eq!(rc, 1);
        assert_eq!(buf, *b"x");
    }

    #[test]
    fn duplicate_fd_rejects_invalid_fd() {
        let err = RawTunFd::duplicate_fd(-1).expect_err("invalid fd");
        assert_eq!(err.raw_os_error(), Some(libc::EBADF));
    }

    #[test]
    fn nonblocking_flag_roundtrip() {
        let (read_end, _write_end) = pipe();
        let tun = RawTunFd::from_owned(read_end);

        assert!(!tun.is_nonblocking().expect("flags"));
        tun.set_nonblocking(true).expect("set");
        assert!(tun.is_nonblocking().expect("flags"));
        tun.set_nonblocking(false).expect("clear");
        assert!(!tun.is_nonblocking().expect("flags"));
    }

    #[test]
    fn nonblocking_flag_is_shared_between_duplicates() {
        let (read_end, _write_end) = pipe();
        let original = read_end.as_raw_fd();
        let dup = RawTunFd::duplicate_fd(original).expect("dup");
        assert!(!dup.is_nonblocking().expect("flags"));

        dup.set_nonblocking(true).expect("set");
        assert!(dup.is_nonblocking().expect("flags"));
        // O_NONBLOCK lives in the shared file description, so the original
        // descriptor (owned by Java in production) sees it as well.
        assert_ne!(get_flags(original).expect("flags") & libc::O_NONBLOCK, 0);

        dup.set_nonblocking(false).expect("clear");
        assert_eq!(get_flags(original).expect("flags") & libc::O_NONBLOCK, 0);
    }

    #[test]
    fn eintr_is_retried_deterministically() {
        let mut calls = 0;
        let result = retry_on_eintr(|| {
            calls += 1;
            if calls == 1 {
                Err(io::Error::from(io::ErrorKind::Interrupted))
            } else {
                Ok(42)
            }
        });
        assert_eq!(result.expect("retried after EINTR"), 42);
        assert_eq!(calls, 2);
    }

    #[test]
    fn non_eintr_errors_are_not_retried() {
        let mut calls = 0;
        let result: io::Result<()> = retry_on_eintr(|| {
            calls += 1;
            Err(io::Error::from(io::ErrorKind::WouldBlock))
        });
        assert_eq!(
            result.expect_err("would block is final").kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(calls, 1);
    }

    #[tokio::test]
    async fn packet_device_rejects_zero_mtu() {
        let (read_end, _write_end) = pipe();
        let err = TunPacketDevice::from_owned(read_end, 0, 64).expect_err("zero MTU");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn raw_io_over_socketpair_does_not_hang() {
        use tokio::io::AsyncWriteExt as _;
        let mut fds = [0 as RawFd; 2];
        // SAFETY: `fds` has room for two descriptors and the call fills them.
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0);
        // SAFETY: fresh descriptors owned by this test.
        let (ours, peer) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        let mut io = RawTunIo::new(RawTunFd::from_owned(ours)).expect("register");
        let payload = vec![7u8; 1450];
        let joined = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            io.write_all(&payload).await.expect("write");
            io.write_all(&payload).await.expect("write");
        })
        .await;
        assert!(joined.is_ok(), "write to a socketpair never completed");
        let mut buf = vec![0u8; 4096];
        // SAFETY: `peer` is live; `buf` is writable.
        let n = unsafe { libc::read(peer.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        assert_eq!(n, 1450);
    }

    #[tokio::test]
    async fn async_readv_writev_over_pipe() {
        let (read_end, write_end) = pipe();
        let reader = AsyncTunFd::from_owned(read_end).expect("register reader");
        let writer = AsyncTunFd::from_owned(write_end).expect("register writer");
        assert!(writer.get_ref().is_nonblocking().expect("flags"));

        let out = [IoSlice::new(b"asyn"), IoSlice::new(b"c")];
        assert_eq!(writer.writev(&out).await.expect("writev"), 5);

        let mut a = [0u8; 4];
        let mut b = [0u8; 1];
        let mut bufs = [IoSliceMut::new(&mut a), IoSliceMut::new(&mut b)];
        assert_eq!(reader.readv(&mut bufs).await.expect("readv"), 5);
        assert_eq!(&a, b"asyn");
        assert_eq!(&b, b"c");
    }

    /// The io_uring fast path plugs into [`TunDevice`] and keeps the epoll
    /// path available on the same descriptor.
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    #[tokio::test]
    async fn uring_device_is_selected_when_available() {
        let mut fds = [0 as RawFd; 2];
        // SAFETY: `fds` has room for two descriptors.
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0, "socketpair: {}", io::Error::last_os_error());
        // SAFETY: fresh descriptors owned by this test.
        let (ours, _peer) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        let fd = RawTunFd::from_owned(ours);
        let device = TunDevice::try_uring(&fd, 1500, 64, None).expect("uring device");
        assert!(matches!(device, TunDevice::Uring(_)));
        assert!(device.uring_stats().is_some());
        assert!(device.gso_stats().is_none());
        // The epoll path still builds on the same descriptor.
        let plain = TunDevice::open(fd, 1500, 64, None).expect("open");
        assert!(plain.packet_stats().is_some() || plain.uring_stats().is_some());
    }

    #[cfg(target_os = "linux")]
    fn control_socket() -> OwnedFd {
        // SAFETY: a plain socket call; the descriptor is checked below.
        let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        assert!(raw >= 0, "socket: {}", io::Error::last_os_error());
        // SAFETY: `raw` is a fresh descriptor owned by this test.
        unsafe { OwnedFd::from_raw_fd(raw) }
    }

    #[cfg(target_os = "linux")]
    fn ifreq(name: &str) -> libc::ifreq {
        // SAFETY: `ifreq` is plain-old-data, zero is a valid bit pattern.
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        for (slot, byte) in request.ifr_name.iter_mut().zip(name.bytes()) {
            *slot = byte as libc::c_char;
        }
        request
    }

    #[cfg(target_os = "linux")]
    fn bring_interface_up(name: &str) {
        let socket = control_socket();
        let mut request = ifreq(name);
        // SAFETY: live socket and a valid writable ifreq.
        let rc = unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFFLAGS, &mut request) };
        assert_eq!(rc, 0, "SIOCGIFFLAGS: {}", io::Error::last_os_error());
        // SAFETY: `request` is zero-initialized and `SIOCGIFFLAGS` wrote the
        // flags field; reading and updating that plain integer is valid.
        let flags = unsafe { request.ifr_ifru.ifru_flags };
        request.ifr_ifru.ifru_flags = flags | (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        // SAFETY: same as above, now with the flags set.
        let rc = unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCSIFFLAGS, &mut request) };
        assert_eq!(rc, 0, "SIOCSIFFLAGS: {}", io::Error::last_os_error());
    }

    #[cfg(target_os = "linux")]
    fn set_interface_mtu(name: &str, mtu: usize) {
        let socket = control_socket();
        let mut request = ifreq(name);
        request.ifr_ifru.ifru_mtu = mtu as libc::c_int;
        // SAFETY: live socket and a valid ifreq carrying the name and MTU.
        let rc = unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCSIFMTU, &mut request) };
        assert_eq!(rc, 0, "SIOCSIFMTU: {}", io::Error::last_os_error());
    }

    /// Minimal well-formed IPv4/UDP packet: the kernel accepts it on the TUN
    /// receive path, which is all the plain-path liveness check needs.
    #[cfg(target_os = "linux")]
    fn plain_ipv4_packet() -> Vec<u8> {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 1]);
        packet
    }

    /// The Android shape: an inherited TUN created without `IFF_VNET_HDR`.
    /// The offload ioctls can report success on it (measured on 7.3.8), but
    /// the wire format does not change; the probe must report `Unavailable`
    /// and the plain path must keep working afterwards.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs CAP_NET_ADMIN; run inside `unshare -Urn`"]
    fn inherited_tun_without_vnet_header_keeps_the_plain_path() {
        use crate::gso::{VnetSupport, probe_vnet_header, vnet_header_enabled};

        let name = format!("t406p{}", std::process::id() % 100_000);
        let queues = open_multi_queue(&name, 1).expect("create a plain TUN");
        let fd = queues[0].as_raw_fd();
        assert!(!vnet_header_enabled(fd).expect("TUNGETIFF"), "plain TUN");
        bring_interface_up(&name);
        // TUNSETVNETHDRSZ/TUNSETOFFLOAD may return success here, but
        // IFF_VNET_HDR stays off; the probe checks the flag first and never
        // trusts those ioctls.
        assert!(matches!(probe_vnet_header(fd), VnetSupport::Unavailable));
        assert!(
            !vnet_header_enabled(fd).expect("TUNGETIFF"),
            "the failed upgrade must not change the wire format"
        );
        let packet = plain_ipv4_packet();
        // SAFETY: `fd` is live and the buffer is valid for its length.
        let written = unsafe { libc::write(fd, packet.as_ptr().cast(), packet.len()) };
        assert_eq!(
            written as usize,
            packet.len(),
            "plain write after the probe: {}",
            io::Error::last_os_error()
        );
    }

    /// The desktop shape: a TUN created with `IFF_VNET_HDR` negotiates
    /// segmentation offload through the same probe.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs CAP_NET_ADMIN; run inside `unshare -Urn`"]
    fn vnet_tun_is_probed_and_offloaded() {
        use crate::gso::{VnetSupport, probe_vnet_header, vnet_header_enabled};

        let name = format!("t406v{}", std::process::id() % 100_000);
        let tun = open_multi_queue_with(&name, 1, true).expect("create a vnet TUN");
        let fd = tun.queues()[0].as_raw_fd();
        assert!(vnet_header_enabled(fd).expect("TUNGETIFF"));
        match probe_vnet_header(fd) {
            VnetSupport::Enabled(offload) => assert_ne!(offload.mask, 0, "accepted mask"),
            VnetSupport::Unavailable => panic!("a vnet TUN must negotiate offload"),
        }
    }

    /// `interface_mtu` reads the value the interface actually got, not the one
    /// a caller asked for: VpnService may clamp a jumbo request.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs CAP_NET_ADMIN; run inside `unshare -Urn`"]
    fn interface_mtu_reads_the_live_interface_value() {
        let name = format!("t406m{}", std::process::id() % 100_000);
        let queues = open_multi_queue(&name, 1).expect("create a TUN");
        let fd = queues[0].as_raw_fd();
        assert_eq!(interface_mtu(fd).expect("MTU"), 1500, "kernel default");
        set_interface_mtu(&name, 9000);
        assert_eq!(interface_mtu(fd).expect("MTU"), 9000, "jumbo accepted");
    }

    #[test]
    fn interface_mtu_of_a_non_tun_descriptor_is_an_error() {
        let (read_end, _write_end) = pipe();
        assert!(interface_mtu(read_end.as_raw_fd()).is_err());
    }
}
