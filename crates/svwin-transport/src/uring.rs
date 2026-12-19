//! io_uring fast path for the TUN data plane (T292, Linux only).
//!
//! The epoll path pays one syscall per packet plus one `epoll_wait` per
//! wakeup: on the T268 profile 89 MiB of traffic cost 51k `recv`, 13k `send`
//! and 52k `epoll_wait`. This module replaces that with:
//!
//! - **RX**: a provided-buffer ring plus a pool of single-shot `read`
//!   requests armed with `IOSQE_BUFFER_SELECT`. The kernel fills our buffers
//!   and posts one completion per packet; a packet therefore costs no
//!   syscall at all. Re-armed reads are queued in the submission ring and
//!   submitted in batches, so one `io_uring_enter` covers up to
//!   [`RX_ENTRIES`] packets. The ring fd is registered with the tokio reactor
//!   only to sleep until completions arrive.
//! - **TX**: `write` requests queued into the submission ring and submitted
//!   in batches. The stack writer flushes at the end of a batch
//!   (`write_task` in [`crate::stack`]), so one `io_uring_enter` covers a
//!   whole batch instead of one `write` per packet.
//!
//! `recv`/`send` (the multishot `recv` of the original design) are not used:
//! the TUN fd is a character device, not a socket, and the kernel answers
//! `-ENOTSOCK` for both. `read`/`write` with provided buffers are the
//! primitives the TUN driver supports (verified on the T292 stand).
//!
//! Everything is runtime-gated by [`UringMode`] (`SVWIN_IO_URING`, default
//! off) and build-gated by the `io-uring` cargo feature. Before a ring is
//! used the process probes the kernel once ([`probe`]): kernel version, the
//! `io_uring_disabled` sysctl and a live NOP submission. A ring that cannot be
//! created, registered or armed falls back to the epoll path at construction;
//! a ring that fails at runtime is cancelled, drained and swapped for the
//! epoll path, with the packets already received delivered first and the
//! accepted-but-unsent writes replayed through it.
//!
//! # Safety contract
//!
//! Provided buffers and queued send buffers live in this module until their
//! completions are reaped; the [`BufRing`] memory is page aligned, registered
//! for the life of the ring and unregistered before it is freed. Shutdown
//! cancels every armed request and reaps it before the buffers go away.

use std::alloc::{Layout, alloc, dealloc};
use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::pin::Pin;
use std::ptr::NonNull;
use std::sync::OnceLock;
use std::task::{Context, Poll};

use io_uring::{IoUring, opcode, squeue, types};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::tun::{RawTunFd, TunPacketDevice};

/// Environment variable selecting the io_uring path.
pub const ENV: &str = "SVWIN_IO_URING";

/// First kernel release with provided-buffer rings and multishot support
/// (5.19). The primitives used here (`read`/`write`, buf rings) are older,
/// but the probe and the fallback are the same.
pub const MIN_KERNEL: (u16, u16) = (5, 19);

/// Provided buffer group id. One group per RX ring, so 0 is enough.
const BUF_GROUP: u16 = 0;

/// RX ring depth: SQ/CQ entries (power of two).
const RX_ENTRIES: u32 = 128;
/// Provided buffers posted to a small-slot RX ring (one per packet in
/// flight, so a full stack read batch can be served without re-arming).
const RX_BUFFERS: u16 = 64;
/// Buffers for a large-slot (GSO) ring: each one is up to 64 KiB, so the
/// count is smaller to keep the per-queue footprint around 1 MiB.
const RX_BUFFERS_LARGE: u16 = 16;
/// Provided buffers above this slot size use the large count.
const RX_LARGE_SLOT: usize = 16 * 1024;
/// Re-armed reads are submitted once this many SQEs are queued: half the
/// buffer pool, so the ring never runs dry while it waits for completions.
const RX_BATCH: usize = 32;

/// TX ring depth: SQ/CQ entries (power of two).
const TX_ENTRIES: u32 = 128;
/// Send buffers owned by the TX ring.
const TX_SLOTS: usize = 64;
/// Queued sends after which the TX ring submits without waiting for a flush.
const TX_BATCH: usize = 32;
/// Free TX slots left after which the ring submits to make room.
const TX_LOW_WATER: usize = 8;

/// User data tag of every queued read request. All reads share it so one
/// `async_cancel` with `ALL` stops the whole window.
const RX_TAG: u64 = 0;
/// User data tag of a cancelling request.
const CANCEL_TAG: u64 = 1 << 62;
/// User data tag bit of send requests (`TX_TAG | slot`).
const TX_TAG: u64 = 1 << 63;

/// How the io_uring data plane is selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UringMode {
    /// Keep the epoll path (the default).
    #[default]
    Off,
    /// Use io_uring when the startup probe succeeds, epoll otherwise.
    Auto,
    /// Use io_uring when the probe succeeds; a failure is a warning, not an
    /// error: the tunnel keeps running on epoll.
    On,
}

impl UringMode {
    /// Reads [`ENV`]: `1`/`on`/`true` = [`UringMode::On`], `auto` =
    /// [`UringMode::Auto`], anything else (unset, `0`, `off`, `false`) =
    /// [`UringMode::Off`].
    pub fn from_env() -> Self {
        match std::env::var(ENV) {
            Ok(value) => Self::parse(&value),
            Err(_) => Self::Off,
        }
    }

    /// Parses one [`ENV`] value. Unknown values stay on the safe side:
    /// [`UringMode::Off`].
    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "1" | "on" | "true" | "yes" => Self::On,
            "auto" => Self::Auto,
            _ => Self::Off,
        }
    }

    /// Whether a ring may be attempted at all.
    pub fn wants_ring(self) -> bool {
        !matches!(self, Self::Off)
    }
}

/// Kernel release parsed from `uname`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelVersion {
    /// Major release.
    pub major: u16,
    /// Minor release.
    pub minor: u16,
    /// Patch level.
    pub patch: u16,
}

impl KernelVersion {
    /// Parses `"7.3.8-1-cachyos"`-style `uname -r` output.
    pub fn parse(release: &str) -> Option<Self> {
        let mut digits = release.split(|c: char| !c.is_ascii_digit());
        let major = digits.next()?.parse().ok()?;
        let minor = digits.next()?.parse().ok()?;
        let patch = digits.next().and_then(|p| p.parse().ok()).unwrap_or(0);
        Some(Self {
            major,
            minor,
            patch,
        })
    }

    /// Whether this release is at least `other`.
    pub fn at_least(self, other: (u16, u16)) -> bool {
        (self.major, self.minor) >= other
    }
}

impl std::fmt::Display for KernelVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Result of the one-time startup probe.
#[derive(Debug, Clone)]
pub struct UringSupport {
    available: bool,
    kernel: Option<KernelVersion>,
    reason: Option<String>,
}

impl UringSupport {
    /// Whether a ring can be created and submitted on this kernel.
    pub fn available(&self) -> bool {
        self.available
    }

    /// Kernel release from `uname`, when it parsed.
    pub fn kernel(&self) -> Option<KernelVersion> {
        self.kernel
    }

    /// Why the fast path is unavailable (human readable, secret-free).
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    fn unavailable(reason: impl Into<String>, kernel: Option<KernelVersion>) -> Self {
        Self {
            available: false,
            kernel,
            reason: Some(reason.into()),
        }
    }

    /// A synthetic "not available" answer, for tests and for platforms
    /// without io_uring.
    pub fn unsupported(reason: impl Into<String>) -> Self {
        Self::unavailable(reason, None)
    }
}

static PROBE: OnceLock<UringSupport> = OnceLock::new();

/// Probes io_uring once per process and caches the answer.
///
/// Checks the kernel release, the `io_uring_disabled` sysctl, ring creation
/// and one submitted NOP. It does not touch a TUN: the per-device ring is
/// validated by [`UringTun::new`], which falls back on its own.
pub fn probe() -> &'static UringSupport {
    PROBE.get_or_init(run_probe)
}

fn run_probe() -> UringSupport {
    let kernel = kernel_version();
    match kernel {
        Some(version) if !version.at_least(MIN_KERNEL) => {
            return UringSupport::unavailable(
                format!(
                    "kernel {version} is older than {}.{}",
                    MIN_KERNEL.0, MIN_KERNEL.1
                ),
                kernel,
            );
        }
        None => return UringSupport::unavailable("cannot read the kernel release", None),
        Some(_) => {}
    }
    if let Some(reason) = io_uring_disabled_reason() {
        return UringSupport::unavailable(reason, kernel);
    }
    match probe_submit() {
        Ok(()) => UringSupport {
            available: true,
            kernel,
            reason: None,
        },
        Err(error) => UringSupport::unavailable(error.to_string(), kernel),
    }
}

fn kernel_version() -> Option<KernelVersion> {
    // SAFETY: `uname` fills the whole struct on success; the release field is
    // a NUL-terminated array of `c_char`.
    unsafe {
        let mut uts: libc::utsname = std::mem::zeroed();
        if libc::uname(&mut uts) < 0 {
            return None;
        }
        let release = std::ffi::CStr::from_ptr(uts.release.as_ptr());
        KernelVersion::parse(&release.to_string_lossy())
    }
}

/// Reads `/proc/sys/kernel/io_uring_disabled`: `2` disables io_uring for
/// every process, `1` disables it for unprivileged ones. A missing file
/// (older kernels) is fine.
fn io_uring_disabled_reason() -> Option<String> {
    match std::fs::read_to_string("/proc/sys/kernel/io_uring_disabled") {
        Ok(value) => match value.trim() {
            "0" | "" => None,
            "2" => Some("io_uring is disabled by kernel.io_uring_disabled=2".to_string()),
            "1" => Some(
                "io_uring is restricted to privileged processes \
                 (kernel.io_uring_disabled=1)"
                    .to_string(),
            ),
            other => Some(format!(
                "kernel.io_uring_disabled has unknown value {other}"
            )),
        },
        Err(_) => None,
    }
}

/// Ring creation plus one submitted NOP: seccomp, `RLIMIT_MEMLOCK` and
/// friends fail here, not at setup.
fn probe_submit() -> io::Result<()> {
    let mut ring = IoUring::new(8)?;
    push(&mut ring, opcode::Nop::new().build().user_data(1))?;
    ring.submit_and_wait(1)?;
    let cqe = ring
        .completion()
        .next()
        .ok_or_else(|| io::Error::other("nop completion missing"))?;
    if cqe.result() < 0 {
        return Err(io::Error::from_raw_os_error(-cqe.result()));
    }
    Ok(())
}

/// Pushes one SQE, keeping the ring's depth contract.
///
/// # Safety
///
/// The buffers referenced by `entry` must stay alive and unmoved until the
/// completion is reaped.
fn push(ring: &mut IoUring, entry: squeue::Entry) -> io::Result<()> {
    // SAFETY: the callers keep the referenced buffers alive until they reap
    // the corresponding completion (see the module contract).
    unsafe {
        ring.submission()
            .push(&entry)
            .map_err(|_| io::Error::other("submission queue full"))
    }
}

// ---------------------------------------------------------------------------
// Provided buffer ring
// ---------------------------------------------------------------------------

/// Page-aligned provided-buffer ring memory registered with the kernel.
///
/// The kernel consumes entries between `head` (kernel-owned) and `tail`
/// (published by [`BufRing::push`]); each entry names one buffer address, its
/// length and a 16-bit id the completion reports back.
pub(crate) struct BufRing {
    base: NonNull<u8>,
    layout: Layout,
    entries: u16,
    tail: u16,
    /// The kernel may still reference this memory: never free it.
    leak: bool,
}

// SAFETY: the ring memory is owned exclusively and only accessed from the
// owning thread through `&mut self`; the kernel accesses it concurrently by
// design (that is the shared-memory protocol).
unsafe impl Send for BufRing {}

impl BufRing {
    pub(crate) fn new(entries: u16) -> io::Result<Self> {
        assert!(entries.is_power_of_two(), "buf ring entries must be 2^n");
        let layout = Layout::from_size_align(entries as usize * 16, 4096)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        // SAFETY: `layout` has non-zero size.
        let base = NonNull::new(unsafe { alloc(layout) })
            .ok_or_else(|| io::Error::from(io::ErrorKind::OutOfMemory))?;
        Ok(Self {
            base,
            layout,
            entries,
            tail: 0,
            leak: false,
        })
    }

    pub(crate) fn addr(&self) -> u64 {
        self.base.as_ptr() as u64
    }

    /// Publishes one buffer at the tail.
    pub(crate) fn push(&mut self, addr: u64, len: u32, bid: u16) {
        let slot = (self.tail % self.entries) as usize;
        // SAFETY: the allocation holds `entries` 16-byte entries, and `slot`
        // is within them.
        let entry = unsafe { &mut *self.base.as_ptr().cast::<types::BufRingEntry>().add(slot) };
        entry.set_addr(addr);
        entry.set_len(len);
        entry.set_bid(bid);
        self.tail = self.tail.wrapping_add(1);
        // SAFETY: `base` points at the first entry of the registered ring and
        // every entry up to `tail` was initialized by `push`.
        unsafe { types::BufRingEntry::publish_tail(self.base.as_ptr().cast(), self.tail) };
    }

    /// Keeps the ring memory alive forever (the kernel may still hold it).
    pub(crate) fn leak(&mut self) {
        self.leak = true;
    }
}

impl Drop for BufRing {
    fn drop(&mut self) {
        if self.leak {
            return;
        }
        // SAFETY: allocated with the same layout; the kernel registration is
        // gone before this (the ring unregisters first).
        unsafe { dealloc(self.base.as_ptr(), self.layout) };
    }
}

/// Duplicates the ring fd and registers the duplicate with the tokio
/// reactor.
///
/// The duplicate shares the ring's file description, so epoll reports the
/// ring's completion readiness through it while the original fd stays owned
/// by [`IoUring`].
pub(crate) fn ring_ready(ring: &IoUring) -> io::Result<AsyncFd<OwnedFd>> {
    fd_ready(ring.as_raw_fd())
}

/// Registers a duplicate of `fd` with the tokio reactor.
pub(crate) fn fd_ready(fd: RawFd) -> io::Result<AsyncFd<OwnedFd>> {
    // SAFETY: `fd` is an open descriptor owned by the caller.
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `dup` is a fresh owned descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(dup) };
    // SAFETY: the AsyncFd takes ownership of `owned` and only uses it through
    // the IO safety guarantees of `OwnedFd`.
    unsafe { AsyncFd::register(owned) }.map_err(io::Error::from)
}

// ---------------------------------------------------------------------------
// Counters
// ---------------------------------------------------------------------------

/// Counters of one io_uring data plane instance.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UringStats {
    /// `io_uring_enter` calls for the receive ring.
    pub rx_enters: u64,
    /// Read requests submitted (initial arm + re-arms).
    pub rx_submits: u64,
    /// Receive completions carrying a packet.
    pub rx_completions: u64,
    /// Bytes delivered by receive completions.
    pub rx_bytes: u64,
    /// `-ENOBUFS` completions (provided buffers ran out).
    pub rx_no_buffers: u64,
    /// Send requests submitted.
    pub tx_submits: u64,
    /// `io_uring_enter` calls for the send ring.
    pub tx_enters: u64,
    /// Send completions carrying a written packet.
    pub tx_completions: u64,
    /// Bytes written by send completions.
    pub tx_bytes: u64,
    /// Send completions retried after a short write or `-EAGAIN`.
    pub tx_retries: u64,
    /// Runtime switches to the epoll path.
    pub fallbacks: u64,
}

// ---------------------------------------------------------------------------
// RX ring
// ---------------------------------------------------------------------------

/// One packet sitting in a provided buffer: buffer id and byte length.
#[derive(Debug, Clone, Copy)]
struct ReadyPacket {
    bid: u16,
    len: u32,
}

/// Receive ring: provided buffers plus batched `read` requests over the TUN
/// descriptor.
struct RxRing {
    ring: IoUring,
    ready_fd: AsyncFd<OwnedFd>,
    /// Readiness of the TUN itself, used to retry reads the ring answered
    /// `-EAGAIN` for (the poll arm raced with another in-flight read).
    tun_ready: AsyncFd<OwnedFd>,
    /// At least one read returned `-EAGAIN` and waits for TUN readiness.
    need_ready: bool,
    fd: RawFd,
    /// Provided buffers; `bufs[bid]` is the memory of buffer id `bid`.
    bufs: Vec<Box<[u8]>>,
    buf_ring: BufRing,
    /// Buffers pushed to the provided ring and not yet selected by a request.
    in_ring: usize,
    /// Read requests submitted and not completed yet.
    armed: usize,
    /// Current target of armed reads: halved on `-EAGAIN` (the poll arm raced
    /// with the other in-flight reads), grown back one per delivered packet.
    depth: usize,
    /// SQEs queued but not submitted.
    unsubmitted: usize,
    /// Packets received but not yet copied to a caller.
    packets: VecDeque<ReadyPacket>,
    /// Stop arming new reads (shutdown or degradation).
    closing: bool,
    /// Sticky fatal error.
    fatal: Option<io::Error>,
    /// Test-only: the next `submit` calls fail without touching the ring.
    #[cfg(test)]
    fail_submits: u32,
    stats: UringStats,
}

impl RxRing {
    fn new(fd: RawFd, slot: usize, stats: UringStats) -> io::Result<Self> {
        let entries = if slot > RX_LARGE_SLOT {
            RX_BUFFERS_LARGE
        } else {
            RX_BUFFERS
        };
        let ring = IoUring::new(RX_ENTRIES)?;
        let ready_fd = ring_ready(&ring)?;
        let tun_ready = fd_ready(fd)?;
        let mut bufs: Vec<Box<[u8]>> = (0..entries)
            .map(|_| vec![0u8; slot].into_boxed_slice())
            .collect();
        let mut buf_ring = BufRing::new(entries)?;
        for (bid, buf) in bufs.iter_mut().enumerate() {
            buf_ring.push(buf.as_mut_ptr() as u64, buf.len() as u32, bid as u16);
        }
        // SAFETY: `buf_ring` memory lives as long as this ring and is
        // unregistered in `Drop` before it is freed.
        unsafe {
            ring.submitter().register_buf_ring_with_flags(
                buf_ring.addr(),
                entries,
                BUF_GROUP,
                0,
            )?;
        }
        Ok(Self {
            ring,
            ready_fd,
            tun_ready,
            need_ready: false,
            fd,
            bufs,
            buf_ring,
            in_ring: entries as usize,
            armed: 0,
            depth: entries as usize,
            unsubmitted: 0,
            packets: VecDeque::new(),
            closing: false,
            fatal: None,
            #[cfg(test)]
            fail_submits: 0,
            stats,
        })
    }

    /// Queues one `read` with provided-buffer selection.
    ///
    /// The kernel picks the next buffer from the provided ring; the
    /// completion reports its id, so the request needs no per-buffer tag.
    fn arm(&mut self) -> io::Result<()> {
        let entry = opcode::Read::new(types::Fd(self.fd), std::ptr::null_mut(), 0)
            .buf_group(BUF_GROUP)
            .build()
            .flags(squeue::Flags::BUFFER_SELECT)
            .user_data(RX_TAG);
        push(&mut self.ring, entry)?;
        self.armed += 1;
        self.in_ring = self.in_ring.saturating_sub(1);
        self.unsubmitted += 1;
        self.stats.rx_submits += 1;
        Ok(())
    }

    /// Pairs posted buffers with read requests, up to the current depth.
    fn arm_all(&mut self) -> io::Result<()> {
        while self.in_ring > 0 && self.armed < self.depth {
            self.arm()?;
        }
        Ok(())
    }

    /// Submits queued SQEs.
    fn submit(&mut self) -> io::Result<()> {
        while self.unsubmitted > 0 {
            #[cfg(test)]
            if self.fail_submits > 0 {
                self.fail_submits -= 1;
                return Err(io::Error::other("injected submit failure"));
            }
            // The kernel reports how many SQEs it consumed: a signal or memory
            // pressure can make it fewer than queued. Clearing the counter
            // unconditionally would strand the rest - never submitted, yet
            // counted as armed - and the ring would wait for completions that
            // cannot arrive.
            let submitted = self.ring.submit().map_err(context("rx submit"))?;
            self.stats.rx_enters += 1;
            self.unsubmitted -= submitted.min(self.unsubmitted);
            if submitted == 0 {
                // Interrupted before the kernel took anything: the queue stays
                // counted and the next call retries.
                break;
            }
        }
        Ok(())
    }

    /// Drains every posted completion, returning how many were reaped.
    fn reap(&mut self) -> io::Result<usize> {
        let mut reaped = 0;
        while let Some(cqe) = self.ring.completion().next() {
            reaped += 1;
            let tag = cqe.user_data();
            let result = cqe.result();
            let flags = cqe.flags();
            if tag == CANCEL_TAG {
                continue;
            }
            self.armed = self.armed.saturating_sub(1);
            if result >= 0 {
                let bid = io_uring::cqueue::buffer_select(flags)
                    .ok_or_else(|| io::Error::other("read completion without a buffer id"))?;
                self.packets.push_back(ReadyPacket {
                    bid,
                    len: result as u32,
                });
                self.depth = (self.depth + 1).min(self.bufs.len());
                self.stats.rx_completions += 1;
                self.stats.rx_bytes += result as u64;
            } else if result == -libc::ENOBUFS {
                // No buffer was selected: it is still in the ring.
                self.in_ring += 1;
                self.stats.rx_no_buffers += 1;
            } else if result == -libc::EAGAIN {
                // The kernel could not keep the request pending on poll (a
                // race with the other in-flight reads on the same queue):
                // the buffer was not consumed, retry once the TUN is ready.
                self.in_ring += 1;
                self.need_ready = true;
                self.depth = (self.depth / 2).max(4);
            } else if result == -libc::ECANCELED {
                // A buffer selected before the cancel comes back in the CQE.
                if let Some(returned) = io_uring::cqueue::buffer_select(flags) {
                    let buffer = &mut self.bufs[returned as usize];
                    self.buf_ring
                        .push(buffer.as_mut_ptr() as u64, buffer.len() as u32, returned);
                    self.in_ring += 1;
                }
            } else {
                let error = io::Error::from_raw_os_error(-result);
                let error = io::Error::new(error.kind(), format!("read completion {result}"));
                self.fatal = Some(io::Error::new(error.kind(), error.to_string()));
                return Err(error);
            }
        }
        Ok(reaped)
    }

    /// Copies one packet into `buf` and recycles its buffer.
    fn deliver(&mut self, packet: ReadyPacket, buf: &mut ReadBuf<'_>) -> io::Result<()> {
        let src = &self.bufs[packet.bid as usize];
        let len = (packet.len as usize).min(src.len()).min(buf.remaining());
        buf.put_slice(&src[..len]);
        // The buffer is ours again: post it and pair it with a new read.
        let buffer = &mut self.bufs[packet.bid as usize];
        self.buf_ring
            .push(buffer.as_mut_ptr() as u64, buffer.len() as u32, packet.bid);
        self.in_ring += 1;
        Ok(())
    }

    /// Polls one packet into `buf`.
    ///
    /// Returns the sticky fatal error only when no received packet is left:
    /// packets already reaped are always delivered first.
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            // Reap whatever the kernel posted. A fatal error is reported only
            // after the packets received before it are delivered.
            let _ = self.reap();
            if let Some(packet) = self.packets.pop_front() {
                return Poll::Ready(self.deliver(packet, buf));
            }
            if let Some(error) = self.fatal.take() {
                self.fatal = Some(io::Error::new(error.kind(), error.to_string()));
                return Poll::Ready(Err(error));
            }
            if self.closing {
                return Poll::Ready(Err(io::Error::other("io_uring receive closed")));
            }
            if self.need_ready && self.in_ring > 0 {
                let ready = Pin::new(&mut self.tun_ready);
                let mut guard = match ready.poll_read_ready(cx) {
                    Poll::Ready(Ok(guard)) => guard,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                };
                guard.clear_ready();
                self.need_ready = false;
            }
            // Keep every posted buffer backed by a read.
            if let Err(error) = self.arm_all() {
                return Poll::Ready(Err(error));
            }
            if self.unsubmitted >= RX_BATCH {
                if let Err(error) = self.submit() {
                    return Poll::Ready(Err(error));
                }
                continue;
            }
            if self.armed == 0 && self.unsubmitted == 0 {
                // Nothing is in flight: no completion can ever arrive.
                return Poll::Ready(Err(io::Error::other(
                    "io_uring receive has no request in flight",
                )));
            }
            if let Err(error) = self.submit() {
                return Poll::Ready(Err(error));
            }
            // Wait for completions. Clear before draining: a completion
            // posted after the drain re-arms the edge, one posted between
            // drain and clear would be lost - so the next loop iteration
            // reaps before it waits again.
            let ready = Pin::new(&mut self.ready_fd);
            let mut guard = match ready.poll_read_ready(cx) {
                Poll::Ready(Ok(guard)) => guard,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            };
            guard.clear_ready();
        }
    }

    /// Copies every reaped packet out and recycles its buffer, for a switch
    /// to the epoll path that is about to free the ring.
    fn drain_packets(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::with_capacity(self.packets.len());
        while let Some(packet) = self.packets.pop_front() {
            out.push(self.bufs[packet.bid as usize][..packet.len as usize].to_vec());
            let buffer = &mut self.bufs[packet.bid as usize];
            self.buf_ring
                .push(buffer.as_mut_ptr() as u64, buffer.len() as u32, packet.bid);
            self.in_ring += 1;
        }
        out
    }

    /// Cancels every armed read, reaps the cancellations and returns the
    /// packets that were received meanwhile.
    ///
    /// No request references the buffer ring afterwards, so the ring can be
    /// dropped.
    fn shutdown(&mut self) -> Vec<Vec<u8>> {
        self.closing = true;
        if self.armed > 0 {
            let entry = opcode::AsyncCancel2::new(types::CancelBuilder::user_data(RX_TAG).all())
                .build()
                .user_data(CANCEL_TAG);
            if push(&mut self.ring, entry).is_ok() {
                let _ = self.submit();
                let mut spins = 0;
                while self.armed > 0 && spins < 1024 {
                    spins += 1;
                    if self.ring.submit_and_wait(1).is_err() {
                        break;
                    }
                    let _ = self.reap();
                }
            }
        }
        // Drain whatever the kernel completed during the cancel so no CQE
        // stays unread when the ring goes away.
        let _ = self.reap();
        let packets = self.drain_packets();
        while self.ring.completion().next().is_some() {}
        if self.armed > 0 {
            // The ring is wedged: requests may still reference the buffer
            // ring and the provided buffers. Leaking them is the only safe
            // option (the path is already fatal, and the memory is bounded).
            self.buf_ring.leak = true;
            std::mem::forget(std::mem::take(&mut self.bufs));
            return packets;
        }
        // SAFETY: no request is armed any more, so the kernel does not touch
        // the buffer ring; it is still mapped and registered.
        let _ = self.ring.submitter().unregister_buf_ring(BUF_GROUP);
        packets
    }
}

impl Drop for RxRing {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

// ---------------------------------------------------------------------------
// TX ring
// ---------------------------------------------------------------------------

/// One packet handed to the send ring.
struct TxSlot {
    buf: Vec<u8>,
    len: usize,
    /// Bytes the kernel already accepted.
    sent: usize,
    /// Slot owns a packet: it is in `queue` and not in `free`.
    busy: bool,
    /// The last send answered `-EAGAIN`: re-arm this slot, not an older
    /// queue entry, once the TUN is writable.
    blocked: bool,
    /// A write request for this slot sits in the SQ or in the kernel.
    request: bool,
}

/// Batched send ring over the TUN descriptor.
struct TxRing {
    ring: IoUring,
    ready_fd: AsyncFd<OwnedFd>,
    /// Write readiness of the TUN, for send requests answered `-EAGAIN`.
    tun_ready: AsyncFd<OwnedFd>,
    /// A send hit `-EAGAIN`: retry the queued slot once the TUN is writable.
    would_block: bool,
    fd: RawFd,
    slots: Vec<TxSlot>,
    free: Vec<u16>,
    /// Slots with a request queued or in flight, in submission order: every
    /// busy slot exactly once.
    queue: VecDeque<u16>,
    /// Requests pushed to the SQ but not submitted yet.
    unsubmitted: usize,
    /// Requests submitted and not completed yet.
    inflight: usize,
    /// First asynchronous send error, reported on the next flush.
    error: Option<io::Error>,
    #[cfg(test)]
    fail_submits: u32,
    stats: UringStats,
}

impl TxRing {
    fn new(fd: RawFd, stats: UringStats) -> io::Result<Self> {
        let ring = IoUring::new(TX_ENTRIES)?;
        let ready_fd = ring_ready(&ring)?;
        let tun_ready = fd_ready(fd)?;
        Ok(Self {
            ring,
            ready_fd,
            tun_ready,
            would_block: false,
            fd,
            slots: (0..TX_SLOTS)
                .map(|_| TxSlot {
                    buf: Vec::new(),
                    len: 0,
                    sent: 0,
                    busy: false,
                    blocked: false,
                    request: false,
                })
                .collect(),
            free: (0..TX_SLOTS as u16).rev().collect(),
            queue: VecDeque::new(),
            unsubmitted: 0,
            inflight: 0,
            error: None,
            #[cfg(test)]
            fail_submits: 0,
            stats,
        })
    }

    /// Submits every queued SQE.
    fn submit(&mut self) -> io::Result<()> {
        while self.unsubmitted > 0 {
            #[cfg(test)]
            if self.fail_submits > 0 {
                self.fail_submits -= 1;
                return Err(io::Error::other("injected submit failure"));
            }
            // Only what the kernel took is in flight (see `RxRing::submit`):
            // a short submit must stay counted and be retried.
            let submitted = self.ring.submit()?;
            self.stats.tx_enters += 1;
            let taken = submitted.min(self.unsubmitted);
            self.inflight += taken;
            self.unsubmitted -= taken;
            if submitted == 0 {
                break;
            }
        }
        Ok(())
    }

    /// Queues one write for `slot` (from `sent` to `len`).
    fn arm(&mut self, slot: u16) -> io::Result<()> {
        let tx = &self.slots[slot as usize];
        let entry = opcode::Write::new(
            types::Fd(self.fd),
            // SAFETY: the buffer lives in the slot until the completion is
            // reaped; slots are never moved (the Vec is stable after
            // construction) and the buffer is not reallocated while busy.
            unsafe { tx.buf.as_ptr().add(tx.sent) },
            (tx.len - tx.sent) as u32,
        )
        .build()
        .user_data(TX_TAG | slot as u64);
        push(&mut self.ring, entry)?;
        self.slots[slot as usize].request = true;
        self.unsubmitted += 1;
        Ok(())
    }

    /// Reaps send completions.
    fn reap(&mut self) {
        loop {
            let Some(cqe) = self.ring.completion().next() else {
                break;
            };
            let slot = (cqe.user_data() & !TX_TAG) as u16;
            let result = cqe.result();
            self.inflight = self.inflight.saturating_sub(1);
            self.slots[slot as usize].request = false;
            if !self.slots[slot as usize].busy {
                // `take_unsent` reclaimed the slot while the request was
                // still in the kernel; the packet was already replayed.
                continue;
            }
            let mut completed = false;
            let mut rearm = false;
            {
                let tx = &mut self.slots[slot as usize];
                match result {
                    n if n >= 0 => {
                        tx.sent += n as usize;
                        if tx.sent >= tx.len {
                            tx.busy = false;
                            tx.sent = 0;
                            tx.len = 0;
                            completed = true;
                            self.stats.tx_completions += 1;
                            self.stats.tx_bytes += n as u64;
                        } else {
                            // Short write: the rest goes out with the next
                            // request for this slot.
                            rearm = true;
                        }
                    }
                    error if error == -libc::EAGAIN => {
                        // The TUN is full: keep the slot and its single
                        // queue entry, retry it once the descriptor is
                        // writable.
                        tx.blocked = true;
                        self.would_block = true;
                        self.stats.tx_retries += 1;
                    }
                    error => {
                        tx.busy = false;
                        tx.sent = 0;
                        tx.len = 0;
                        completed = true;
                        if self.error.is_none() {
                            self.error = Some(io::Error::from_raw_os_error(-error));
                        }
                    }
                }
            }
            if completed {
                self.queue.retain(|&queued| queued != slot);
                self.free.push(slot);
            } else if rearm {
                self.stats.tx_retries += 1;
                if self.arm(slot).is_err() {
                    let tx = &mut self.slots[slot as usize];
                    tx.blocked = true;
                    self.would_block = true;
                }
            }
        }
    }

    /// Re-arms the slots whose send answered `-EAGAIN`, in submission order,
    /// now that the TUN is writable.
    fn rearm_blocked(&mut self) {
        self.would_block = false;
        let blocked: Vec<u16> = self
            .queue
            .iter()
            .copied()
            .filter(|&slot| self.slots[slot as usize].blocked)
            .collect();
        for slot in blocked {
            self.slots[slot as usize].blocked = false;
            if self.arm(slot).is_err() {
                self.slots[slot as usize].blocked = true;
                self.would_block = true;
                break;
            }
        }
    }

    /// Takes a free slot, reaping and submitting when none is free.
    fn poll_slot(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<u16>> {
        loop {
            if let Some(slot) = self.free.pop() {
                return Poll::Ready(Ok(slot));
            }
            self.reap();
            if let Some(slot) = self.free.pop() {
                return Poll::Ready(Ok(slot));
            }
            if let Some(error) = self.error.take() {
                return Poll::Ready(Err(error));
            }
            if let Err(error) = self.submit() {
                return Poll::Ready(Err(error));
            }
            if self.would_block {
                let ready = Pin::new(&mut self.tun_ready);
                let mut guard = match ready.poll_write_ready(cx) {
                    Poll::Ready(Ok(guard)) => guard,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                };
                guard.clear_ready();
                if let Err(error) = self.submit() {
                    return Poll::Ready(Err(error));
                }
                self.rearm_blocked();
                continue;
            }
            let ready = Pin::new(&mut self.ready_fd);
            let mut guard = match ready.poll_read_ready(cx) {
                Poll::Ready(Ok(guard)) => guard,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            };
            guard.clear_ready();
        }
    }

    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.error.is_some() {
            return Poll::Ready(Err(self.error.take().expect("checked")));
        }
        let slot = match self.poll_slot(cx) {
            Poll::Ready(Ok(slot)) => slot,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        };
        {
            let tx = &mut self.slots[slot as usize];
            tx.buf.clear();
            tx.buf.extend_from_slice(buf);
            tx.len = buf.len();
            tx.sent = 0;
            tx.busy = true;
            tx.blocked = false;
        }
        self.queue.push_back(slot);
        if let Err(error) = self.arm(slot) {
            // Nothing reached the ring: give the slot back so a retry (or
            // the fallback replay) sees the packet exactly once.
            self.queue.pop_back();
            let tx = &mut self.slots[slot as usize];
            tx.busy = false;
            tx.len = 0;
            self.free.push(slot);
            return Poll::Ready(Err(error));
        }
        self.stats.tx_submits += 1;
        if (self.unsubmitted >= TX_BATCH || self.free.len() <= TX_LOW_WATER)
            && let Err(error) = self.submit()
        {
            // The packet is accepted and queued, so a fallback replays it
            // from there. Failing this call would make the caller send `buf`
            // a second time; report the error on the next call instead.
            self.error = Some(error);
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            self.reap();
            if let Some(error) = self.error.take() {
                return Poll::Ready(Err(error));
            }
            if let Err(error) = self.submit() {
                return Poll::Ready(Err(error));
            }
            if self.would_block {
                let ready = Pin::new(&mut self.tun_ready);
                let mut guard = match ready.poll_write_ready(cx) {
                    Poll::Ready(Ok(guard)) => guard,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                };
                guard.clear_ready();
                if let Err(error) = self.submit() {
                    return Poll::Ready(Err(error));
                }
                self.rearm_blocked();
                continue;
            }
            if self.inflight == 0 && self.unsubmitted == 0 {
                return Poll::Ready(Ok(()));
            }
            let ready = Pin::new(&mut self.ready_fd);
            let mut guard = match ready.poll_read_ready(cx) {
                Poll::Ready(Ok(guard)) => guard,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            };
            guard.clear_ready();
        }
    }

    /// Takes back the packets the ring will not send by itself: the slots
    /// blocked on `-EAGAIN`, in submission order. Slots with a queued or
    /// in-flight request are left to [`TxRing::drop`], which submits and
    /// waits for them: replaying their bytes would send them twice.
    fn take_unsent(&mut self) -> Vec<Vec<u8>> {
        let mut unsent = Vec::new();
        let mut keep = VecDeque::new();
        for slot in self.queue.drain(..) {
            let tx = &mut self.slots[slot as usize];
            if tx.request {
                keep.push_back(slot);
                continue;
            }
            if tx.busy && tx.sent < tx.len {
                unsent.push(tx.buf[tx.sent..tx.len].to_vec());
            }
            tx.busy = false;
            tx.blocked = false;
            tx.sent = 0;
            tx.len = 0;
            self.free.push(slot);
        }
        self.queue = keep;
        self.would_block = false;
        unsent
    }
}

impl Drop for TxRing {
    fn drop(&mut self) {
        // The data was accepted by `poll_write`, so it must reach the kernel
        // before the descriptor goes away: submit and wait for every request.
        let _ = self.submit();
        let mut spins = 0;
        while self.inflight > 0 && spins < 4096 {
            spins += 1;
            if self.ring.submit_and_wait(1).is_err() {
                break;
            }
            self.reap();
        }
        while self.ring.completion().next().is_some() {}
    }
}

// ---------------------------------------------------------------------------
// The data plane object
// ---------------------------------------------------------------------------

/// io_uring data plane for one TUN descriptor, with the epoll path kept as a
/// fallback.
///
/// It owns an RX ring (provided buffers + batched reads) and a TX ring
/// (batched writes) over a borrowed descriptor. [`UringTun::poll_read`] and
/// [`UringTun::poll_write`] speak the same packet-per-call contract as the
/// epoll path in [`crate::tun`], so the stack above cannot tell them apart.
/// When a ring fails at runtime the already received packets are delivered,
/// the accepted-but-unsent writes are replayed and the descriptor continues
/// through [`TunPacketDevice`].
pub struct UringTun {
    fd: RawTunFd,
    mtu: usize,
    headroom: usize,
    rx: Option<RxRing>,
    tx: Option<TxRing>,
    /// Bytes received by the ring but not yet delivered to the caller.
    pending_rx: VecDeque<Vec<u8>>,
    /// Packets accepted by the ring TX but not handed to the kernel.
    unsent: VecDeque<Vec<u8>>,
    /// The epoll device after a runtime fallback.
    fallback: Option<TunPacketDevice>,
    /// Why the fast path was left, for logs and tests.
    degrade_reason: Option<String>,
    stats: UringStats,
}

// SAFETY: the two rings are only ever polled through the halves a
// `tokio::io::split` gives out, and split serializes the polls of the halves
// on an atomic lock; the ring memory itself is moved, never shared. The
// fallback device is polled under the same lock.
unsafe impl Send for UringTun {}

impl std::fmt::Debug for UringTun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UringTun")
            .field("mtu", &self.mtu)
            .field("headroom", &self.headroom)
            .field("degraded", &self.fallback.is_some())
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl UringTun {
    /// Creates both rings over `fd`.
    ///
    /// `slot` is the size of one provided receive buffer (a full packet plus
    /// headroom); `mtu`/`headroom` are kept for the epoll fallback device.
    /// Must be called from a tokio runtime context (the ring fds are
    /// registered with the reactor).
    ///
    /// # Errors
    ///
    /// Ring creation, buffer-ring registration or the initial read submission.
    /// The caller keeps the epoll path on any error.
    pub fn new(fd: RawTunFd, slot: usize, mtu: usize, headroom: usize) -> io::Result<Self> {
        let raw = fd.as_raw_fd();
        let rx = RxRing::new(raw, slot, UringStats::default())?;
        let tx = TxRing::new(raw, UringStats::default())?;
        let mut this = Self {
            fd,
            mtu,
            headroom,
            rx: Some(rx),
            tx: Some(tx),
            pending_rx: VecDeque::new(),
            unsent: VecDeque::new(),
            fallback: None,
            degrade_reason: None,
            stats: UringStats::default(),
        };
        // Arm the first window and submit it: a ring that cannot do this is
        // not usable and the caller falls back before any traffic.
        let rx = this.rx.as_mut().expect("just created");
        rx.arm_all()?;
        rx.submit()?;
        Ok(this)
    }

    /// Merged counters.
    pub fn stats(&self) -> UringStats {
        let mut stats = self.stats;
        if let Some(rx) = &self.rx {
            merge(&mut stats, rx.stats);
        }
        if let Some(tx) = &self.tx {
            merge(&mut stats, tx.stats);
        }
        stats
    }

    /// Whether this instance already switched to the epoll path.
    pub fn degraded(&self) -> bool {
        self.fallback.is_some()
    }

    /// Why the fast path was left, when it was.
    pub fn degrade_reason(&self) -> Option<&str> {
        self.degrade_reason.as_deref()
    }

    /// Moves to the epoll path: drains the RX ring, cancels its requests,
    /// takes back the unsent writes and rebuilds a packet device on a
    /// duplicate of the descriptor.
    ///
    /// The fallback device is built *before* the rings are torn down: if that
    /// fails (descriptor exhaustion, a reactor error) the device stays in its
    /// erroring ring state - dropping the rings first would leave neither
    /// ring nor fallback and the next poll would panic.
    fn switch_to_fallback(&mut self, cause: io::Error) -> io::Result<()> {
        log::warn!("io_uring data plane degraded to epoll: {cause}");
        self.degrade_reason = Some(cause.to_string());
        let dup = RawTunFd::duplicate_fd(self.fd.as_raw_fd())?;
        let fallback = TunPacketDevice::new(dup, self.mtu, self.headroom)?;
        if let Some(mut rx) = self.rx.take() {
            let drained = rx.shutdown();
            self.pending_rx.extend(drained);
            drop(rx);
        }
        if let Some(mut tx) = self.tx.take() {
            let unsent = tx.take_unsent();
            self.unsent.extend(unsent);
            drop(tx);
        }
        self.fallback = Some(fallback);
        self.stats.fallbacks += 1;
        Ok(())
    }

    /// Delivers one queued packet (from a degraded ring) into `buf`.
    fn deliver_pending(&mut self, buf: &mut ReadBuf<'_>) -> bool {
        let Some(packet) = self.pending_rx.pop_front() else {
            return false;
        };
        let len = packet.len().min(buf.remaining());
        buf.put_slice(&packet[..len]);
        true
    }

    /// Writes one queued packet (from a degraded ring) through the fallback
    /// device. Returns `Poll::Ready(Ok(true))` when it was fully written.
    fn write_unsent(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        let Some(device) = &mut self.fallback else {
            return Poll::Ready(Ok(false));
        };
        let Some(front) = self.unsent.front_mut() else {
            return Poll::Ready(Ok(false));
        };
        match Pin::new(device).poll_write(cx, front) {
            Poll::Ready(Ok(0)) => Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero))),
            Poll::Ready(Ok(n)) => {
                if n >= front.len() {
                    self.unsent.pop_front();
                } else {
                    front.drain(..n);
                }
                Poll::Ready(Ok(true))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Prefixes an error with the operation that produced it.
fn context(op: &'static str) -> impl Fn(io::Error) -> io::Error {
    move |error| io::Error::new(error.kind(), format!("{op}: {error}"))
}

fn merge(a: &mut UringStats, b: UringStats) {
    a.rx_enters += b.rx_enters;
    a.rx_submits += b.rx_submits;
    a.rx_completions += b.rx_completions;
    a.rx_bytes += b.rx_bytes;
    a.rx_no_buffers += b.rx_no_buffers;
    a.tx_submits += b.tx_submits;
    a.tx_enters += b.tx_enters;
    a.tx_completions += b.tx_completions;
    a.tx_bytes += b.tx_bytes;
    a.tx_retries += b.tx_retries;
    a.fallbacks += b.fallbacks;
}

impl AsyncRead for UringTun {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // An empty buffer is a no-op read, like `read(2)` with a zero count:
        // consuming a reaped packet to copy zero bytes into it would lose the
        // packet (the socket ring guards this, the TUN ring must too).
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.deliver_pending(buf) {
                return Poll::Ready(Ok(()));
            }
            if let Some(device) = &mut this.fallback {
                return Pin::new(device).poll_read(cx, buf);
            }
            let rx = this.rx.as_mut().expect("ring or fallback");
            match rx.poll_read(cx, buf) {
                Poll::Ready(Err(error)) if this.rx.is_some() => {
                    // Every reaped packet was delivered before the error.
                    match this.switch_to_fallback(error) {
                        Ok(()) => continue,
                        Err(switch) => return Poll::Ready(Err(switch)),
                    }
                }
                other => return other,
            }
        }
    }
}

impl AsyncWrite for UringTun {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        loop {
            match this.write_unsent(cx) {
                Poll::Ready(Ok(true)) => continue,
                Poll::Ready(Ok(false)) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
            if let Some(device) = &mut this.fallback {
                return Pin::new(device).poll_write(cx, buf);
            }
            let tx = this.tx.as_mut().expect("ring or fallback");
            match tx.poll_write(cx, buf) {
                Poll::Ready(Err(error)) => match this.switch_to_fallback(error) {
                    Ok(()) => continue,
                    Err(switch) => return Poll::Ready(Err(switch)),
                },
                other => return other,
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match this.write_unsent(cx) {
                Poll::Ready(Ok(true)) => continue,
                Poll::Ready(Ok(false)) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
            if let Some(device) = &mut this.fallback {
                return Pin::new(device).poll_flush(cx);
            }
            let tx = this.tx.as_mut().expect("ring or fallback");
            match tx.poll_flush(cx) {
                Poll::Ready(Err(error)) => match this.switch_to_fallback(error) {
                    Ok(()) => {}
                    Err(switch) => return Poll::Ready(Err(switch)),
                },
                other => return other,
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // The descriptor is borrowed from the caller: flushing is all this
        // device can shut down.
        Pin::new(this).poll_flush(cx)
    }
}

// The default GSO traits: this path keeps the copy through `rx_in` and the
// per-packet staging write.
impl crate::gso::StableRead for UringTun {}
impl crate::gso::OwnedWrite for UringTun {}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn dgram_pair() -> io::Result<(OwnedFd, OwnedFd)> {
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
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fresh descriptors owned by this function.
        Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
    }

    fn device(fd: OwnedFd, slot: usize) -> io::Result<UringTun> {
        UringTun::new(RawTunFd::from_owned(fd), slot, 1500, 64)
    }

    fn send(fd: RawFd, bytes: &[u8]) -> io::Result<usize> {
        // SAFETY: `bytes` is valid and `fd` is an open socket.
        let rc = unsafe { libc::send(fd, bytes.as_ptr().cast(), bytes.len(), libc::MSG_NOSIGNAL) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    }

    fn recv(fd: RawFd, bytes: &mut [u8]) -> io::Result<usize> {
        // SAFETY: `bytes` is writable and `fd` is an open socket.
        let rc = unsafe { libc::recv(fd, bytes.as_mut_ptr().cast(), bytes.len(), 0) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    }

    #[test]
    fn parses_modes() {
        assert_eq!(UringMode::parse("1"), UringMode::On);
        assert_eq!(UringMode::parse(" ON "), UringMode::On);
        assert_eq!(UringMode::parse("auto"), UringMode::Auto);
        assert_eq!(UringMode::parse("0"), UringMode::Off);
        assert_eq!(UringMode::parse("garbage"), UringMode::Off);
        assert!(!UringMode::Off.wants_ring());
        assert!(UringMode::Auto.wants_ring());
    }

    #[test]
    fn parses_kernel_versions() {
        let v = KernelVersion::parse("7.3.8-1-cachyos").expect("parse");
        assert_eq!((v.major, v.minor, v.patch), (7, 3, 8));
        assert!(v.at_least(MIN_KERNEL));
        let v = KernelVersion::parse("5.15.0").expect("parse");
        assert!(!v.at_least(MIN_KERNEL));
        assert_eq!(KernelVersion::parse("no digits"), None);
    }

    /// Packets cross the ring in both directions, intact and in order.
    #[cfg_attr(miri, ignore = "needs io_uring and a socketpair: Miri has no shims")]
    #[tokio::test]
    async fn roundtrip_equivalence() {
        let (ours, peer) = dgram_pair().expect("socketpair");
        let peer_fd = peer.as_raw_fd();
        let mut tun = device(ours, 2048).expect("ring");

        // RX: the peer sends in a window (the socket buffer is small), the
        // ring reads.
        let incoming: Vec<Vec<u8>> = (0..2000)
            .map(|i| vec![(i % 251) as u8; 1 + (i * 7) % 1400])
            .collect();
        let timeout = std::time::Duration::from_secs(10);
        let mut got = vec![0u8; 2048];
        for chunk in incoming.chunks(32) {
            for packet in chunk {
                send(peer_fd, packet).expect("send");
            }
            for expected in chunk {
                let n = tokio::time::timeout(timeout, tun.read(&mut got))
                    .await
                    .expect("ring read timed out")
                    .expect("ring read");
                assert_eq!(&got[..n], &expected[..]);
            }
        }

        // TX: the ring writes, the peer receives. Batches of 32 are flushed
        // together, one ring submission per batch.
        for chunk in incoming.chunks(32) {
            for expected in chunk {
                tun.write_all(expected).await.expect("ring write");
            }
            tun.flush().await.expect("ring flush");
            for (i, expected) in chunk.iter().enumerate() {
                let mut packet = vec![0u8; 2048];
                let n = recv(peer_fd, &mut packet).expect("peer recv");
                assert_eq!(&packet[..n], &expected[..], "packet {i}");
            }
        }
        let stats = tun.stats();
        assert_eq!(stats.rx_completions, incoming.len() as u64);
        assert_eq!(stats.tx_completions, incoming.len() as u64);
        assert!(
            stats.rx_enters < incoming.len() as u64,
            "reads were batched"
        );
        assert!(
            stats.tx_enters < incoming.len() as u64,
            "writes were batched"
        );
    }

    /// An empty caller buffer is a no-op read: it must not consume a packet.
    #[cfg_attr(miri, ignore = "needs io_uring and a socketpair: Miri has no shims")]
    #[tokio::test]
    async fn empty_read_buffer_does_not_drop_a_packet() {
        let (ours, peer) = dgram_pair().expect("socketpair");
        let peer_fd = peer.as_raw_fd();
        let mut tun = device(ours, 2048).expect("ring");
        send(peer_fd, b"keep-me").expect("send");

        let mut empty: [u8; 0] = [];
        let n = tokio::time::timeout(std::time::Duration::from_secs(10), tun.read(&mut empty))
            .await
            .expect("empty read timed out")
            .expect("empty read");
        assert_eq!(n, 0);

        let mut got = vec![0u8; 64];
        let n = tokio::time::timeout(std::time::Duration::from_secs(10), tun.read(&mut got))
            .await
            .expect("the empty read consumed the packet")
            .expect("read");
        assert_eq!(&got[..n], b"keep-me");
    }

    /// A fallback that cannot be built (descriptor exhaustion, a reactor
    /// error) is reported as an error on every later poll instead of leaving
    /// a device with neither ring nor fallback, which used to panic on the
    /// next poll's `expect("ring or fallback")`.
    #[cfg_attr(miri, ignore = "needs io_uring and a socketpair: Miri has no shims")]
    #[tokio::test]
    async fn failed_fallback_is_reported_not_panicked() {
        let (ours, peer) = dgram_pair().expect("socketpair");
        let peer_fd = peer.as_raw_fd();
        // MTU 0 is the deterministic way to make the epoll fallback fail
        // (`TunPacketDevice::new` rejects it) - the same code path as EMFILE
        // or a reactor error in production. The ring itself ignores the MTU.
        let mut tun = UringTun::new(RawTunFd::from_owned(ours), 2048, 0, 64).expect("ring");
        tun.rx.as_mut().expect("rx").fail_submits = u32::MAX;
        send(peer_fd, b"packet").expect("send");

        let mut got = [0u8; 64];
        let n = tokio::time::timeout(std::time::Duration::from_secs(10), tun.read(&mut got))
            .await
            .expect("first read timed out")
            .expect("ring read");
        assert_eq!(&got[..n], b"packet");

        let error = tokio::time::timeout(std::time::Duration::from_secs(10), tun.read(&mut got))
            .await
            .expect("second read timed out")
            .expect_err("the fallback device cannot be built with MTU 0");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(!tun.degraded());

        // The third poll is the one that used to panic.
        tokio::time::timeout(std::time::Duration::from_secs(10), tun.read(&mut got))
            .await
            .expect("third read timed out")
            .expect_err("the error is sticky");
    }

    /// Every provided buffer comes back after the ring is used.
    #[cfg_attr(miri, ignore = "needs io_uring and a socketpair: Miri has no shims")]
    #[tokio::test]
    async fn buffers_are_recycled() {
        let (ours, peer) = dgram_pair().expect("socketpair");
        let peer_fd = peer.as_raw_fd();
        let mut tun = device(ours, 512).expect("ring");
        for i in 0..1000u32 {
            let packet = vec![i as u8; 100];
            send(peer_fd, &packet).expect("send");
            let mut got = vec![0u8; 512];
            let n = tun.read(&mut got).await.expect("read");
            assert_eq!(n, 100);
            // Write it back through the ring, then drain the peer.
            tun.write_all(&got[..n]).await.expect("write");
            tun.flush().await.expect("flush");
            let mut sink = vec![0u8; 512];
            assert_eq!(recv(peer_fd, &mut sink).expect("recv"), 100);
        }
        let rx = tun.rx.as_ref().expect("rx ring");
        // Every buffer is either held by an armed read or posted in the ring.
        assert_eq!(rx.armed + rx.in_ring, rx.bufs.len(), "buffers accounted");
        assert_eq!(rx.packets.len(), 0);
        let tx = tun.tx.as_ref().expect("tx ring");
        assert_eq!(tx.inflight, 0);
        assert_eq!(tx.unsubmitted, 0);
        assert_eq!(tx.free.len(), TX_SLOTS);
    }

    /// A submit failure falls back to the epoll device and the data path
    /// keeps working in both directions.
    #[cfg_attr(miri, ignore = "needs io_uring and a socketpair: Miri has no shims")]
    #[tokio::test]
    async fn falls_back_on_submit_error() {
        let (ours, peer) = dgram_pair().expect("socketpair");
        let peer_fd = peer.as_raw_fd();
        let mut tun = device(ours, 2048).expect("ring");
        assert!(!tun.degraded());

        // One packet through the ring first.
        send(peer_fd, b"before").expect("send");
        let mut got = vec![0u8; 64];
        let n = tun.read(&mut got).await.expect("ring read");
        assert_eq!(&got[..n], b"before");

        // The next submission fails: the ring hands the packet it already
        // received to the epoll fallback and keeps serving.
        tun.rx.as_mut().expect("rx").fail_submits = u32::MAX;
        let sender = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            send(peer_fd, b"after").expect("send");
        });
        let n = tun.read(&mut got).await.expect("fallback read");
        sender.await.expect("sender");
        assert_eq!(&got[..n], b"after");
        assert!(tun.degraded());

        // Writes go through the fallback device too.
        tun.write_all(b"tx-after").await.expect("fallback write");
        tun.flush().await.expect("fallback flush");
        let mut sink = vec![0u8; 64];
        let n = recv(peer_fd, &mut sink).expect("peer recv");
        assert_eq!(&sink[..n], b"tx-after");
    }

    /// Completed sends leave the busy queue and their slot is recycled
    /// exactly once, so a later fallback replays nothing already sent.
    #[cfg_attr(miri, ignore = "needs io_uring and a socketpair: Miri has no shims")]
    #[tokio::test]
    async fn tx_queue_holds_only_busy_slots() {
        use std::task::Waker;
        use std::time::Duration;

        let (ours, peer) = dgram_pair().expect("socketpair");
        let _peer = peer;
        let mut tx = TxRing::new(ours.as_raw_fd(), UringStats::default()).expect("tx ring");
        let mut cx = Context::from_waker(Waker::noop());
        for index in 0..200u8 {
            let packet = vec![index; 32];
            match tx.poll_write(&mut cx, &packet) {
                Poll::Ready(Ok(n)) => assert_eq!(n, packet.len()),
                other => panic!("write {index} not accepted: {other:?}"),
            }
        }
        let flush = std::future::poll_fn(|cx| tx.poll_flush(cx));
        tokio::time::timeout(Duration::from_secs(10), flush)
            .await
            .expect("flush timed out")
            .expect("flush");

        let mut free = tx.free.clone();
        free.sort_unstable();
        let mut unique = free.clone();
        unique.dedup();
        eprintln!(
            "after 200 writes: queue={} free={} unique_free={}",
            tx.queue.len(),
            tx.free.len(),
            unique.len()
        );
        assert_eq!(tx.queue.len(), 0, "completed slots left in the TX queue");
        assert_eq!(free, unique, "duplicate slot in the TX free list");
        assert_eq!(tx.free.len(), TX_SLOTS);

        let replay = tx.take_unsent();
        eprintln!("fallback replay: {} packets", replay.len());
        assert!(
            replay.is_empty(),
            "{} already-sent packets would be replayed",
            replay.len()
        );
        let mut free = tx.free.clone();
        free.sort_unstable();
        let mut unique = free.clone();
        unique.dedup();
        assert_eq!(free, unique, "duplicate slot after take_unsent");
        assert_eq!(tx.free.len(), TX_SLOTS);
    }

    /// Under send-buffer backpressure every busy slot is queued exactly
    /// once: no duplicate entries, no slot lost or double-freed.
    #[cfg_attr(miri, ignore = "needs io_uring and a socketpair: Miri has no shims")]
    #[tokio::test]
    async fn tx_queue_stays_consistent_under_backpressure() {
        use std::task::Waker;

        let (ours, peer) = dgram_pair().expect("socketpair");
        // Non-blocking: a full send buffer must answer `-EAGAIN` instead of
        // parking a kernel worker.
        // SAFETY: valid fd and flag value.
        let flags = unsafe { libc::fcntl(ours.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0, "fcntl: {}", io::Error::last_os_error());
        // SAFETY: same fd, valid flag value.
        let rc = unsafe { libc::fcntl(ours.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) };
        assert_eq!(rc, 0, "fcntl: {}", io::Error::last_os_error());
        // Tiny send buffer: a few datagrams fill it while the peer does not read.
        let bufsize: libc::c_int = 4096;
        // SAFETY: valid fd, pointer and length for SO_SNDBUF.
        let rc = unsafe {
            libc::setsockopt(
                ours.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&bufsize as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "setsockopt: {}", io::Error::last_os_error());
        let mut tx = TxRing::new(ours.as_raw_fd(), UringStats::default()).expect("tx ring");
        let mut cx = Context::from_waker(Waker::noop());
        let packet = [0xABu8; 512];
        let mut pending = None;
        for index in 0..TX_SLOTS + 16 {
            match tx.poll_write(&mut cx, &packet) {
                Poll::Ready(Ok(n)) => assert_eq!(n, packet.len()),
                Poll::Ready(Err(error)) => panic!("write {index}: {error}"),
                Poll::Pending => {
                    pending = Some(index);
                    break;
                }
            }
        }
        assert!(pending.is_some(), "backpressure never observed");

        let mut queue: Vec<u16> = tx.queue.iter().copied().collect();
        queue.sort_unstable();
        let busy = queue.len();
        let mut unique = queue.clone();
        unique.dedup();
        let blocked = tx.slots.iter().filter(|slot| slot.blocked).count();
        eprintln!(
            "after -EAGAIN: queue={busy} unique_queue={} free={} free+queue={} blocked={blocked} would_block={}",
            unique.len(),
            tx.free.len(),
            tx.free.len() + busy,
            tx.would_block
        );
        assert_eq!(queue, unique, "duplicate slot in the TX queue");
        assert_eq!(
            tx.free.len() + busy,
            TX_SLOTS,
            "TX slot accounting is not closed"
        );
        // Closing the peer completes the requests parked on the full buffer,
        // so dropping the ring has nothing left to wait for.
        drop(peer);
    }

    /// A slot blocked on `-EAGAIN` has no request anywhere: its bytes are
    /// replayed and the slot is recycled exactly once.
    #[cfg_attr(miri, ignore = "needs io_uring and a socketpair: Miri has no shims")]
    #[tokio::test]
    async fn take_unsent_replays_blocked_and_recycles() {
        let (ours, peer) = dgram_pair().expect("socketpair");
        let _peer = peer;
        let mut tx = TxRing::new(ours.as_raw_fd(), UringStats::default()).expect("tx ring");
        // Pretend slot 0 owns a packet whose send answered -EAGAIN: queued
        // and busy, with no request referencing it.
        let packet = b"blocked-packet".to_vec();
        {
            let tx_slot = &mut tx.slots[0];
            tx_slot.buf = packet.clone();
            tx_slot.len = packet.len();
            tx_slot.busy = true;
            tx_slot.blocked = true;
        }
        tx.queue.push_back(0);
        tx.free.retain(|&slot| slot != 0);

        let replay = tx.take_unsent();
        assert_eq!(replay, vec![packet]);
        assert!(tx.queue.is_empty(), "reclaimed slot left in the queue");
        let mut free = tx.free.clone();
        free.sort_unstable();
        let mut unique = free.clone();
        unique.dedup();
        assert_eq!(free, unique, "duplicate slot in the free list");
        assert_eq!(tx.free.len(), TX_SLOTS);
    }

    /// A slot with a queued request is never replayed: its bytes go out once,
    /// through the ring, when the ring is dropped.
    #[cfg_attr(miri, ignore = "needs io_uring and a socketpair: Miri has no shims")]
    #[tokio::test]
    async fn take_unsent_leaves_requested_slots_to_drop() {
        use std::task::Waker;

        let (ours, peer) = dgram_pair().expect("socketpair");
        let peer_fd = peer.as_raw_fd();
        let mut tx = TxRing::new(ours.as_raw_fd(), UringStats::default()).expect("tx ring");
        let mut cx = Context::from_waker(Waker::noop());
        let packet = b"queued-packet";
        match tx.poll_write(&mut cx, packet) {
            Poll::Ready(Ok(n)) => assert_eq!(n, packet.len()),
            other => panic!("write not accepted: {other:?}"),
        }
        assert_eq!(tx.queue.len(), 1);
        let replay = tx.take_unsent();
        assert!(replay.is_empty(), "a queued request was replayed");
        assert_eq!(tx.queue.len(), 1, "the queued slot was reclaimed");
        drop(tx);
        let mut sink = vec![0u8; 64];
        let n = recv(peer_fd, &mut sink).expect("peer recv");
        assert_eq!(&sink[..n], packet);
    }

    /// A slot whose send answered `-EAGAIN` is the one re-armed when the TUN
    /// becomes writable, not the head of the queue. (The kernel retries
    /// pollable descriptors internally, so this path is driven directly.)
    #[cfg_attr(miri, ignore = "needs io_uring and a socketpair: Miri has no shims")]
    #[tokio::test]
    async fn rearm_blocked_targets_the_blocked_slot() {
        let (ours, peer) = dgram_pair().expect("socketpair");
        let _peer = peer;
        let mut tx = TxRing::new(ours.as_raw_fd(), UringStats::default()).expect("tx ring");
        // Two packets in the queue; only the second one is blocked.
        for slot in [0u16, 1] {
            let tx_slot = &mut tx.slots[slot as usize];
            tx_slot.buf = vec![slot as u8; 8];
            tx_slot.len = 8;
            tx_slot.busy = true;
            tx.queue.push_back(slot);
            tx.free.retain(|&free| free != slot);
        }
        tx.slots[1].blocked = true;
        tx.would_block = true;
        let unsubmitted = tx.unsubmitted;
        tx.rearm_blocked();
        assert_eq!(tx.unsubmitted, unsubmitted + 1, "exactly one re-arm");
        assert!(!tx.slots[1].blocked);
        assert!(tx.slots[1].request);
        assert!(!tx.slots[0].request, "the head was armed instead");
        assert!(!tx.would_block);
    }

    /// A runtime TX failure switches to the epoll path without losing or
    /// duplicating a packet: packets the ring still owns are drained by its
    /// drop, and the fallback device writes them in order, exactly once.
    #[cfg_attr(miri, ignore = "needs io_uring and a socketpair: Miri has no shims")]
    #[tokio::test]
    async fn runtime_fallback_sends_every_packet_once() {
        use std::time::Duration;

        let (ours, peer) = dgram_pair().expect("socketpair");
        let peer_fd = peer.as_raw_fd();
        // SAFETY: valid fd and flag value.
        let flags = unsafe { libc::fcntl(ours.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0, "fcntl: {}", io::Error::last_os_error());
        // SAFETY: same fd, valid flag value.
        let rc = unsafe { libc::fcntl(ours.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) };
        assert_eq!(rc, 0, "fcntl: {}", io::Error::last_os_error());
        let mut tun = device(ours, 2048).expect("ring");

        let packets: Vec<Vec<u8>> = (0..64u16)
            .map(|index| {
                let mut packet = vec![0xA5; 32];
                packet[..2].copy_from_slice(&index.to_le_bytes());
                packet
            })
            .collect();

        // First batch: submitted and completed through the ring.
        for packet in &packets[..32] {
            tun.write_all(packet).await.expect("ring write");
        }
        tun.flush().await.expect("ring flush");
        assert!(!tun.degraded());

        // Second batch: 31 packets stay in the SQ, the 32nd submission fails
        // after its packet was accepted (poll_write returns Ok and remembers
        // the error), so the fallback drains exactly these 32 once.
        for packet in &packets[32..63] {
            tun.write_all(packet).await.expect("ring write");
        }
        tun.tx.as_mut().expect("tx ring").fail_submits = 1;
        tun.write_all(&packets[63]).await.expect("accepted write");
        tun.flush().await.expect("fallback flush");
        assert!(tun.degraded(), "ring error did not fall back");
        assert!(tun.tx.is_none(), "TX ring still installed");
        assert!(tun.unsent.is_empty(), "unsent packets left after fallback");

        for (index, expected) in packets.iter().enumerate() {
            let mut got = vec![0u8; 2048];
            let n = tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    match recv(peer_fd, &mut got) {
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            tokio::task::yield_now().await;
                        }
                        other => return other,
                    }
                }
            })
            .await
            .expect("peer recv timed out")
            .expect("peer recv");
            assert_eq!(&got[..n], &expected[..], "packet {index}");
        }
        // Exactly once: nothing else was sent.
        let mut extra = [0u8; 64];
        // SAFETY: `extra` is writable and `peer_fd` is an open socket.
        let rc = unsafe {
            libc::recv(
                peer_fd,
                extra.as_mut_ptr().cast(),
                extra.len(),
                libc::MSG_DONTWAIT,
            )
        };
        assert_eq!(
            rc,
            -1,
            "a packet was sent twice: {:?}",
            &extra[..rc.max(0) as usize]
        );
        assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
    }
}
