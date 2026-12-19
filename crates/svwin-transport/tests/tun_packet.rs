//! Host tests of [`TunPacketDevice`] over socketpair/pipe fakes.
//!
//! A real Android `VpnService` TUN is a packet device: one read returns
//! exactly one IP packet and the tail of a too-long datagram is discarded.
//! `SOCK_DGRAM` socketpairs keep the same message boundaries, so they stand in
//! for the TUN; a pipe is used where stream semantics (partial writes,
//! blocking reads) are needed.

use std::io::IoSliceMut;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixDatagram;
use std::time::Duration;

use svwin_transport::stack::{NetStack, StackConfig};
use svwin_transport::tun::{RawTunFd, TunPacketDevice};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

const MTU: usize = 1500;
const HEADROOM: usize = 64;
const TIMEOUT: Duration = Duration::from_secs(5);

fn pipe() -> (OwnedFd, OwnedFd) {
    let mut fds: [RawFd; 2] = [0; 2];
    // SAFETY: `fds` has room for two descriptors and `pipe2` initializes both
    // on success.
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    assert_eq!(rc, 0, "pipe2 failed: {}", std::io::Error::last_os_error());
    // SAFETY: on success `pipe2` returns two fresh descriptors that nothing
    // else owns.
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

fn set_pipe_size(fd: RawFd, size: libc::c_int) {
    // SAFETY: `fd` is a live pipe descriptor; `F_SETPIPE_SZ` only changes the
    // pipe capacity.
    let rc = unsafe { libc::fcntl(fd, libc::F_SETPIPE_SZ, size) };
    assert!(
        rc > 0,
        "F_SETPIPE_SZ failed: {}",
        std::io::Error::last_os_error()
    );
}

fn write_all(fd: RawFd, data: &[u8]) {
    let mut written = 0;
    while written < data.len() {
        // SAFETY: the caller keeps `fd` open for the duration of the call;
        // the pointer/len pair describes the live remainder of `data`.
        let rc = unsafe { libc::write(fd, data[written..].as_ptr().cast(), data.len() - written) };
        assert!(rc > 0, "write failed: {}", std::io::Error::last_os_error());
        written += rc as usize;
    }
}

/// Packet-preserving fake TUN: a `SOCK_DGRAM` socketpair.
fn datagram_pair() -> (TunPacketDevice, UnixDatagram) {
    let (device_end, peer) = UnixDatagram::pair().expect("socketpair");
    // SAFETY: `device_end` is a live descriptor and `into_raw_fd` gives up its
    // ownership, so `OwnedFd` is the only owner afterwards.
    let fd = unsafe { OwnedFd::from_raw_fd(device_end.into_raw_fd()) };
    let device = TunPacketDevice::from_owned(fd, MTU, HEADROOM).expect("register device");
    (device, peer)
}

// ---------------------------------------------------------------------------
// Read semantics: one read = one packet
// ---------------------------------------------------------------------------

#[tokio::test]
async fn one_read_returns_one_packet() {
    let (mut device, peer) = datagram_pair();
    peer.send(b"packet-one").expect("send");
    peer.send(b"packet-two").expect("send");

    let mut buf = [0u8; 64];
    let n = timeout(TIMEOUT, device.read(&mut buf))
        .await
        .expect("read timed out")
        .expect("read failed");
    assert_eq!(&buf[..n], b"packet-one", "a read must not merge packets");
}

#[tokio::test]
async fn two_packets_read_back_to_back() {
    let (mut device, peer) = datagram_pair();
    peer.send(&[1u8; 100]).expect("send");
    peer.send(&[2u8; 200]).expect("send");

    let mut buf = [0u8; MTU + HEADROOM];
    let n = device.read(&mut buf).await.expect("first read");
    assert_eq!(n, 100);
    assert!(buf[..n].iter().all(|&b| b == 1));

    let n = device.read(&mut buf).await.expect("second read");
    assert_eq!(n, 200);
    assert!(buf[..n].iter().all(|&b| b == 2));
}

#[tokio::test]
async fn read_without_data_stays_pending() {
    let (mut device, _peer) = datagram_pair();
    let mut buf = [0u8; 64];
    let result = timeout(Duration::from_millis(100), device.read(&mut buf)).await;
    assert!(
        result.is_err(),
        "read on an empty device must wait, not spin"
    );
}

#[tokio::test]
async fn oversized_packet_is_counted_and_next_read_survives() {
    let (mut device, peer) = datagram_pair();
    // One byte more than the packet buffer: enough to tell truncation from an
    // exact fit.
    let mut buf = [0u8; MTU + HEADROOM + 1];

    peer.send(&[0xAAu8; MTU + HEADROOM + 100])
        .expect("send oversized");
    let n = device.read(&mut buf).await.expect("read");
    assert_eq!(n, MTU + HEADROOM, "kernel truncates at the buffer size");
    assert_eq!(device.stats().oversized, 1);

    // Exactly the buffer size: the packet fits, so it must not be counted.
    peer.send(&[0xBBu8; MTU + HEADROOM])
        .expect("send exact size");
    let n = device.read(&mut buf).await.expect("read");
    assert_eq!(n, MTU + HEADROOM);
    assert_eq!(
        device.stats().oversized,
        1,
        "an exact-size packet is not oversized"
    );

    peer.send(b"next").expect("send");
    let n = device.read(&mut buf).await.expect("read");
    assert_eq!(&buf[..n], b"next");
    assert_eq!(device.stats().oversized, 1, "small packet is not oversized");
}

#[tokio::test]
async fn poll_read_without_data_returns_pending_without_spinning() {
    use std::task::{Context, Waker};

    let (mut device, _peer) = datagram_pair();
    let mut buf = [0u8; 64];
    let mut read_buf = tokio::io::ReadBuf::new(&mut buf);
    let mut cx = Context::from_waker(Waker::noop());
    let polls = 100u64;

    let start = std::time::Instant::now();
    for _ in 0..polls {
        let poll = std::pin::Pin::new(&mut device).poll_read(&mut cx, &mut read_buf);
        assert!(poll.is_pending(), "empty device must poll Pending");
    }
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "poll_read spun for {:?}",
        start.elapsed()
    );
    // Exactly one readv attempt per poll: a busy loop would issue more.
    assert_eq!(device.stats().read_syscalls, polls);
}

// ---------------------------------------------------------------------------
// Write semantics: one write = one packet
// ---------------------------------------------------------------------------

#[tokio::test]
async fn write_sends_exactly_one_packet() {
    let (mut device, peer) = datagram_pair();
    device.write_all(b"first").await.expect("write");
    device.write_all(b"second").await.expect("write");

    let mut buf = [0u8; 64];
    let n = peer.recv(&mut buf).expect("recv");
    assert_eq!(&buf[..n], b"first");
    let n = peer.recv(&mut buf).expect("recv");
    assert_eq!(&buf[..n], b"second");
}

#[tokio::test]
async fn write_above_mtu_is_rejected() {
    let (mut device, _peer) = datagram_pair();
    let packet = vec![0u8; MTU + HEADROOM + 1];
    let err = device
        .write_all(&packet)
        .await
        .expect_err("oversized write");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}

#[tokio::test]
async fn partial_write_is_retried_until_the_packet_is_complete() {
    let (read_end, write_end) = pipe();
    // A small pipe forces `writev` to accept only part of the packet.
    set_pipe_size(read_end.as_raw_fd(), 4096);
    let mut device =
        TunPacketDevice::from_owned(write_end, 200_000, HEADROOM).expect("register device");

    let payload: Vec<u8> = (0..100_000).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();
    let reader = std::thread::spawn(move || {
        let mut file = std::fs::File::from(read_end);
        let mut received = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut received).expect("drain pipe");
        received
    });

    timeout(TIMEOUT, device.write_all(&payload))
        .await
        .expect("write timed out")
        .expect("write failed");
    let stats = device.stats();
    drop(device); // closes the write end so the reader sees EOF

    let received = reader.join().expect("reader thread");
    assert_eq!(received, expected);
    assert!(
        stats.partial_writes > 0,
        "the pipe never accepted a partial write"
    );
}

// ---------------------------------------------------------------------------
// EOF and closed descriptors
// ---------------------------------------------------------------------------

#[tokio::test]
async fn closed_peer_reports_eof() {
    // A `SOCK_DGRAM` peer close is not reported as EOF, so the EOF check uses
    // a pipe, where a closed write end is a read of 0 bytes.
    let (read_end, write_end) = pipe();
    let mut device = TunPacketDevice::from_owned(read_end, MTU, HEADROOM).expect("register device");
    drop(write_end);

    let mut buf = [0u8; 64];
    let n = timeout(TIMEOUT, device.read(&mut buf))
        .await
        .expect("read timed out")
        .expect("read failed");
    assert_eq!(n, 0, "closed peer must surface as EOF");
}

// The closed-descriptor probe lives in its own test binary
// (`tun_closed_fd.rs`): closing a descriptor behind its owner is only safe
// when nothing else in the process can reuse the number.

// ---------------------------------------------------------------------------
// EINTR
// ---------------------------------------------------------------------------

extern "C" fn noop_handler(_signal: libc::c_int) {}

/// Restores the previous `SIGUSR1` handler on drop, including on panic.
struct SignalGuard {
    old: libc::sigaction,
}

impl Drop for SignalGuard {
    fn drop(&mut self) {
        // SAFETY: `old` was filled by `sigaction` when the handler was
        // installed, and is still a valid action description.
        unsafe {
            libc::sigaction(libc::SIGUSR1, &self.old, std::ptr::null_mut());
        }
    }
}

#[test]
fn eintr_on_blocking_read_is_retried() {
    // SAFETY: installs a handler for the duration of the test (restored by
    // `SignalGuard`) and does nothing; `action` is a plain C struct fully
    // initialized before the call.
    let _guard = unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = noop_handler as *const () as usize;
        action.sa_flags = 0; // no SA_RESTART: the read must see EINTR
        libc::sigemptyset(&mut action.sa_mask);
        assert_eq!(libc::sigaction(libc::SIGUSR1, &action, &mut old), 0);
        SignalGuard { old }
    };

    let (read_end, write_end) = pipe();
    let tun = RawTunFd::from_owned(read_end);
    let (tid_tx, tid_rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        // SAFETY: `SYS_gettid` takes no arguments and always returns the
        // caller's thread id.
        let tid = unsafe { libc::syscall(libc::SYS_gettid) };
        tid_tx.send(tid).expect("send tid");
        let mut buf = [0u8; 8];
        let mut bufs = [IoSliceMut::new(&mut buf)];
        tun.readv_into(&mut bufs).map(|n| (n, buf))
    });

    let tid = tid_rx.recv().expect("tid");
    std::thread::sleep(Duration::from_millis(100)); // let readv block

    // SAFETY: `tgkill` targets our own process and the reader thread; the
    // SIGUSR1 handler above is installed process-wide.
    let rc = unsafe { libc::syscall(libc::SYS_tgkill, libc::getpid(), tid, libc::SIGUSR1) };
    assert_eq!(rc, 0, "tgkill failed: {}", std::io::Error::last_os_error());

    std::thread::sleep(Duration::from_millis(50));
    assert!(
        !reader.is_finished(),
        "readv returned on EINTR instead of retrying"
    );

    write_all(write_end.as_raw_fd(), b"ping");
    let (n, buf) = reader.join().expect("reader thread").expect("readv");
    assert_eq!(n, 4);
    assert_eq!(&buf[..4], b"ping");
}

// ---------------------------------------------------------------------------
// Integration with the smoltcp data plane
// ---------------------------------------------------------------------------

#[tokio::test]
async fn empty_tun_does_not_busy_loop_the_stack() {
    let (device, _peer) = datagram_pair();
    let handle = NetStack::spawn(device, StackConfig::default());

    tokio::time::sleep(Duration::from_millis(100)).await;
    let before = handle.stats().poll_rounds;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let after = handle.stats().poll_rounds;
    assert!(
        after - before < 20,
        "idle stack spun {} times in 100 ms",
        after - before
    );

    timeout(TIMEOUT, handle.shutdown())
        .await
        .expect("shutdown timed out")
        .expect("shutdown failed");
}
