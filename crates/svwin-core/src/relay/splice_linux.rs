//! Linux `splice(2)` relay between two plain TCP sockets (T217).
//!
//! One blocking thread (via `spawn_blocking`) pumps both directions through
//! two non-blocking pipes: `poll(2)` waits only on the fds that can make
//! progress (pipe occupancy gates the source side, so a slow sink cannot spin
//! the loop on a readable source whose pipe is already full). Data never
//! enters userspace memory — the kernel moves it socket -> pipe -> socket.
//!
//! Cancellation: the async side holds a duplicated fd whose `Drop` does
//! `shutdown(SHUT_RDWR)`, which wakes `poll`/`splice` in the blocking thread;
//! the thread owns its own duplicated fds, so an fd closed by the async side
//! can never be reused under it. Half-close follows the copy path: source EOF
//! drains the pipe to the sink, then `shutdown(sink, SHUT_WR)`.
//!
//! There is no direct `sendmsg(MSG_SPLICE_PAGES)` variant to try (T341):
//! since Linux 6.5 the pipe -> socket leg is already exactly that call
//! internally (`splice_to_socket` builds a BVEC iterator over the pipe and
//! passes `MSG_SPLICE_PAGES` to `sock_sendmsg`), and userspace `sendmsg`
//! clears the flag on entry (`MSG_INTERNAL_SENDMSG_FLAGS` in
//! `include/linux/socket.h`). See `docs/bench/splice-pages.md`.

use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio::sync::OwnedSemaphorePermit;

use crate::relay::StreamPolicy;

/// Bytes requested per `splice` call; the kernel caps it at the free pipe
/// space, so a large request is a batch, not a userspace buffer.
const SPLICE_LEN: usize = 1024 * 1024;
/// No `SPLICE_F_MORE`: on the pipe -> socket leg it behaves like `MSG_MORE`
/// and the kernel holds the segment waiting to coalesce the next slice —
/// measured as ~416 ms added to every request/response round-trip (T217).
const SPLICE_FLAGS: libc::c_uint = libc::SPLICE_F_NONBLOCK as libc::c_uint;
/// Pipe capacity requested per direction (best effort, capped by
/// `/proc/sys/fs/pipe-max-size`). This is also the backpressure window: a
/// direction whose pipe is full stops polling its source.
const PIPE_CAPACITY: i32 = 256 * 1024;
const DEFAULT_PIPE_CAPACITY: usize = 64 * 1024;

/// Wakes the blocking thread when the relay future is dropped.
///
/// It holds the caller's socket fds, not duplicates: the future borrows the
/// streams for its whole life, so they outlive the guard, and a `shutdown`
/// through any descriptor of a socket reaches the same socket anyway.
#[derive(Debug)]
struct CancelGuard {
    fds: [i32; 2],
    armed: bool,
}

impl CancelGuard {
    fn new(a: &TcpStream, b: &TcpStream) -> Self {
        Self {
            fds: [a.as_raw_fd(), b.as_raw_fd()],
            armed: true,
        }
    }

    /// The blocking loop finished: nothing is waiting to be woken, so the
    /// shutdown (and with it the hard close, an RST when unread data is left
    /// on a policy timeout) is skipped.
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        // Dropped before completion (session shutdown aborts the relay task):
        // shutting down both ends makes every pending poll return and every
        // direction see EOF.
        if !self.armed {
            return;
        }
        for fd in self.fds {
            unsafe {
                libc::shutdown(fd, libc::SHUT_RDWR);
            }
        }
    }
}

/// One direction: `src` socket -> pipe -> `dst` socket.
///
/// Owns the source fd and both pipe ends; `dst` is the peer direction's
/// source fd number, kept alive by the other `Direction`.
struct Direction {
    src: OwnedFd,
    dst: i32,
    pipe_read: OwnedFd,
    pipe_write: OwnedFd,
    pipe_capacity: usize,
    in_pipe: usize,
    copied: u64,
    eof: bool,
    active: bool,
}

impl Direction {
    fn new(src: OwnedFd, dst: i32) -> io::Result<Self> {
        let (pipe_read, pipe_write) = make_pipe()?;
        let capacity = grow_pipe(pipe_write.as_raw_fd());
        Ok(Self {
            src,
            dst,
            pipe_read,
            pipe_write,
            pipe_capacity: capacity,
            in_pipe: 0,
            copied: 0,
            eof: false,
            active: true,
        })
    }
}

fn make_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0i32; 2];
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn grow_pipe(write_fd: i32) -> usize {
    let got = unsafe { libc::fcntl(write_fd, libc::F_SETPIPE_SZ, PIPE_CAPACITY) };
    if got > 0 {
        got as usize
    } else {
        DEFAULT_PIPE_CAPACITY
    }
}

fn splice_once(from: i32, to: i32, len: usize) -> io::Result<usize> {
    loop {
        let n = unsafe {
            libc::splice(
                from,
                std::ptr::null_mut(),
                to,
                std::ptr::null_mut(),
                len,
                SPLICE_FLAGS,
            )
        };
        if n >= 0 {
            return Ok(n as usize);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Outcome of one non-blocking drain attempt of a direction.
enum Drain {
    /// Bytes moved or the direction finished; retry without polling.
    Progress,
    /// Nothing moved; the caller must `poll`.
    Blocked,
}

fn drain(dir: &mut Direction, budget: usize) -> io::Result<Drain> {
    let mut moved = 0usize;
    loop {
        // One direction must not run a whole bulk transfer: after `budget`
        // bytes the caller gets to drain the other direction and check the
        // policy deadline. Without it, a direction whose source and sink are
        // both always ready (a sustained bulk transfer through splice) loops
        // here for the transfer's whole duration and the reverse direction is
        // never serviced - the same starvation the async copy loop bounds
        // with `RELAY_POLL_BUDGET` (T455).
        if moved >= budget {
            return Ok(Drain::Progress);
        }
        let len = SPLICE_LEN.min(budget - moved);
        if dir.in_pipe > 0 {
            match splice_once(dir.pipe_read.as_raw_fd(), dir.dst, len) {
                Ok(n) if n > 0 => {
                    dir.in_pipe -= n;
                    dir.copied += n as u64;
                    moved += n;
                    continue;
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
        }
        if !dir.eof {
            match splice_once(dir.src.as_raw_fd(), dir.pipe_write.as_raw_fd(), len) {
                Ok(0) => dir.eof = true,
                Ok(n) => {
                    dir.in_pipe += n;
                    moved += n;
                    continue;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
        }
        if dir.eof && dir.in_pipe == 0 {
            // Half-close: everything reached the sink, deliver the FIN.
            let rc = unsafe { libc::shutdown(dir.dst, libc::SHUT_WR) };
            if rc != 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ENOTCONN) {
                    return Err(error);
                }
            }
            dir.active = false;
            return Ok(Drain::Progress);
        }
        return Ok(Drain::Blocked);
    }
}

/// Blocking splice loop; runs on a `spawn_blocking` thread and owns both
/// socket fds (duplicates) plus both pipes.
fn run(
    a: OwnedFd,
    b: OwnedFd,
    policy: StreamPolicy,
    mut slot: Option<OwnedSemaphorePermit>,
) -> io::Result<(u64, u64)> {
    let b_fd = b.as_raw_fd();
    let a_fd = a.as_raw_fd();
    let mut up = Direction::new(a, b_fd)?;
    let mut down = Direction::new(b, a_fd)?;
    let mut last_activity = 0u64;
    let mut deadline = Instant::now() + policy.connection_idle;
    loop {
        let now = Instant::now();
        let mut progress = false;
        for dir in [&mut up, &mut down] {
            if !dir.active {
                continue;
            }
            if matches!(
                drain(dir, super::RELAY_POLL_BUDGET as usize)?,
                Drain::Progress
            ) {
                progress = true;
            }
            if !dir.active {
                // First half-close: hand the connection slot back, exactly
                // like `copy_with_policy_and_pool`.
                slot.take();
            }
        }
        let activity = up.copied + down.copied + u64::from(!up.active) + u64::from(!down.active);
        if activity != last_activity {
            last_activity = activity;
            let phase = if !up.active && down.active {
                policy.downlink_only
            } else if !down.active && up.active {
                policy.uplink_only
            } else {
                policy.connection_idle
            };
            deadline = now + phase;
        }
        if !up.active && !down.active {
            return Ok((up.copied, down.copied));
        }
        if now >= deadline {
            // Same contract as the copy path: a policy timeout ends the
            // relay successfully with whatever was delivered.
            return Ok((up.copied, down.copied));
        }
        if progress {
            continue;
        }

        let remaining = deadline.saturating_duration_since(now);
        // Round up: a sub-millisecond remainder truncated to 0 would turn
        // poll into a busy spin until the deadline.
        let timeout_ms = i32::try_from(remaining.as_millis().max(1)).unwrap_or(i32::MAX);
        // Two directions, at most a source and a destination each: a fixed
        // array, no heap allocation in the forwarding loop.
        let mut fds = [libc::pollfd {
            fd: 0,
            events: 0,
            revents: 0,
        }; 4];
        let mut count = 0usize;
        for dir in [&up, &down] {
            if !dir.active {
                continue;
            }
            if !dir.eof && dir.in_pipe < dir.pipe_capacity {
                fds[count] = libc::pollfd {
                    fd: dir.src.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                count += 1;
            }
            if dir.in_pipe > 0 {
                fds[count] = libc::pollfd {
                    fd: dir.dst,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                count += 1;
            }
        }
        if count == 0 {
            // Unreachable in practice (an active direction always has a
            // source to poll or pipe bytes to drain); sleep-poll instead of
            // spinning if the invariant is ever broken.
            std::thread::sleep(Duration::from_millis(1));
            continue;
        }
        loop {
            let n = unsafe { libc::poll(fds.as_mut_ptr(), count as _, timeout_ms) };
            if n >= 0 {
                break;
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}

/// Splice relay between two plain TCP streams until both directions end or
/// the policy deadline expires. The caller must not touch either stream
/// concurrently (exclusive `&mut` at call sites); both streams stay owned by
/// the caller for the whole relay.
///
/// # Errors
///
/// `splice`/`poll`/`shutdown` failures, propagated like the copy path.
pub(super) async fn splice_relay(
    a: &TcpStream,
    b: &TcpStream,
    policy: StreamPolicy,
    slot: Option<OwnedSemaphorePermit>,
) -> io::Result<(u64, u64)> {
    let a_dup = a.as_fd().try_clone_to_owned()?;
    let b_dup = b.as_fd().try_clone_to_owned()?;
    // Armed only while the blocking thread may still be running: if this
    // future is dropped (task abort), the shutdown wakes it through `poll`.
    let mut cancel = CancelGuard::new(a, b);
    let joined = tokio::task::spawn_blocking(move || run(a_dup, b_dup, policy, slot)).await;
    cancel.disarm();
    match joined {
        Ok(result) => result,
        Err(error) => Err(io::Error::other(error.to_string())),
    }
}

// Miri has no shims for sockets, `splice` or /proc/self/fd, so nothing in this
// module can execute there; the tests are real-kernel integration tests.
#[cfg(all(test, not(miri)))]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::{Direction, Drain, drain, make_pipe, splice_relay};
    use crate::relay::StreamPolicy;

    /// One direction whose source pipe already holds `bytes` and whose sink is
    /// a socket with room for them; the pipe's write end is kept open so the
    /// source never reports EOF in the middle of the measured drain.
    fn filled_direction(
        bytes: usize,
    ) -> (
        Direction,
        std::os::unix::net::UnixStream,
        std::os::unix::net::UnixStream,
        std::os::fd::OwnedFd,
    ) {
        use std::os::fd::AsRawFd;

        let (read, write) = make_pipe().expect("source pipe");
        let data = vec![0x5Au8; bytes];
        let mut written = 0;
        while written < data.len() {
            let n = unsafe {
                libc::write(
                    write.as_raw_fd(),
                    data[written..].as_ptr().cast(),
                    data.len() - written,
                )
            };
            assert!(
                n > 0,
                "source pipe write: {}",
                std::io::Error::last_os_error()
            );
            written += n as usize;
        }
        let (dst, peer) = std::os::unix::net::UnixStream::pair().expect("sink socket");
        let dir = Direction::new(read, dst.as_raw_fd()).expect("direction");
        (dir, dst, peer, write)
    }

    /// T471: one direction moves at most its budget per `drain` call, so the
    /// caller can service the other direction and check the policy deadline.
    /// The control with an unbounded budget runs the whole source in one call:
    /// that is the starvation the budget removes (the same class as T455 in
    /// the async copy loop).
    #[test]
    fn one_direction_yields_after_its_budget() {
        let moved = |dir: &Direction| dir.copied as usize + dir.in_pipe;
        let total = 32 * 1024;
        let budget = 4096;

        let (mut bounded, _dst, _peer, _src_write) = filled_direction(total);
        assert!(matches!(
            drain(&mut bounded, budget).expect("drain"),
            Drain::Progress
        ));
        assert!(
            moved(&bounded) <= budget,
            "a {budget}-byte budget moved {} bytes",
            moved(&bounded)
        );

        let (mut unbounded, _dst, _peer, _src_write) = filled_direction(total);
        let _ = drain(&mut unbounded, usize::MAX).expect("drain");
        assert_eq!(
            moved(&unbounded),
            total,
            "the control without a budget must move the whole source"
        );
    }

    fn test_policy() -> StreamPolicy {
        StreamPolicy {
            connection_idle: Duration::from_secs(5),
            downlink_only: Duration::from_secs(2),
            uplink_only: Duration::from_secs(2),
        }
    }

    /// Two connected pairs: `client <-> relay_a`, `relay_b <-> server`, with
    /// the relay ends returned for splicing.
    async fn relay_pair() -> (TcpStream, TcpStream, TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind a");
        let addr_a = listener.local_addr().expect("addr a");
        // The connects must be spawned: polling `accept` first would wait
        // forever for a SYN nobody has sent yet.
        let client_task = tokio::spawn(TcpStream::connect(addr_a));
        let (relay_a, _) = listener.accept().await.expect("accept a");
        let listener_b = TcpListener::bind("127.0.0.1:0").await.expect("bind b");
        let addr_b = listener_b.local_addr().expect("addr b");
        let server_task = tokio::spawn(TcpStream::connect(addr_b));
        let (relay_b, _) = listener_b.accept().await.expect("accept b");
        let (client, server) = tokio::join!(
            async move { client_task.await.expect("client task") },
            async move { server_task.await.expect("server task") },
        );
        (
            client.expect("client"),
            relay_a,
            relay_b,
            server.expect("server"),
        )
    }

    fn fd_count() -> usize {
        std::fs::read_dir("/proc/self/fd").expect("fd dir").count()
    }

    /// Serializes the splice tests: the fd-count assertions observe the
    /// whole process, so no other splice relay may hold fds meanwhile.
    fn serial() -> &'static tokio::sync::Mutex<()> {
        static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
        LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    /// Marker of the child process that runs one fd-counting test alone.
    const FD_TEST_CHILD: &str = "SVWIN_FD_TEST_CHILD";

    /// Runs the fd-counting test in its own single-test process.
    ///
    /// `/proc/self/fd` counts the whole process, and under a parallel
    /// `cargo test` the other tests of this binary open and close sockets
    /// and pipes between the snapshots, so the delta is meaningless there
    /// (T265/T299/T329/T349/T357/T364). In the child every other test is
    /// filtered out (`--exact`, `--test-threads=1`), while the assertion
    /// itself stays exactly the same. Returns `true` in the child.
    fn fd_test_child(test: &str) -> bool {
        if std::env::var_os(FD_TEST_CHILD).is_some() {
            return true;
        }
        let exe = std::env::current_exe().expect("current test binary");
        let status = std::process::Command::new(exe)
            .args(["--exact", test, "--test-threads=1"])
            .env(FD_TEST_CHILD, "1")
            .status()
            .expect("spawn the isolated fd test");
        assert!(status.success(), "{test} failed in its isolated process");
        false
    }

    /// Polls the fd count until it reaches `expected` or the deadline
    /// passes; returns the last count. Replaces fixed sleeps: the release of
    /// splice dups, pipe ends and tokio clones is asynchronous.
    async fn wait_fd_count(expected: usize, timeout: Duration) -> usize {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let count = fd_count();
            if count == expected || std::time::Instant::now() >= deadline {
                return count;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn splice_moves_data_both_directions_and_half_closes() {
        let _serial = serial().lock().await;
        let (mut client, relay_a, relay_b, mut server) = relay_pair().await;
        let relay =
            tokio::spawn(
                async move { splice_relay(&relay_a, &relay_b, test_policy(), None).await },
            );
        // Client sends, then half-closes; server must see EOF after the data
        // and still be able to answer on the same connection.
        let payload: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();
        client.write_all(&payload).await.expect("client write");
        client.shutdown().await.expect("client half-close");
        let mut got = Vec::new();
        server.read_to_end(&mut got).await.expect("server read");
        assert_eq!(got, expected, "uplink payload must arrive intact");
        server
            .write_all(b"reply-after-eof")
            .await
            .expect("server reply");
        server.shutdown().await.expect("server half-close");
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.expect("client read");
        assert_eq!(reply, b"reply-after-eof");
        let (up, down) = relay.await.expect("relay task").expect("relay result");
        assert_eq!(up, expected.len() as u64);
        assert_eq!(down, b"reply-after-eof".len() as u64);
    }

    #[tokio::test]
    async fn splice_survives_slow_consumer_backpressure() {
        let _serial = serial().lock().await;
        let (mut client, relay_a, relay_b, mut server) = relay_pair().await;
        let relay =
            tokio::spawn(
                async move { splice_relay(&relay_a, &relay_b, test_policy(), None).await },
            );
        // 4 MiB uplink while the server deliberately waits, then drains: the
        // pipe fills, the source stops being polled, nothing spins or loses
        // bytes.
        let total = 4 * 1024 * 1024usize;
        let writer = tokio::spawn(async move {
            let chunk = vec![0xABu8; 64 * 1024];
            for _ in 0..total / chunk.len() {
                client.write_all(&chunk).await.expect("write");
            }
            client.shutdown().await.expect("half-close");
            client
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut got = Vec::new();
        server.read_to_end(&mut got).await.expect("server read");
        assert_eq!(got.len(), total);
        assert!(got.iter().all(|byte| *byte == 0xAB));
        server.shutdown().await.expect("server half-close");
        let _ = writer.await.expect("writer task");
        let (up, _) = relay.await.expect("relay task").expect("relay result");
        assert_eq!(up, total as u64);
    }

    #[tokio::test]
    async fn direct_stream_is_spliceable_and_wrapped_stream_is_not() {
        let _serial = serial().lock().await;
        use std::sync::Arc;

        use svwin_proto::vless::VlessAddress;

        use crate::outbound::direct::DirectOutbound;
        use crate::outbound::{BoxedStream, NoopProtector, Outbound, Target};
        use crate::relay::{is_spliceable, plain_tcp_stream};

        // A wrapped (non-plain) stream stays on the copy path.
        let (duplex_side, _peer) = tokio::io::duplex(64);
        let wrapped: BoxedStream = Box::new(duplex_side);
        assert!(plain_tcp_stream(&*wrapped).is_none());
        assert!(!is_spliceable(&*wrapped));

        // The direct outbound's stream is a plain socket: spliceable.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let direct = DirectOutbound::new(Arc::new(NoopProtector));
        let target = Target {
            address: VlessAddress::Ipv4(addr.ip().to_string().parse().expect("ipv4")),
            port: addr.port(),
        };
        let boxed = direct.connect(target).await.expect("direct connect");
        assert!(plain_tcp_stream(&*boxed).is_some());
        assert!(is_spliceable(&*boxed));
    }

    /// Regression (T217): `SPLICE_F_MORE` corked each delivered segment and
    /// added ~416 ms to every echo round-trip. Fifty round-trips must finish
    /// far inside the bound the bug imposed (50 x 416 ms ≈ 21 s).
    #[tokio::test]
    async fn splice_echo_round_trips_are_not_delayed() {
        let _serial = serial().lock().await;
        let (mut client, relay_a, relay_b, mut server) = relay_pair().await;
        let relay =
            tokio::spawn(
                async move { splice_relay(&relay_a, &relay_b, test_policy(), None).await },
            );
        let echo = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                match server.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => {
                        if server.write_all(&buf[..n]).await.is_err() {
                            return;
                        }
                    }
                }
            }
        });
        let payload = [7u8; 4096];
        let mut buf = [0u8; 4096];
        let rounds = tokio::time::timeout(Duration::from_secs(5), async {
            for _ in 0..50 {
                client.write_all(&payload).await.expect("write");
                client.read_exact(&mut buf).await.expect("read");
                assert_eq!(buf, payload);
            }
        })
        .await;
        assert!(
            rounds.is_ok(),
            "50 echo round-trips must not stall on splice delivery"
        );
        drop(client);
        let _ = relay.await;
        echo.abort();
    }

    #[tokio::test]
    async fn splice_does_not_leak_fds() {
        if !fd_test_child("relay::splice_linux::tests::splice_does_not_leak_fds") {
            return;
        }
        let _serial = serial().lock().await;
        let baseline = fd_count();
        let warm = relay_pair().await;
        let warm_relay =
            tokio::spawn(async move { splice_relay(&warm.1, &warm.2, test_policy(), None).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        warm_relay.abort();
        let _ = warm_relay.await;
        drop((warm.0, warm.3));
        // The aborted blocking thread releases its dups and pipes
        // asynchronously; wait for the count to come back instead of
        // sleeping a fixed time and hoping.
        assert_eq!(
            wait_fd_count(baseline, Duration::from_secs(10)).await,
            baseline,
            "warm-up relay did not settle"
        );
        for _ in 0..8 {
            let (mut client, relay_a, relay_b, mut server) = relay_pair().await;
            let relay =
                tokio::spawn(
                    async move { splice_relay(&relay_a, &relay_b, test_policy(), None).await },
                );
            client.write_all(b"ping").await.expect("write");
            server.shutdown().await.expect("close server side");
            // Upstream EOF plus policy drain ends the relay; force the
            // remaining direction by closing the client too.
            client.shutdown().await.expect("close client side");
            let _ = relay.await;
        }
        assert_eq!(
            wait_fd_count(baseline, Duration::from_secs(5)).await,
            baseline,
            "fds leaked across splice relays"
        );
    }

    /// A relay that ends by policy timeout is a normal completion: the
    /// caller's sockets must not be hard-closed by the cancellation guard.
    /// Before the guard was disarmed this read returned EOF (the guard's
    /// `shutdown(SHUT_WR)` reached the client) instead of timing out.
    #[tokio::test]
    async fn policy_timeout_leaves_the_callers_sockets_open() {
        let _serial = serial().lock().await;
        let (mut client, relay_a, relay_b, _server) = relay_pair().await;
        let policy = StreamPolicy {
            connection_idle: Duration::from_millis(100),
            ..test_policy()
        };
        let counts = splice_relay(&relay_a, &relay_b, policy, None)
            .await
            .expect("a policy timeout ends the relay successfully");
        assert_eq!(counts, (0, 0));
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_millis(300), client.read(&mut byte)).await;
        assert!(
            read.is_err(),
            "the relay shut the caller's socket down on a normal timeout: {read:?}"
        );
    }

    #[tokio::test]
    async fn splice_abort_wakes_the_blocking_thread() {
        if !fd_test_child("relay::splice_linux::tests::splice_abort_wakes_the_blocking_thread") {
            return;
        }
        let _serial = serial().lock().await;
        let (_client, relay_a, relay_b, _server) = relay_pair().await;
        // Spawn with clones: the abort drops them (and the splice dups), so
        // the baseline taken here must include the clone fds that are about
        // to be released, while the originals stay alive for the assertion.
        fn tokio_clone(stream: &TcpStream) -> TcpStream {
            use std::os::fd::AsFd;
            let owned = stream.as_fd().try_clone_to_owned().expect("dup fd");
            TcpStream::from_std(std::net::TcpStream::from(owned)).expect("register clone")
        }
        let relay_a_clone = tokio_clone(&relay_a);
        let relay_b_clone = tokio_clone(&relay_b);
        let before = fd_count();
        let relay = tokio::spawn(async move {
            splice_relay(&relay_a_clone, &relay_b_clone, test_policy(), None).await
        });
        // Abort only once the relay has entered the splice path: its dups
        // and pipes are what the wakeup has to release. Waiting for them
        // keeps the abort deterministic instead of racing a fixed sleep.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while fd_count() == before && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(fd_count() > before, "relay never entered the splice path");
        relay.abort();
        let _ = relay.await;
        // Exactly the two spawned clones are gone on top of the baseline;
        // the splice dups and pipe ends (6 fds created after the baseline)
        // must all have been released by the blocking thread.
        assert_eq!(
            wait_fd_count(before - 2, Duration::from_secs(10)).await,
            before - 2,
            "aborted relay must release its fds"
        );
    }
}
