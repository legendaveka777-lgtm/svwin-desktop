//! EBADF probe after close.
//!
//! This lives in its own test binary: after a descriptor is closed another
//! test could reuse its number, so the check is only deterministic when
//! nothing else in the process opens descriptors concurrently.

use std::io::IoSliceMut;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

use svwin_transport::tun::RawTunFd;

#[test]
fn readv_after_close_reports_ebadf() {
    let mut fds: [RawFd; 2] = [0; 2];
    // SAFETY: `fds` has room for two descriptors and `pipe2` initializes both
    // on success.
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    assert_eq!(rc, 0);
    // SAFETY: on success `pipe2` returns two fresh descriptors owned by us.
    let (read_end, write_end) =
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };

    let tun = RawTunFd::from_owned(read_end);
    let raw = tun.as_raw_fd();
    // SAFETY: closes the descriptor owned by `tun`; `tun` is forgotten below,
    // so its Drop cannot close a recycled number a second time.
    assert_eq!(unsafe { libc::close(raw) }, 0);

    let mut buf = [0u8; 4];
    let mut bufs = [IoSliceMut::new(&mut buf)];
    let err = tun.readv_into(&mut bufs).expect_err("closed fd");
    assert_eq!(err.raw_os_error(), Some(libc::EBADF));

    std::mem::forget(tun);
    drop(write_end);
}
