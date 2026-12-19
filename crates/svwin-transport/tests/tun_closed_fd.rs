//! EBADF probe on the async packet device.
//!
//! This lives in its own test binary (like `tun_ebadf.rs`): the probe closes a
//! descriptor that an `OwnedFd` still owns, so with other tests opening
//! descriptors concurrently the number could be reused and the read would hit
//! an unrelated file. Nothing else runs in this process, so the number stays
//! free until the probe is done.
//!
//! The descriptor is disarmed (`into_inner` + `into_raw_fd`) instead of being
//! forgotten, so it is never closed twice - not even when an assertion fails.

use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd, RawFd};

use svwin_transport::tun::TunPacketDevice;
use tokio::io::AsyncReadExt;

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

/// Releases the device's descriptor without closing it.
struct DisarmOnDrop(Option<TunPacketDevice>);

impl Drop for DisarmOnDrop {
    fn drop(&mut self) {
        if let Some(device) = self.0.take() {
            // The probe closed the descriptor; hand ownership back to the
            // kernel bookkeeping without a second close.
            let _ = device.into_inner().into_owned().into_raw_fd();
        }
    }
}

#[tokio::test]
async fn closed_fd_read_reports_ebadf() {
    let (read_end, _write_end) = pipe();
    let device = TunPacketDevice::from_owned(read_end, 1500, 64).expect("register device");
    let mut guard = DisarmOnDrop(Some(device));

    let device = guard.0.as_mut().expect("device is present");
    let raw = device.get_ref().as_raw_fd();
    // SAFETY: closes the descriptor owned by `device`. The guard disarms the
    // owner on drop, so the descriptor is never closed twice.
    assert_eq!(unsafe { libc::close(raw) }, 0);

    let mut buf = [0u8; 16];
    let err = device
        .read(&mut buf)
        .await
        .expect_err("closed fd must be an error");
    assert_eq!(err.raw_os_error(), Some(libc::EBADF));
}
