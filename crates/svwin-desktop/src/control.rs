//! Live control socket of the TUN mode.
//!
//! The TUN process binds `$XDG_RUNTIME_DIR/svwin-tun.sock` (or
//! `--control-socket`) and speaks newline-delimited JSON. Every TUN mode
//! answers `status` with the live stack counters; PID and application commands
//! exist only in the per-application mode:
//!
//! ```text
//! {"cmd":"status"}
//! {"cmd":"add_pid","pid":4242}
//! {"cmd":"remove_pid","pid":4242}
//! {"cmd":"set_apps","apps":["firefox","telegram-desktop"]}
//! ```
//!
//! Every request gets one response:
//! `{"ok":true,"status":{...}}` or `{"ok":false,"error":"..."}`. PIDs are moved
//! into the cgroup (or back) without restarting the tunnel.
//!
//! The socket is created by the privileged TUN process; when the process was
//! started through `sudo`, the socket is handed to the invoking user
//! (`SUDO_UID`/`SUDO_GID`) with mode `0600`, so the GUI can talk to it while
//! other users cannot. [`request`] is the client side used by the GUI and the
//! `control` CLI command.

#[cfg(target_os = "linux")]
use std::ffi::CString;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinSet;

/// Socket file name inside the runtime directory.
pub const SOCKET_FILE: &str = "svwin-tun.sock";

/// Longest accepted request line.
pub const MAX_LINE: usize = 64 * 1024;

/// Client timeout of one control request.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// One command sent to the TUN process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlRequest {
    /// Report the current state.
    Status,
    /// Move one PID into the tunnel cgroup.
    AddPid(u32),
    /// Move one PID back to the root cgroup.
    RemovePid(u32),
    /// Replace the application list and apply it immediately.
    SetApps(Vec<String>),
}

impl ControlRequest {
    /// Parses one JSON line.
    ///
    /// # Errors
    ///
    /// [`ControlError::Protocol`] for invalid JSON, a missing or unknown
    /// command, or a bad argument.
    pub fn parse(line: &str) -> Result<Self, ControlError> {
        let value: serde_json::Value = serde_json::from_str(line.trim())
            .map_err(|error| ControlError::Protocol(format!("invalid JSON: {error}")))?;
        let command = value
            .get("cmd")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| ControlError::Protocol("missing \"cmd\"".to_owned()))?;
        match command {
            "status" => Ok(Self::Status),
            "add_pid" | "remove_pid" => {
                let pid = value
                    .get("pid")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|pid| u32::try_from(pid).ok())
                    .filter(|pid| *pid > 0)
                    .ok_or_else(|| {
                        ControlError::Protocol(format!(
                            "{command}: \"pid\" must be a positive integer"
                        ))
                    })?;
                Ok(if command == "add_pid" {
                    Self::AddPid(pid)
                } else {
                    Self::RemovePid(pid)
                })
            }
            "set_apps" => {
                let apps = value
                    .get("apps")
                    .and_then(serde_json::Value::as_array)
                    .ok_or_else(|| {
                        ControlError::Protocol("set_apps: \"apps\" must be an array".to_owned())
                    })?;
                let mut names: Vec<String> = apps
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|app| !app.is_empty())
                    .map(str::to_owned)
                    .collect();
                names.sort();
                names.dedup();
                Ok(Self::SetApps(names))
            }
            other => Err(ControlError::Protocol(format!(
                "unknown command {other:?}; expected status, add_pid, remove_pid or set_apps"
            ))),
        }
    }

    /// Serializes the request to one JSON line (without the newline).
    pub fn to_json(&self) -> String {
        match self {
            Self::Status => serde_json::json!({"cmd": "status"}).to_string(),
            Self::AddPid(pid) => serde_json::json!({"cmd": "add_pid", "pid": pid}).to_string(),
            Self::RemovePid(pid) => {
                serde_json::json!({"cmd": "remove_pid", "pid": pid}).to_string()
            }
            Self::SetApps(apps) => serde_json::json!({"cmd": "set_apps", "apps": apps}).to_string(),
        }
    }
}

/// Snapshot returned by every control response.
///
/// The traffic fields are the live counters of the netstack: `rx_bytes` is
/// what applications sent into the tunnel (uplink) and `tx_bytes` is what the
/// tunnel delivered to them (downlink), both taken from the device side of
/// [`svwin_transport::stack::StackStats`]. A status request samples them at
/// that moment, so a client polling once per second sees fresh values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlStatus {
    /// Whether the tunnel is running.
    pub running: bool,
    /// TUN interface name.
    pub tun: String,
    /// cgroup directory of the selected applications.
    pub cgroup: String,
    /// Selected application names.
    pub apps: Vec<String>,
    /// PIDs currently in the cgroup.
    pub pids: Vec<u32>,
    /// Bytes received from applications (uplink) since start.
    pub rx_bytes: u64,
    /// Bytes delivered to applications (downlink) since start.
    pub tx_bytes: u64,
    /// TCP connections currently open.
    pub connections: u64,
    /// TCP connections accepted since start.
    pub total_connections: u64,
    /// Milliseconds since the tunnel started.
    pub uptime_ms: u64,
    /// Tag of the active server.
    pub server: Option<String>,
    /// Health of the active server (`healthy`, `unhealthy` or `unknown`).
    pub health: Option<String>,
}

impl ControlStatus {
    /// Serializes the status as a JSON value.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "running": self.running,
            "tun": self.tun,
            "cgroup": self.cgroup,
            "apps": self.apps,
            "pids": self.pids,
            "rx_bytes": self.rx_bytes,
            "tx_bytes": self.tx_bytes,
            "connections": self.connections,
            "total_connections": self.total_connections,
            "uptime_ms": self.uptime_ms,
            "server": self.server,
            "health": self.health,
        })
    }

    /// Parses a status from a response value.
    ///
    /// # Errors
    ///
    /// [`ControlError::Protocol`] for a malformed status.
    pub fn from_json(value: &serde_json::Value) -> Result<Self, ControlError> {
        let strings = |key: &str| -> Vec<String> {
            value
                .get(key)
                .and_then(serde_json::Value::as_array)
                .map(|values| {
                    values
                        .iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default()
        };
        let number = |key: &str| -> u64 {
            value
                .get(key)
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0)
        };
        let optional = |key: &str| -> Option<String> {
            value
                .get(key)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        };
        Ok(Self {
            running: value
                .get("running")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
            tun: value
                .get("tun")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            cgroup: value
                .get("cgroup")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            apps: strings("apps"),
            pids: value
                .get("pids")
                .and_then(serde_json::Value::as_array)
                .map(|values| {
                    values
                        .iter()
                        .filter_map(serde_json::Value::as_u64)
                        .filter_map(|pid| u32::try_from(pid).ok())
                        .collect()
                })
                .unwrap_or_default(),
            rx_bytes: number("rx_bytes"),
            tx_bytes: number("tx_bytes"),
            connections: number("connections"),
            total_connections: number("total_connections"),
            uptime_ms: number("uptime_ms"),
            server: optional("server"),
            health: optional("health"),
        })
    }
}

/// One response line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlResponse {
    /// The command succeeded; the current state is included.
    Ok(ControlStatus),
    /// The command was rejected.
    Err(String),
}

impl ControlResponse {
    /// Serializes the response to one JSON line (without the newline).
    pub fn to_json(&self) -> String {
        match self {
            Self::Ok(status) => {
                serde_json::json!({"ok": true, "status": status.to_json()}).to_string()
            }
            Self::Err(error) => serde_json::json!({"ok": false, "error": error}).to_string(),
        }
    }

    /// Parses one JSON line.
    ///
    /// # Errors
    ///
    /// [`ControlError::Protocol`] for invalid JSON or a malformed status.
    pub fn parse(line: &str) -> Result<Self, ControlError> {
        let value: serde_json::Value = serde_json::from_str(line.trim())
            .map_err(|error| ControlError::Protocol(format!("invalid JSON: {error}")))?;
        if value.get("ok").and_then(serde_json::Value::as_bool) == Some(true) {
            let status = value
                .get("status")
                .ok_or_else(|| ControlError::Protocol("missing \"status\"".to_owned()))?;
            return Ok(Self::Ok(ControlStatus::from_json(status)?));
        }
        let error = value
            .get("error")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("control command failed")
            .to_owned();
        Ok(Self::Err(error))
    }
}

/// Errors of the control socket.
#[derive(Debug, Error)]
pub enum ControlError {
    /// The socket is missing or unreachable.
    #[error("control socket {path} is not available ({source}); start TUN to enable live control")]
    Unavailable {
        /// Requested path.
        path: String,
        /// Connect error.
        #[source]
        source: io::Error,
    },
    /// The peer sent or expected something else.
    #[error("control protocol: {0}")]
    Protocol(String),
    /// The TUN process rejected the command.
    #[error("control command failed: {0}")]
    Rejected(String),
}

/// Handler of one request inside the TUN process.
pub type Handler = Arc<dyn Fn(ControlRequest) -> Result<ControlStatus, String> + Send + Sync>;

/// Default socket path: `$XDG_RUNTIME_DIR/svwin-tun.sock`.
pub fn default_socket_path() -> Option<PathBuf> {
    std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|value| !value.is_empty())
        .map(|dir| PathBuf::from(dir).join(SOCKET_FILE))
}

/// Serves control requests on `path` until `shutdown` fires.
///
/// A stale socket file is replaced. The socket is chowned to the invoking user
/// when `SUDO_UID`/`SUDO_GID` are present, and the file is removed on exit.
///
/// # Errors
///
/// I/O errors from binding the socket.
pub async fn serve(
    path: &Path,
    handler: Handler,
    shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    serve_on(bind(path)?, handler, shutdown).await
}

/// Identity of the filesystem node of a bound control socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketNode {
    dev: u64,
    ino: u64,
}

/// A bound control socket.
///
/// It owns the listener and the identity of its socket file. The file is
/// removed on drop only while the directory entry still addresses this
/// socket: a second instance's live socket (or a file swapped in by the
/// directory owner) is never deleted.
#[derive(Debug)]
pub struct BoundSocket {
    listener: UnixListener,
    path: PathBuf,
    #[cfg(target_os = "linux")]
    parent: std::fs::File,
    #[cfg(target_os = "linux")]
    name: CString,
    node: Option<SocketNode>,
}

impl BoundSocket {
    /// Path the socket was bound at.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Filesystem identity of the socket, when it could be established: the
    /// handover checks must have seen our own socket at the path.
    pub fn node(&self) -> Option<SocketNode> {
        self.node
    }
}

impl Drop for BoundSocket {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        remove_socket_if_ours(&self.parent, &self.name, self.node, &self.path);
        #[cfg(not(target_os = "linux"))]
        if let Err(error) = std::fs::remove_file(&self.path)
            && error.kind() != io::ErrorKind::NotFound
        {
            log::warn!("cannot remove {}: {error}", self.path.display());
        }
    }
}

/// Binds the control socket, replacing a stale file.
///
/// A live socket is never replaced: a second instance gets
/// [`io::ErrorKind::AddrInUse`]. The socket directory must belong to the
/// invoking user (`SUDO_UID` under sudo, the effective user otherwise); it is
/// opened once, and every create, replace and remove happens relative to that
/// descriptor, so a symlink swapped in later cannot redirect them.
///
/// The caller can report a bind failure before starting the tunnel; the socket
/// is then served with [`serve_on`].
///
/// # Errors
///
/// I/O errors from creating the directory, replacing a stale socket or
/// binding.
#[cfg(target_os = "linux")]
pub fn bind(path: &Path) -> io::Result<BoundSocket> {
    bind_pinned(path)
}

/// Binds the control socket, replacing a stale file (non-Linux best effort).
///
/// The caller can report a bind failure before starting the tunnel; the socket
/// is then served with [`serve_on`].
///
/// # Errors
///
/// I/O errors from creating the directory, removing a stale socket or binding.
#[cfg(not(target_os = "linux"))]
pub fn bind(path: &Path) -> io::Result<BoundSocket> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(io::Error::new(
                error.kind(),
                format!(
                    "cannot replace the stale socket {}: {error}",
                    path.display()
                ),
            ));
        }
    }
    let listener = UnixListener::bind(path)?;
    set_socket_owner(path);
    Ok(BoundSocket {
        listener,
        path: path.to_owned(),
        node: None,
    })
}

/// Binds the socket inside the pinned directory and installs it under the
/// final name without ever replacing a live socket.
#[cfg(target_os = "linux")]
fn bind_pinned(path: &Path) -> io::Result<BoundSocket> {
    use std::os::unix::io::AsRawFd as _;
    check_socket_path_length(path)?;
    let (parent, name) = open_control_parent(path)?;
    let temporary = CString::new(format!(
        ".svwin-control.{}.{}.tmp",
        std::process::id(),
        TEMPORARY.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ))
    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in the name"))?;
    let listener = UnixListener::bind(proc_path(&parent, &temporary)).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("cannot bind the control socket {}: {error}", path.display()),
        )
    })?;
    if let Err(error) = install_socket(&parent, &name, &temporary, path) {
        // The temporary entry never reached the final name.
        // SAFETY: `parent` owns a valid descriptor and `temporary` is a valid
        // NUL-terminated string; `unlinkat` removes the entry only.
        unsafe { libc::unlinkat(parent.as_raw_fd(), temporary.as_ptr(), 0) };
        return Err(error);
    }
    let node = set_socket_owner_in(&parent, &name, path, socket_owner());
    Ok(BoundSocket {
        listener,
        path: path.to_owned(),
        parent,
        name,
        node,
    })
}

/// Counter of temporary socket names in this process.
#[cfg(target_os = "linux")]
static TEMPORARY: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Installs the socket bound at `temporary` under `name` with
/// `RENAME_NOREPLACE`: an existing entry is replaced only after it was proved
/// to have no live server, under a directory lock that keeps other instances
/// from installing in between.
#[cfg(target_os = "linux")]
fn install_socket(
    parent: &std::fs::File,
    name: &CString,
    temporary: &CString,
    path: &Path,
) -> io::Result<()> {
    use std::os::unix::io::AsRawFd as _;
    // Serialize installation between instances of this program: the
    // probe-then-unlink below is only race-free while no other instance
    // installs or removes the same name (measured: without it two instances
    // both won one path). The lock lives on the pinned directory, so it
    // follows the directory, not the path; it is advisory - the directory
    // owner can always act directly anyway.
    let _guard = DirectoryLock::acquire(parent)?;
    for _ in 0..8 {
        // SAFETY: `parent` owns a valid descriptor, both names are valid
        // NUL-terminated strings, and renameat2 only reads them.
        let renamed = unsafe {
            libc::renameat2(
                parent.as_raw_fd(),
                temporary.as_ptr(),
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if renamed == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EEXIST) {
            return Err(io::Error::new(
                error.kind(),
                format!(
                    "cannot install the control socket {}: {error}",
                    path.display()
                ),
            ));
        }
        // Nobody else of this program can act on the name while the
        // directory lock is held, so probing by descriptor and unlinking
        // removes only an entry that was proved dead.
        if socket_is_live(parent, name, path) {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!(
                    "another instance is serving on {}: refusing to replace a live control socket",
                    path.display()
                ),
            ));
        }
        // SAFETY: `parent` owns a valid descriptor and `name` is a valid
        // NUL-terminated string; unlinkat removes the entry only.
        let removed = unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) };
        if removed != 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::NotFound {
                return Err(io::Error::new(
                    error.kind(),
                    format!(
                        "cannot replace the stale socket {}: {error}",
                        path.display()
                    ),
                ));
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "cannot install the control socket {}: the path keeps changing",
            path.display()
        ),
    ))
}

/// Exclusive advisory lock on the pinned socket directory, held only while
/// an installation is in progress and released on drop.
#[cfg(target_os = "linux")]
struct DirectoryLock<'a> {
    directory: &'a std::fs::File,
}

#[cfg(target_os = "linux")]
impl<'a> DirectoryLock<'a> {
    fn acquire(directory: &'a std::fs::File) -> io::Result<Self> {
        use std::os::unix::io::AsRawFd as _;
        loop {
            // SAFETY: the descriptor is valid for the borrow; flock only
            // reads it.
            let locked = unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX) };
            if locked == 0 {
                return Ok(Self { directory });
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for DirectoryLock<'_> {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd as _;
        // SAFETY: the descriptor is still valid; LOCK_UN only changes the
        // lock state of this open file description.
        unsafe { libc::flock(self.directory.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// Refuses a path that a client can never connect to: the kernel addresses
/// UNIX sockets through `sockaddr_un::sun_path`.
#[cfg(target_os = "linux")]
fn check_socket_path_length(path: &Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt as _;
    let limit = std::mem::size_of::<libc::sockaddr_un>()
        - std::mem::offset_of!(libc::sockaddr_un, sun_path)
        - 1;
    let length = path.as_os_str().as_bytes().len();
    if length > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "the control socket path {} is {length} bytes long; the kernel addresses at most {limit}",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// Whether a live server accepts connections on the entry `name` of the
/// pinned `parent` directory.
///
/// The entry is opened once (`O_PATH|O_NOFOLLOW`) and the connection is made
/// through `/proc/self/fd/<fd>`, which addresses exactly that inode: probing
/// by path again would let the directory owner redirect the probe while the
/// entry itself is live (measured: a swapped parent made a live socket look
/// dead). Only a symlink - which is not a server - is probed through the path,
/// keeping the historical answer for a link to a live socket. A stale socket
/// file (its process is gone) and a non-socket entry answer `ECONNREFUSED`
/// (measured: dead socket, regular file, FIFO and directory); a live listener
/// accepts. The probe is non-blocking with a short poll, and only a
/// proven-dead entry returns `false`: everything ambiguous counts as live, so
/// nothing is ever removed on a guess.
#[cfg(target_os = "linux")]
fn socket_is_live(parent: &std::fs::File, name: &CString, path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::io::AsRawFd as _;
    let entry = match openat(parent, name, libc::O_PATH | libc::O_NOFOLLOW) {
        Ok(entry) => entry,
        Err(error) => return error.kind() != io::ErrorKind::NotFound,
    };
    let Ok(metadata) = entry.metadata() else {
        return true;
    };
    let pinned;
    // A symlink is not a server and the pinned descriptor cannot follow it:
    // probe its target through the path as before, so a link to a live server
    // still counts as live. Removing the link never removes its target.
    let bytes = if metadata.file_type().is_symlink() {
        path.as_os_str().as_bytes()
    } else {
        pinned = PathBuf::from(format!("/proc/self/fd/{}", entry.as_raw_fd()));
        pinned.as_os_str().as_bytes()
    };
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    // A path that does not fit `sun_path` cannot have been bound.
    if bytes.len() >= address.sun_path.len() {
        return false;
    }
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
        *slot = *byte as libc::c_char;
    }
    // SAFETY: plain socket creation; the descriptor is owned and closed below.
    let descriptor = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if descriptor < 0 {
        return true;
    }
    let length =
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t;
    // SAFETY: `address` is an initialized `sockaddr_un` with a NUL-terminated
    // path and `length` covers it.
    let connected = unsafe {
        libc::connect(
            descriptor,
            &address as *const _ as *const libc::sockaddr,
            length,
        )
    };
    let error = io::Error::last_os_error();
    let live = if connected == 0 {
        true
    } else {
        match error.raw_os_error() {
            Some(libc::ECONNREFUSED) | Some(libc::ENOENT) => false,
            Some(libc::EINPROGRESS) | Some(libc::EAGAIN) => {
                let mut poll = libc::pollfd {
                    fd: descriptor,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                // SAFETY: one initialized pollfd; poll only writes revents.
                let ready = unsafe { libc::poll(&mut poll, 1, 100) };
                let mut socket_error: libc::c_int = 0;
                let mut size = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                // SAFETY: the descriptor is valid and the buffer has the size
                // passed to getsockopt.
                let fetched = unsafe {
                    libc::getsockopt(
                        descriptor,
                        libc::SOL_SOCKET,
                        libc::SO_ERROR,
                        &mut socket_error as *mut _ as *mut libc::c_void,
                        &mut size,
                    )
                };
                // A full backlog stalls the connect: only a fetched
                // connection-refused counts as dead.
                !(ready > 0 && fetched == 0 && socket_error == libc::ECONNREFUSED)
            }
            _ => true,
        }
    };
    // SAFETY: the descriptor is ours and is not used afterwards.
    unsafe { libc::close(descriptor) };
    live
}

/// `/proc/self/fd/<directory>/<name>`: a path that resolves to the pinned
/// directory, used where the kernel has no `*at` variant (`bind`).
#[cfg(target_os = "linux")]
fn proc_path(directory: &std::fs::File, name: &CString) -> PathBuf {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::io::AsRawFd as _;
    PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()))
        .join(std::ffi::OsStr::from_bytes(name.to_bytes()))
}

/// Opens the directory that holds the socket, creating missing components,
/// and returns it with the final file name.
///
/// The directory must belong to the invoking user: the socket is handed to
/// that user, and the directory is fully under their control anyway (the
/// normal case is `$XDG_RUNTIME_DIR`). Anything the root helper did in a
/// directory they can redirect - create, replace, remove - would cross the
/// privilege boundary, because the path can resolve anywhere through a
/// symlink they own (measured: `/etc` as the target deletes and replaces
/// arbitrary root files).
#[cfg(target_os = "linux")]
fn open_control_parent(path: &Path) -> io::Result<(std::fs::File, CString)> {
    let name = final_name(path)?;
    let parent = parent_of(path);
    let expected = invoking_uid();
    let directory = match open_directory(parent) {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            create_missing_directories(parent, expected)?
        }
        Err(error) => return Err(error),
    };
    check_directory_owner(&directory, expected, parent)?;
    Ok((directory, name))
}

/// UID the control socket belongs to: the user that invoked `sudo`, or the
/// effective user.
#[cfg(target_os = "linux")]
fn invoking_uid() -> libc::uid_t {
    std::env::var("SUDO_UID")
        .ok()
        .and_then(|value| value.parse::<libc::uid_t>().ok())
        .unwrap_or_else(|| unsafe { libc::geteuid() })
}

/// The final component of `path` as a C string.
#[cfg(target_os = "linux")]
fn final_name(path: &Path) -> io::Result<CString> {
    use std::os::unix::ffi::OsStrExt as _;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the path has no file name"))?;
    CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in the file name"))
}

/// The parent directory of `path` (`.` for a bare name).
#[cfg(target_os = "linux")]
fn parent_of(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Opens a directory by path (symlinks are followed: a runtime directory
/// below a symlink is legitimate).
#[cfg(target_os = "linux")]
fn open_directory(path: &Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(path)
}

/// Refuses a directory that does not belong to `expected`.
#[cfg(target_os = "linux")]
fn check_directory_owner(
    directory: &std::fs::File,
    expected: libc::uid_t,
    path: &Path,
) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = directory.metadata()?;
    if metadata.uid() == expected {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "refusing to use {}: the directory is owned by uid {} but the control socket belongs to uid {expected}",
            path.display(),
            metadata.uid()
        ),
    ))
}

/// Creates the missing components of `parent` below its deepest existing
/// ancestor, which must belong to `expected`.
///
/// Every component is created with `mkdirat`/`openat` relative to the pinned
/// ancestor, with `O_NOFOLLOW`: a symlink raced in cannot redirect the
/// creation. New directories are handed to `expected` so the next start passes
/// the ownership check again.
#[cfg(target_os = "linux")]
fn create_missing_directories(parent: &Path, expected: libc::uid_t) -> io::Result<std::fs::File> {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::io::AsRawFd as _;
    use std::path::Component;
    let mut base = None;
    for ancestor in parent.ancestors() {
        let candidate = if ancestor.as_os_str().is_empty() {
            Path::new(".")
        } else {
            ancestor
        };
        match open_directory(candidate) {
            Ok(directory) => {
                base = Some((ancestor.to_owned(), directory));
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    let Some((base, mut directory)) = base else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no existing ancestor of {}", parent.display()),
        ));
    };
    check_directory_owner(&directory, expected, &base)?;
    let rest = parent.strip_prefix(&base).unwrap_or(parent);
    for component in rest.components() {
        let part = match component {
            Component::Normal(part) => part,
            Component::CurDir => continue,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "the control socket path {} must not contain \"..\"",
                        parent.display()
                    ),
                ));
            }
        };
        let part = CString::new(part.as_bytes()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "NUL in the directory name")
        })?;
        // SAFETY: `directory` owns a valid descriptor and `part` is a valid
        // NUL-terminated string; mkdirat only reads them.
        let created = unsafe { libc::mkdirat(directory.as_raw_fd(), part.as_ptr(), 0o700) };
        if created != 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error);
            }
        }
        let next = openat(&directory, &part, libc::O_DIRECTORY | libc::O_NOFOLLOW)?;
        let empty = c"";
        // SAFETY: `next` owns a valid descriptor and `empty` is a valid
        // NUL-terminated string; fchownat with AT_EMPTY_PATH changes the
        // metadata of that descriptor's inode only.
        let chowned = unsafe {
            libc::fchownat(
                next.as_raw_fd(),
                empty.as_ptr(),
                expected,
                libc::gid_t::MAX,
                libc::AT_EMPTY_PATH,
            )
        };
        if chowned != 0 {
            return Err(io::Error::last_os_error());
        }
        directory = next;
    }
    Ok(directory)
}

/// `openat` with `O_CLOEXEC` added; the returned file owns the descriptor.
#[cfg(target_os = "linux")]
fn openat(
    directory: &std::fs::File,
    name: &CString,
    flags: libc::c_int,
) -> io::Result<std::fs::File> {
    use std::os::unix::io::{AsRawFd as _, FromRawFd as _};
    // SAFETY: `directory` owns a valid descriptor and `name` is a valid
    // NUL-terminated string for the whole call; openat retains neither.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by `openat` and has no other owner.
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

/// Serves requests on an already bound socket until `shutdown` fires.
///
/// The socket file is removed on drop, and only while it is still ours.
///
/// # Errors
///
/// I/O errors from the accept loop are logged and retried; the error is
/// returned only by [`bind`].
pub async fn serve_on(
    bound: BoundSocket,
    handler: Handler,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    log::info!("per-app control socket {}", bound.path.display());
    let mut connections: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = bound.listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let handler = Arc::clone(&handler);
                        // Connections are aborted on shutdown: a handler holds
                        // the tunnel state, and a stuck client must not keep
                        // the cgroup and nftables rules alive.
                        connections.spawn(async move {
                            if let Err(error) = handle(stream, handler).await {
                                log::debug!("control connection: {error}");
                            }
                        });
                    }
                    Err(error) => log::warn!("control socket accept: {error}"),
                }
            }
            // A JoinSet keeps finished tasks (and their outputs) until
            // `join_next` reaps them: without this branch a long-lived daemon
            // grows by one entry per control request forever.
            joined = connections.join_next(), if !connections.is_empty() => {
                if let Some(Err(error)) = joined {
                    log::debug!("control connection task: {error}");
                }
            }
        }
    }
    connections.abort_all();
    while connections.join_next().await.is_some() {}
    // `bound` is dropped here: the socket file goes only while it is ours.
    Ok(())
}

async fn handle(stream: UnixStream, handler: Handler) -> io::Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    let mut line = String::new();
    loop {
        line.clear();
        // The read itself is bounded: `read_line` would grow the string
        // until a newline arrives, so a client that never sends one could
        // make the daemon allocate without limit (the length check below
        // only saw a finished line). One byte past the limit is enough to
        // notice an oversized line.
        let read = {
            let mut limited = (&mut reader).take((MAX_LINE + 1) as u64);
            limited.read_line(&mut line).await?
        };
        if read == 0 {
            return Ok(());
        }
        if line.len() > MAX_LINE {
            let response = ControlResponse::Err("request line is too long".to_owned());
            writer.write_all(response.to_json().as_bytes()).await?;
            writer.write_all(b"\n").await?;
            writer.flush().await?;
            // The rest of the oversized line is still on the wire: parsing
            // its tail as a new request could execute an injected command.
            return Ok(());
        }
        if line.trim().is_empty() {
            continue;
        }
        let response = match ControlRequest::parse(&line) {
            Ok(request) => match handler(request) {
                Ok(status) => ControlResponse::Ok(status),
                Err(error) => ControlResponse::Err(error),
            },
            Err(error) => ControlResponse::Err(error.to_string()),
        };
        writer.write_all(response.to_json().as_bytes()).await?;
        writer.write_all(b"\n").await?;
        writer.flush().await?;
    }
}

/// Sends one request to a running TUN process.
///
/// # Errors
///
/// [`ControlError::Unavailable`] when no socket exists (the tunnel is not
/// running with per-app split), [`ControlError::Protocol`] for a bad answer and
/// [`ControlError::Rejected`] when the tunnel refuses the command.
pub async fn request(path: &Path, request: &ControlRequest) -> Result<ControlStatus, ControlError> {
    let stream = UnixStream::connect(path)
        .await
        .map_err(|error| ControlError::Unavailable {
            path: path.display().to_string(),
            source: error,
        })?;
    let (reader, mut writer) = stream.into_split();
    let payload = format!("{}\n", request.to_json());
    writer
        .write_all(payload.as_bytes())
        .await
        .map_err(|error| ControlError::Unavailable {
            path: path.display().to_string(),
            source: error,
        })?;
    writer
        .flush()
        .await
        .map_err(|error| ControlError::Unavailable {
            path: path.display().to_string(),
            source: error,
        })?;
    let mut reader = BufReader::new(reader);
    let mut line = String::new();
    tokio::time::timeout(REQUEST_TIMEOUT, reader.read_line(&mut line))
        .await
        .map_err(|_| ControlError::Protocol("no response from the tunnel".to_owned()))?
        .map_err(|error| ControlError::Protocol(error.to_string()))?;
    if line.trim().is_empty() {
        return Err(ControlError::Protocol(
            "the tunnel closed the connection without a response".to_owned(),
        ));
    }
    match ControlResponse::parse(&line)? {
        ControlResponse::Ok(status) => Ok(status),
        ControlResponse::Err(error) => Err(ControlError::Rejected(error)),
    }
}

/// Hands the socket to the user that invoked `sudo`, if any.
#[cfg(not(target_os = "linux"))]
fn set_socket_owner(path: &Path) {
    set_socket_owner_as(path, socket_owner());
}

/// `SUDO_UID`/`SUDO_GID` of the invoking user, when both are valid.
fn socket_owner() -> Option<(libc::uid_t, libc::gid_t)> {
    let uid = std::env::var("SUDO_UID")
        .ok()
        .and_then(|value| value.parse().ok());
    let gid = std::env::var("SUDO_GID")
        .ok()
        .and_then(|value| value.parse().ok());
    match (uid, gid) {
        (Some(uid), Some(gid)) => Some((uid, gid)),
        _ => None,
    }
}

/// Applies mode `0600` and, when `owner` is given, the owner to the socket at
/// `path` - through a pinned descriptor, never through the path again.
///
/// The socket lives in a directory owned by the invoking user, so after
/// `bind` they can replace the path with a symlink to any file: a path-based
/// `chmod`/`chown` follows it and rewrites that file (a root file becomes
/// theirs - a privilege escalation). The path is opened once without
/// following a symlink; the descriptor must show a single-link socket of this
/// process; mode and owner are then changed on exactly that inode.
///
/// Note that the listening descriptor itself is not usable for this: it
/// addresses the sockfs inode, not the filesystem socket node (measured: the
/// two have different `(dev, ino)` and `fchmod`/`fchown` on the listener leave
/// the path untouched).
#[cfg(any(test, not(target_os = "linux")))]
fn set_socket_owner_as(path: &Path, owner: Option<(libc::uid_t, libc::gid_t)>) {
    let Ok(parent) = open_directory(parent_of(path)) else {
        return;
    };
    let Ok(name) = final_name(path) else {
        return;
    };
    set_socket_owner_in(&parent, &name, path, owner);
}

/// Outside Linux the descriptor primitives (`O_PATH`, `AT_EMPTY_PATH`) do not
/// exist: keep the historical path-based best effort.
#[cfg(all(unix, not(target_os = "linux")))]
fn set_socket_owner_as(path: &Path, owner: Option<(libc::uid_t, libc::gid_t)>) {
    use std::os::unix::fs::PermissionsExt as _;
    if let Err(error) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
        log::debug!("cannot chmod {}: {error}", path.display());
    }
    let Some((uid, gid)) = owner else {
        return;
    };
    use std::ffi::CString;
    let Ok(c_path) = CString::new(path.as_os_str().as_encoded_bytes()) else {
        return;
    };
    // SAFETY: `c_path` is a valid NUL-terminated string for the whole call;
    // `chown` only reads it and does not retain the pointer.
    let result = unsafe { libc::chown(c_path.as_ptr(), uid, gid) };
    if result != 0 {
        log::debug!(
            "cannot chown {}: {}",
            path.display(),
            io::Error::last_os_error()
        );
    }
}

/// Applies mode `0600` and, when `owner` is given, the owner to the socket
/// `name` inside the pinned `parent` directory.
///
/// The socket lives in a directory owned by the invoking user, so after
/// `bind` they can replace the path with a symlink to any file: a path-based
/// `chmod`/`chown` follows it and rewrites that file (a root file becomes
/// theirs - a privilege escalation). The name is opened once in the pinned
/// directory without following a symlink; the descriptor must show a
/// single-link socket of this process; mode and owner are then changed on
/// exactly that inode.
///
/// Note that the listening descriptor itself is not usable for this: it
/// addresses the sockfs inode, not the filesystem socket node (measured: the
/// two have different `(dev, ino)` and `fchmod`/`fchown` on the listener leave
/// the path untouched).
///
/// Returns the identity of the socket when it was verified as ours.
#[cfg(target_os = "linux")]
fn set_socket_owner_in(
    parent: &std::fs::File,
    name: &CString,
    path: &Path,
    owner: Option<(libc::uid_t, libc::gid_t)>,
) -> Option<SocketNode> {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
    use std::os::unix::io::AsRawFd as _;
    let file = match openat(parent, name, libc::O_PATH | libc::O_NOFOLLOW) {
        Ok(file) => file,
        Err(error) => {
            log::debug!("cannot open control socket {}: {error}", path.display());
            return None;
        }
    };
    let Ok(metadata) = file.metadata() else {
        return None;
    };
    // A symlink never gets here (`O_NOFOLLOW`); a regular file, FIFO or
    // directory at the path is a swapped path, not our socket; a hard link to
    // another socket would have `nlink > 1`; a socket that is not ours could
    // only be there if someone else created it.
    let effective = unsafe { libc::geteuid() };
    if !metadata.file_type().is_socket() || metadata.nlink() != 1 || metadata.uid() != effective {
        log::debug!(
            "refusing to hand over {}: not a single-link socket of this process",
            path.display()
        );
        return None;
    }
    let node = SocketNode {
        dev: metadata.dev(),
        ino: metadata.ino(),
    };
    // `fchmod` on an `O_PATH` descriptor fails, and the descriptor is pinned
    // to this inode: the mode goes through its `/proc/self/fd` magic link,
    // which resolves to the inode and never to the path again.
    let pinned = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
    if let Err(error) = std::fs::set_permissions(&pinned, std::fs::Permissions::from_mode(0o600)) {
        log::debug!("cannot chmod {}: {error}", path.display());
    }
    let Some((uid, gid)) = owner else {
        return Some(node);
    };
    let empty = c"";
    // SAFETY: `file` owns a valid descriptor for the whole call; `fchownat`
    // with `AT_EMPTY_PATH` operates on that descriptor's inode and retains
    // neither the descriptor nor the string.
    let result = unsafe {
        libc::fchownat(
            file.as_raw_fd(),
            empty.as_ptr(),
            uid,
            gid,
            libc::AT_EMPTY_PATH,
        )
    };
    if result != 0 {
        log::debug!(
            "cannot chown {}: {}",
            path.display(),
            io::Error::last_os_error()
        );
    }
    Some(node)
}

/// Removes the socket file at `path` when it is still the node `node`.
///
/// [`BoundSocket`] already does this on drop; the TUN shutdown calls it
/// explicitly after aborting the serving task.
pub fn remove_if_ours(path: &Path, node: Option<SocketNode>) {
    #[cfg(target_os = "linux")]
    {
        let Ok(parent) = open_directory(parent_of(path)) else {
            return;
        };
        let Ok(name) = final_name(path) else {
            return;
        };
        remove_socket_if_ours(&parent, &name, node, path);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = node;
        if let Err(error) = std::fs::remove_file(path)
            && error.kind() != io::ErrorKind::NotFound
        {
            log::warn!("cannot remove {}: {error}", path.display());
        }
    }
}

/// Removes the directory entry `name` only while it still addresses `node`.
#[cfg(target_os = "linux")]
fn remove_socket_if_ours(
    parent: &std::fs::File,
    name: &CString,
    node: Option<SocketNode>,
    path: &Path,
) {
    use std::os::unix::fs::MetadataExt as _;
    use std::os::unix::io::AsRawFd as _;
    let Some(node) = node else {
        return;
    };
    let Ok(file) = openat(parent, name, libc::O_PATH | libc::O_NOFOLLOW) else {
        return;
    };
    let Ok(metadata) = file.metadata() else {
        return;
    };
    if (metadata.dev(), metadata.ino()) != (node.dev, node.ino) {
        log::debug!(
            "keeping {}: the path no longer addresses this control socket",
            path.display()
        );
        return;
    }
    // SAFETY: `parent` owns a valid descriptor and `name` a valid
    // NUL-terminated string; `unlinkat` removes the entry and never follows it.
    let removed = unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) };
    if removed != 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::NotFound {
            log::warn!("cannot remove {}: {error}", path.display());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "svwin-desktop-control-{}-{name}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        dir
    }

    fn temp_socket(name: &str) -> PathBuf {
        temp_dir(name).join(SOCKET_FILE)
    }

    /// A unique name for files created outside the per-test directory.
    fn unique_name(prefix: &str) -> String {
        format!(
            "svwin-desktop-control-{}-{prefix}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        )
    }

    /// An existing directory we can write to but do not own: the privilege
    /// boundary the ownership check must defend (the real socket lives in a
    /// directory of the invoking user, so a path redirected out of it reaches
    /// a directory like this one - in the real attack `/etc`).
    #[cfg(target_os = "linux")]
    fn a_foreign_directory() -> Option<PathBuf> {
        use std::os::unix::fs::MetadataExt as _;
        let uid = unsafe { libc::geteuid() };
        [std::env::temp_dir(), PathBuf::from("/tmp")]
            .into_iter()
            .find(|dir| {
                std::fs::metadata(dir)
                    .map(|metadata| metadata.is_dir() && metadata.uid() != uid)
                    .unwrap_or(false)
            })
    }

    /// T516 №2: shutdown removes the socket file only while the path still
    /// addresses the socket this server created. The directory owner can put
    /// another live socket (a second instance) in its place at any time.
    #[tokio::test]
    async fn shutdown_keeps_a_socket_that_was_swapped_in() {
        let path = temp_socket("cleanup-swap");
        let parent = path.parent().expect("parent").to_owned();
        let handler: Handler = Arc::new(|_| Ok(empty_status()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn({
            let path = path.clone();
            async move { serve(&path, handler, shutdown_rx).await }
        });
        wait_for_socket(&path).await;
        // The owner renames our socket away and binds another live one.
        std::fs::rename(&path, parent.join("moved.sock")).expect("move ours away");
        let other = std::os::unix::net::UnixListener::bind(&path).expect("other socket");
        shutdown_tx.send(true).expect("shutdown");
        server.await.expect("join").expect("serve");
        let kept = path.exists();
        drop(other);
        let _ = std::fs::remove_dir_all(&parent);
        assert!(kept, "shutdown removed a socket it did not own");
    }

    /// T516 №2: a second instance must not steal the live control socket of
    /// the first one; it gets an address-in-use error instead.
    #[tokio::test]
    async fn a_live_socket_is_not_replaced() {
        let path = temp_socket("live-refuse");
        let parent = path.parent().expect("parent").to_owned();
        let handler: Handler = Arc::new(|_| Ok(empty_status()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn({
            let path = path.clone();
            async move { serve(&path, handler, shutdown_rx).await }
        });
        wait_for_socket(&path).await;
        let error = bind(&path).expect_err("a live socket must not be replaced");
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse, "{error}");
        // The first instance kept its socket and still answers.
        request(&path, &ControlRequest::Status)
            .await
            .expect("the first instance still serves");
        shutdown_tx.send(true).expect("shutdown");
        server.await.expect("join").expect("serve");
        let _ = std::fs::remove_dir_all(&parent);
    }

    /// The directory holding the control socket must belong to the invoking
    /// user: a symlink redirects the path into a directory they do not own,
    /// and the root helper must neither create, replace nor remove anything
    /// there.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_symlinked_parent_into_a_foreign_directory_is_refused() {
        use std::os::unix::fs::symlink;
        let Some(foreign) = a_foreign_directory() else {
            return;
        };
        let path = temp_socket("parent-link");
        let parent = path.parent().expect("parent").to_owned();
        let victim = foreign.join(unique_name("victim"));
        if std::fs::write(&victim, "do not remove").is_err() {
            let _ = std::fs::remove_dir_all(&parent);
            return;
        }
        let redirect = parent.join("redirect");
        symlink(&foreign, &redirect).expect("redirect");
        let target = redirect.join(victim.file_name().expect("name"));
        let result = bind(&target);
        let victim_kept = victim.exists();
        let _ = std::fs::remove_file(&target);
        let _ = std::fs::remove_dir_all(&parent);
        assert!(
            result.is_err(),
            "bind used a directory the invoking user does not own"
        );
        assert!(
            victim_kept,
            "the stale-socket replacement followed the symlink into a foreign directory"
        );
    }

    /// The documented behavior is kept: a stale socket file (its process is
    /// gone) is replaced.
    #[tokio::test]
    async fn a_stale_socket_is_still_replaced() {
        let path = temp_socket("stale");
        let parent = path.parent().expect("parent").to_owned();
        let stale = std::os::unix::net::UnixListener::bind(&path).expect("stale bind");
        drop(stale); // the file stays, the server is gone
        let handler: Handler = Arc::new(|_| Ok(empty_status()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn({
            let path = path.clone();
            async move { serve(&path, handler, shutdown_rx).await }
        });
        wait_for_answer(&path).await;
        shutdown_tx.send(true).expect("shutdown");
        server.await.expect("join").expect("serve");
        let _ = std::fs::remove_dir_all(&parent);
    }

    /// A missing directory chain is still created.
    #[tokio::test]
    async fn a_missing_directory_chain_is_created() {
        let directory = temp_dir("chain");
        let path = directory.join("a").join("b").join(SOCKET_FILE);
        let handler: Handler = Arc::new(|_| Ok(empty_status()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn({
            let path = path.clone();
            async move { serve(&path, handler, shutdown_rx).await }
        });
        wait_for_answer(&path).await;
        shutdown_tx.send(true).expect("shutdown");
        server.await.expect("join").expect("serve");
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// A non-socket entry (a regular file left by a crash) is still replaced,
    /// as documented.
    #[tokio::test]
    async fn a_regular_file_at_the_path_is_still_replaced() {
        let path = temp_socket("regular");
        let parent = path.parent().expect("parent").to_owned();
        std::fs::write(&path, "stale").expect("stale file");
        let handler: Handler = Arc::new(|_| Ok(empty_status()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn({
            let path = path.clone();
            async move { serve(&path, handler, shutdown_rx).await }
        });
        wait_for_answer(&path).await;
        shutdown_tx.send(true).expect("shutdown");
        server.await.expect("join").expect("serve");
        let _ = std::fs::remove_dir_all(&parent);
    }

    /// Shutdown works on the directory pinned at bind time, not on the path
    /// again: after the owner swaps the directory for a symlink, cleanup must
    /// not unlink a file reached through it.
    #[tokio::test]
    async fn shutdown_never_follows_a_swapped_parent() {
        let directory = temp_dir("pin");
        // Short enough for the 108-byte unix socket address limit.
        let name = format!(
            "s{}.sock",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        );
        let path = directory.join(&name);
        let hidden = directory.with_extension("hidden");
        let foreign = std::env::temp_dir();
        let victim = foreign.join(&name);
        let handler: Handler = Arc::new(|_| Ok(empty_status()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn({
            let path = path.clone();
            async move { serve(&path, handler, shutdown_rx).await }
        });
        wait_for_socket(&path).await;
        std::fs::rename(&directory, &hidden).expect("move the directory");
        std::os::unix::fs::symlink(&foreign, &directory).expect("redirect");
        std::fs::write(&victim, "do not remove").expect("victim");
        shutdown_tx.send(true).expect("shutdown");
        server.await.expect("join").expect("serve");
        let victim_kept = victim.exists();
        let _ = std::fs::remove_file(&victim);
        let _ = std::fs::remove_file(&directory);
        let _ = std::fs::remove_dir_all(&hidden);
        assert!(
            victim_kept,
            "shutdown removed a file through a swapped parent directory"
        );
    }

    /// A group this process belongs to, other than its effective group.
    ///
    /// The ownership tests change the group of their own socket: a non-root
    /// process may only set a group it is a member of, and only a different
    /// group makes the change observable.
    #[cfg(target_os = "linux")]
    fn another_group() -> Option<libc::gid_t> {
        let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
        if count <= 0 {
            return None;
        }
        let mut groups = vec![0 as libc::gid_t; usize::try_from(count).ok()?];
        let count = unsafe { libc::getgroups(count, groups.as_mut_ptr()) };
        if count <= 0 {
            return None;
        }
        groups.truncate(usize::try_from(count).ok()?);
        let effective = unsafe { libc::getegid() };
        groups.into_iter().find(|group| *group != effective)
    }

    #[test]
    fn requests_round_trip_through_json() {
        for request in [
            ControlRequest::Status,
            ControlRequest::AddPid(4242),
            ControlRequest::RemovePid(7),
            ControlRequest::SetApps(vec!["firefox".to_owned(), "telegram".to_owned()]),
        ] {
            let parsed = ControlRequest::parse(&request.to_json()).expect("parse");
            assert_eq!(parsed, request);
        }
        assert_eq!(
            ControlRequest::parse(r#"{"cmd":"set_apps","apps":[" b ","a","a"]}"#).expect("apps"),
            ControlRequest::SetApps(vec!["a".to_owned(), "b".to_owned()])
        );
        for bad in [
            "not json",
            r#"{"cmd":"reboot"}"#,
            r#"{"cmd":"add_pid","pid":0}"#,
            r#"{"cmd":"add_pid","pid":-1}"#,
            r#"{"cmd":"set_apps","apps":"firefox"}"#,
            r#"{"pid":1}"#,
        ] {
            assert!(matches!(
                ControlRequest::parse(bad),
                Err(ControlError::Protocol(_))
            ));
        }
    }

    fn status_with_counters() -> ControlStatus {
        ControlStatus {
            running: true,
            tun: "tun0".to_owned(),
            cgroup: "/sys/fs/cgroup/svwin".to_owned(),
            apps: vec!["firefox".to_owned()],
            pids: vec![10, 11],
            rx_bytes: 1_500,
            tx_bytes: 9_000,
            connections: 3,
            total_connections: 42,
            uptime_ms: 65_000,
            server: Some("🇸🇪 Швеция-2".to_owned()),
            health: Some("healthy".to_owned()),
        }
    }

    #[test]
    fn responses_round_trip_through_json() {
        let status = status_with_counters();
        let parsed =
            ControlResponse::parse(&ControlResponse::Ok(status.clone()).to_json()).expect("ok");
        assert_eq!(parsed, ControlResponse::Ok(status));
        let parsed = ControlResponse::parse(&ControlResponse::Err("nope".to_owned()).to_json())
            .expect("err");
        assert_eq!(parsed, ControlResponse::Err("nope".to_owned()));
        assert!(matches!(
            ControlResponse::parse("{}"),
            Ok(ControlResponse::Err(_))
        ));
        assert!(matches!(
            ControlResponse::parse("garbage"),
            Err(ControlError::Protocol(_))
        ));
    }

    #[test]
    fn old_status_without_traffic_fields_still_parses() {
        // A daemon from before the counters existed must not break the GUI.
        let old = serde_json::json!({
            "running": true,
            "tun": "tun0",
            "cgroup": "",
            "apps": [],
            "pids": [],
        });
        let status = ControlStatus::from_json(&old).expect("old status");
        assert_eq!((status.rx_bytes, status.tx_bytes), (0, 0));
        assert_eq!((status.connections, status.total_connections), (0, 0));
        assert_eq!(status.uptime_ms, 0);
        assert_eq!(status.server, None);
        assert_eq!(status.health, None);
    }

    #[test]
    fn status_json_carries_the_live_counters() {
        let json = status_with_counters().to_json();
        assert_eq!(json["rx_bytes"], 1_500);
        assert_eq!(json["tx_bytes"], 9_000);
        assert_eq!(json["connections"], 3);
        assert_eq!(json["total_connections"], 42);
        assert_eq!(json["uptime_ms"], 65_000);
        assert_eq!(json["server"], "🇸🇪 Швеция-2");
        assert_eq!(json["health"], "healthy");
        let parsed = ControlStatus::from_json(&json).expect("round trip");
        assert_eq!(parsed, status_with_counters());
    }

    #[tokio::test]
    async fn socket_serves_commands_and_is_removed_on_shutdown() {
        let path = temp_socket("serve");
        let state = Arc::new(Mutex::new(ControlStatus {
            running: true,
            tun: "tun9".to_owned(),
            cgroup: "/sys/fs/cgroup/svwin".to_owned(),
            apps: Vec::new(),
            pids: Vec::new(),
            rx_bytes: 0,
            tx_bytes: 0,
            connections: 0,
            total_connections: 0,
            uptime_ms: 0,
            server: None,
            health: None,
        }));
        let handler_state = Arc::clone(&state);
        let handler: Handler = Arc::new(move |request| {
            let mut status = handler_state.lock().map_err(|error| error.to_string())?;
            match request {
                ControlRequest::Status => {}
                ControlRequest::AddPid(pid) => {
                    if pid == 999 {
                        return Err("no such process".to_owned());
                    }
                    status.pids.push(pid);
                }
                ControlRequest::RemovePid(pid) => status.pids.retain(|known| *known != pid),
                ControlRequest::SetApps(apps) => status.apps = apps,
            }
            Ok(status.clone())
        });
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn({
            let path = path.clone();
            async move { serve(&path, handler, shutdown_rx).await }
        });
        for _ in 0..50 {
            if path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let status = request(&path, &ControlRequest::AddPid(10))
            .await
            .expect("add");
        assert_eq!(status.pids, vec![10]);
        let status = request(&path, &ControlRequest::SetApps(vec!["firefox".to_owned()]))
            .await
            .expect("apps");
        assert_eq!(status.apps, vec!["firefox"]);
        let status = request(&path, &ControlRequest::RemovePid(10))
            .await
            .expect("remove");
        assert!(status.pids.is_empty());
        let error = request(&path, &ControlRequest::AddPid(999))
            .await
            .expect_err("rejected");
        assert!(matches!(error, ControlError::Rejected(_)));
        let _ = shutdown_tx.send(true);
        server.await.expect("join").expect("serve");
        assert!(!path.exists(), "socket file must be removed on shutdown");
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    /// A status answer without counters.
    fn empty_status() -> ControlStatus {
        ControlStatus {
            running: true,
            tun: "tun9".to_owned(),
            cgroup: String::new(),
            apps: Vec::new(),
            pids: Vec::new(),
            rx_bytes: 0,
            tx_bytes: 0,
            connections: 0,
            total_connections: 0,
            uptime_ms: 0,
            server: None,
            health: None,
        }
    }

    /// Waits until the server on `path` answers (a stale socket file may make
    /// the path exist before the server replaced it).
    async fn wait_for_answer(path: &Path) {
        for _ in 0..100 {
            if request(path, &ControlRequest::Status).await.is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("control server never answered");
    }

    /// Waits for the socket file of a starting server.
    async fn wait_for_socket(path: &Path) {
        for _ in 0..100 {
            if path.exists() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("control socket never appeared");
    }

    /// 128 parallel clients are answered, and 128 idle connections do not
    /// keep the server from shutting down (their tasks are aborted).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_hundred_clients_are_served_and_idle_ones_do_not_block_shutdown() {
        let path = temp_socket("hundred");
        let handler: Handler = Arc::new(|_| Ok(empty_status()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn({
            let path = path.clone();
            async move { serve(&path, handler, shutdown_rx).await }
        });
        wait_for_socket(&path).await;

        let mut clients = JoinSet::new();
        for _ in 0..128 {
            let path = path.clone();
            clients.spawn(async move {
                let stream = UnixStream::connect(&path).await.expect("connect");
                let (reader, mut writer) = stream.into_split();
                writer
                    .write_all(b"{\"cmd\":\"status\"}\n{\"cmd\":\"status\"}\n")
                    .await
                    .expect("write");
                let mut reader = BufReader::new(reader);
                for _ in 0..2 {
                    let mut line = String::new();
                    reader.read_line(&mut line).await.expect("read");
                    assert!(line.contains("\"ok\":true"), "{line}");
                }
            });
        }
        while let Some(client) = clients.join_next().await {
            client.expect("client");
        }

        // Clients that connect and never send anything hold a server task.
        let mut idle = Vec::new();
        for _ in 0..128 {
            idle.push(UnixStream::connect(&path).await.expect("idle connect"));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        shutdown_tx.send(true).expect("shutdown");
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("shutdown must abort idle connections")
            .expect("join")
            .expect("serve");
        drop(idle);
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[tokio::test]
    async fn missing_socket_gives_a_clear_error() {
        let path = temp_socket("missing");
        let error = request(&path, &ControlRequest::Status)
            .await
            .expect_err("no socket");
        assert!(matches!(error, ControlError::Unavailable { .. }));
        assert!(error.to_string().contains("not available"), "{error}");
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    /// A line without a newline must not be buffered without bound: the
    /// daemon answers (and closes) as soon as the limit is crossed, instead
    /// of waiting for the terminator and growing the string.
    #[tokio::test]
    async fn an_oversized_request_line_is_answered_before_its_newline() {
        let path = temp_socket("oversize");
        let handler: Handler = Arc::new(|_| Err("unexpected request".to_owned()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn({
            let path = path.clone();
            async move { serve(&path, handler, shutdown_rx).await }
        });
        for _ in 0..50 {
            if path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut stream = UnixStream::connect(&path).await.expect("connect");
        stream
            .write_all(&vec![b'x'; MAX_LINE + 1])
            .await
            .expect("write the oversized prefix");
        // The oracle: an answer arrives although no newline was ever sent.
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
            .await
            .expect("answered before the newline")
            .expect("read");
        assert!(line.contains("too long"), "{line}");
        // And the connection is closed: the tail of the line is never parsed
        // as a fresh request.
        let mut tail = String::new();
        assert_eq!(reader.read_line(&mut tail).await.expect("eof"), 0);
        let _ = shutdown_tx.send(true);
        server.await.expect("join").expect("serve");
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    /// The ordinary contract: the socket itself is `0600` and owned by the
    /// invoking user.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_socket_is_chmodded_and_handed_to_the_invoking_user() {
        use std::os::unix::fs::MetadataExt as _;
        let Some(group) = another_group() else {
            return;
        };
        let path = temp_socket("owner-regular");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
        let uid = unsafe { libc::geteuid() };
        set_socket_owner_as(&path, Some((uid, group)));
        let metadata = std::fs::metadata(&path).expect("metadata");
        drop(listener);
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
        assert_eq!(
            metadata.mode() & 0o777,
            0o600,
            "the socket mode was not restricted"
        );
        assert_eq!(
            metadata.gid(),
            group,
            "the socket was not handed to the invoking user"
        );
    }

    /// The counterexample of the path race: after `bind` the directory owner
    /// swaps the socket for a symlink to a file of theirs (in the real attack:
    /// a root file). A path-based `chmod`/`chown` follows the link and
    /// rewrites the target; the descriptor-based contract must leave it
    /// untouched.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_symlink_swapped_in_after_bind_is_never_chmodded_or_chowned() {
        use std::os::unix::fs::{MetadataExt as _, symlink};
        let Some(group) = another_group() else {
            return;
        };
        let path = temp_socket("owner-symlink");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
        let parent = path.parent().expect("parent");
        let victim = parent.join("victim");
        std::fs::write(&victim, "do not touch").expect("victim");
        std::fs::rename(&path, parent.join("moved.sock")).expect("move the socket away");
        symlink(&victim, &path).expect("symlink");
        let before = std::fs::metadata(&victim).expect("before");
        let uid = unsafe { libc::geteuid() };
        set_socket_owner_as(&path, Some((uid, group)));
        let after = std::fs::metadata(&victim).expect("after");
        drop(listener);
        let _ = std::fs::remove_dir_all(parent);
        assert_eq!(
            after.gid(),
            before.gid(),
            "chown followed the swapped symlink"
        );
        assert_eq!(
            after.mode(),
            before.mode(),
            "chmod followed the swapped symlink"
        );
    }

    /// The same swap with a hard link (any regular file): the descriptor check
    /// rejects a non-socket before any mode or owner change.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_regular_file_swapped_in_after_bind_is_never_chmodded_or_chowned() {
        use std::os::unix::fs::MetadataExt as _;
        let Some(group) = another_group() else {
            return;
        };
        let path = temp_socket("owner-regular-swap");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
        let parent = path.parent().expect("parent");
        let victim = parent.join("victim");
        std::fs::write(&victim, "do not touch").expect("victim");
        std::fs::rename(&path, parent.join("moved.sock")).expect("move the socket away");
        std::fs::hard_link(&victim, &path).expect("hard link");
        let before = std::fs::metadata(&victim).expect("before");
        let uid = unsafe { libc::geteuid() };
        set_socket_owner_as(&path, Some((uid, group)));
        let after = std::fs::metadata(&victim).expect("after");
        drop(listener);
        let _ = std::fs::remove_dir_all(parent);
        assert_eq!(
            after.gid(),
            before.gid(),
            "chown went through the hard link"
        );
        assert_eq!(
            after.mode(),
            before.mode(),
            "chmod went through the hard link"
        );
    }

    // ---- T615: independent verification of the T599 control-path fix ----

    /// T615: the liveness probe must address the entry in the pinned
    /// directory, not the path again. The directory owner can rename the
    /// directory away and put a symlink in its place at any time; a live
    /// server inside the pinned directory must still count as live, or the
    /// next `bind` unlinks it and steals the name.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_parent_swap_never_makes_a_live_socket_look_dead() {
        use std::os::unix::fs::symlink;
        let directory = temp_dir("pin-live");
        let path = directory.join(SOCKET_FILE);
        let parent = open_directory(&directory).expect("pin the directory");
        let name = final_name(&path).expect("name");
        let live = std::os::unix::net::UnixListener::bind(&path).expect("live server");
        let temporary = CString::new("temporary.tmp").expect("temp name");
        let _temporary =
            std::os::unix::net::UnixListener::bind(proc_path(&parent, &temporary)).expect("temp");
        // The owner moves the directory away and redirects the path.
        let hidden = directory.with_extension("hidden");
        std::fs::rename(&directory, &hidden).expect("move the directory");
        let foreign = std::env::temp_dir().join(unique_name("foreign"));
        std::fs::create_dir_all(&foreign).expect("foreign directory");
        symlink(&foreign, &directory).expect("redirect");
        let result = install_socket(&parent, &name, &temporary, &path);
        let live_kept = hidden.join(SOCKET_FILE).exists();
        drop(live);
        let _ = std::fs::remove_dir_all(&hidden);
        let _ = std::fs::remove_dir_all(&foreign);
        let _ = std::fs::remove_file(&directory);
        assert!(
            live_kept,
            "install removed a live socket from the pinned directory"
        );
        assert!(
            matches!(result, Err(ref error) if error.kind() == io::ErrorKind::AddrInUse),
            "install must refuse a live socket: {result:?}"
        );
    }

    /// T615: a final path longer than `sun_path` can never be connected to by
    /// a client, so `bind` must refuse it (the historical `UnixListener::bind`
    /// did); silently creating an unusable socket hides the failure.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_path_that_clients_cannot_address_is_refused() {
        let directory = temp_dir("too-long");
        let path = directory.join("x".repeat(120));
        let result = bind(&path);
        let _ = std::fs::remove_dir_all(&directory);
        let error = result.expect_err("a path longer than SUN_LEN cannot be connected to");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
    }

    /// T615 stress: eight tasks race to bind the same path over a stale
    /// entry. At most one may win (the measured defect was two winners),
    /// every loser must get `AddrInUse`, and a winner's socket must still be
    /// the one at the path afterwards.
    ///
    /// Under full-suite load a round can end with no winner at all: the
    /// liveness probe treats anything ambiguous (descriptor exhaustion,
    /// poll timeout) as live and refuses, by design. Such rounds are not a
    /// failure, but the run must produce at least one winner to prove
    /// anything.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_binds_leave_at_most_one_live_socket() {
        use std::os::unix::fs::MetadataExt as _;
        let mut rounds_with_a_winner = 0;
        for round in 0..50 {
            let path = temp_socket(&format!("race-{round}"));
            let parent = path.parent().expect("parent").to_owned();
            drop(std::os::unix::net::UnixListener::bind(&path).expect("stale"));
            let barrier = Arc::new(tokio::sync::Barrier::new(8));
            let mut racers = Vec::new();
            for _ in 0..8 {
                let path = path.clone();
                let barrier = Arc::clone(&barrier);
                racers.push(tokio::spawn(async move {
                    barrier.wait().await;
                    bind(&path)
                }));
            }
            let mut winners = Vec::new();
            for racer in racers {
                match racer.await.expect("racer") {
                    Ok(bound) => winners.push(bound),
                    Err(error) => assert_eq!(
                        error.kind(),
                        io::ErrorKind::AddrInUse,
                        "round {round}: a loser got {error}"
                    ),
                }
            }
            assert!(
                winners.len() <= 1,
                "round {round}: {} instances won the same path",
                winners.len()
            );
            if let Some(winner) = winners.first() {
                rounds_with_a_winner += 1;
                let node = winner.node().expect("the winner's identity");
                let at_path = std::fs::metadata(&path).expect("the socket at the path");
                assert_eq!(
                    (at_path.dev(), at_path.ino()),
                    (node.dev, node.ino),
                    "round {round}: the winner's socket was stolen from the path"
                );
            }
            drop(winners);
            assert!(!path.exists(), "round {round}: the socket was not removed");
            let _ = std::fs::remove_dir_all(&parent);
        }
        assert!(
            rounds_with_a_winner > 0,
            "no round produced a winner: the stress proved nothing"
        );
    }

    /// T615: a symlink at the path is not a server, but a link to a live
    /// socket keeps the historical conservative refusal.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_symlink_to_a_live_socket_is_not_replaced() {
        use std::os::unix::fs::symlink;
        let directory = temp_dir("symlink-live");
        let path = directory.join(SOCKET_FILE);
        let real = directory.join("real.sock");
        let live = std::os::unix::net::UnixListener::bind(&real).expect("live server");
        symlink(&real, &path).expect("symlink");
        let result = bind(&path);
        let link_kept = std::fs::symlink_metadata(&path).is_ok();
        drop(live);
        let _ = std::fs::remove_dir_all(&directory);
        assert!(
            matches!(result, Err(ref error) if error.kind() == io::ErrorKind::AddrInUse),
            "a link to a live socket must be refused: {result:?}"
        );
        assert!(link_kept, "the symlink was removed");
    }

    /// T615: an old instance shutting down must not remove the socket of the
    /// instance that replaced it - the replacement is a real second server,
    /// not a bare file, and it must keep answering.
    #[tokio::test]
    async fn shutting_down_the_old_instance_keeps_the_new_one_serving() {
        let path = temp_socket("two-instances");
        let parent = path.parent().expect("parent").to_owned();
        let handler: Handler = Arc::new(|_| Ok(empty_status()));
        let first = bind(&path).expect("first instance");
        let (first_shutdown, first_rx) = watch::channel(false);
        let first_server = tokio::spawn(serve_on(first, Arc::clone(&handler), first_rx));
        wait_for_answer(&path).await;
        // The directory owner moves the first socket away: the path is free.
        std::fs::rename(&path, parent.join("old.sock")).expect("move the old socket");
        let second = bind(&path).expect("second instance");
        let (second_shutdown, second_rx) = watch::channel(false);
        let second_server = tokio::spawn(serve_on(second, handler, second_rx));
        wait_for_answer(&path).await;
        first_shutdown.send(true).expect("stop the first");
        first_server.await.expect("join").expect("serve");
        assert!(path.exists(), "the old shutdown removed the new socket");
        request(&path, &ControlRequest::Status)
            .await
            .expect("the second instance still serves");
        second_shutdown.send(true).expect("stop the second");
        second_server.await.expect("join").expect("serve");
        assert!(!path.exists(), "the last instance must remove its socket");
        let _ = std::fs::remove_dir_all(&parent);
    }
}
