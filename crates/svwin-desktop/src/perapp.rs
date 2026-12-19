//! Per-application split tunnel: application discovery, cgroup v2 and
//! nftables plumbing.
//!
//! The mode carries only the applications the user selected. The TUN process
//! creates `/sys/fs/cgroup/svwin/`, moves the selected PIDs into it and marks
//! their packets with nftables `meta cgroup`; policy routing then sends the
//! marked packets into the tunnel table while every other packet keeps the
//! normal main table.
//!
//! Everything that changes the system is a [`NetPlan`] of [`CommandSpec`]s:
//! the plan is pure data and unit-tested without root, while [`PerAppGuard`]
//! executes it and restores the machine on drop. [`detect`] reports honestly
//! when the mechanism is unavailable (no cgroup v2, no nftables, no root) so
//! the client refuses the mode instead of silently building a full tunnel.
//! Leftovers of a killed instance are removed by [`cleanup_plan`] before a new
//! plan is applied.
//!
//! DNS is not rewritten in this mode: the system resolver keeps answering for
//! every application, so the DNS traffic of selected applications is not
//! intercepted unless the application itself uses the tunnel resolver. Routes,
//! marks and cgroup membership are restored on a normal shutdown (`SIGTERM`);
//! a `SIGKILL` can leave the nftables table behind, which the next start
//! cleans up.
//!
//! [`list_apps`] is the GUI feed: it reads `/proc`, keeps processes that have a
//! `DISPLAY` or `WAYLAND_DISPLAY` in their environment (real desktop programs,
//! not daemons), resolves the executable and matches a `.desktop` entry for the
//! display name and icon.

use std::collections::BTreeSet;
use std::io::{self, Write};
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::process::Command;

use thiserror::Error;

use crate::tun::{CommandSpec, NetPlan, run_spec};

/// Root of the cgroup v2 hierarchy.
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";
/// cgroup the selected applications are moved into.
pub const CGROUP_NAME: &str = "svwin";
/// nftables table of the mode.
pub const NFT_TABLE: &str = "svwin";
/// nftables chain of the mode.
pub const NFT_CHAIN: &str = "output";
/// Firewall mark of the selected applications (the full tunnel uses 1).
pub const APP_MARK: u32 = 2;
/// Policy routing table of the selected applications.
pub const APP_TABLE: u32 = crate::tun::TUNNEL_TABLE;

/// One process of `/proc`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProcessEntry {
    /// Process id.
    pub pid: u32,
    /// `/proc/<pid>/comm` without the trailing newline.
    pub comm: String,
}

/// One desktop application shown in the picker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    /// Process id.
    pub pid: u32,
    /// Kernel command name (`/proc/<pid>/comm`).
    pub comm: String,
    /// Resolved `/proc/<pid>/exe`.
    pub exe: Option<PathBuf>,
    /// `.desktop` name when a matching entry was found, else `comm`.
    pub display_name: String,
    /// Icon file resolved from the `.desktop` entry, if any.
    pub icon: Option<PathBuf>,
    /// `.desktop` file the entry came from.
    pub desktop_file: Option<PathBuf>,
    /// Whether the process was selected by the caller.
    pub selected: bool,
}

/// Errors of the per-application mode.
#[derive(Debug, Error)]
pub enum PerAppError {
    /// cgroup v2, nftables or root is missing.
    #[error("per-app tunnel is not available: {0}")]
    Unsupported(String),
    /// A file could not be read or written.
    #[error("cannot access {path}: {source}")]
    Io {
        /// Path that failed.
        path: String,
        /// Underlying error.
        #[source]
        source: io::Error,
    },
    /// A system command failed.
    #[error("per-app tunnel command failed: {0}")]
    Command(String),
}

/// Detected environment of the per-application mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerAppEnv {
    /// cgroup v2 mount point.
    pub root: PathBuf,
    /// Directory of the client cgroup.
    pub dir: PathBuf,
    /// Whether `nft` exists.
    pub nft: bool,
    /// Whether the process is root.
    pub privileged: bool,
}

/// Detects cgroup v2 and nftables on this host.
///
/// # Errors
///
/// [`PerAppError::Unsupported`] with a human-readable reason when the mode
/// cannot work here.
pub fn detect() -> Result<PerAppEnv, PerAppError> {
    detect_with(Path::new(CGROUP_ROOT), nft_available(), is_root())
}

/// [`detect`] with explicit inputs (tests).
///
/// # Errors
///
/// [`PerAppError::Unsupported`] when a prerequisite is missing.
pub fn detect_with(root: &Path, nft: bool, privileged: bool) -> Result<PerAppEnv, PerAppError> {
    if !privileged {
        return Err(PerAppError::Unsupported(
            "root is required to create a cgroup and nftables rules".to_owned(),
        ));
    }
    if !root.join("cgroup.controllers").is_file() || !root.join("cgroup.procs").is_file() {
        return Err(PerAppError::Unsupported(format!(
            "cgroup v2 unified hierarchy is not mounted at {}",
            root.display()
        )));
    }
    if !nft {
        return Err(PerAppError::Unsupported(
            "nftables (`nft`) is not installed".to_owned(),
        ));
    }
    Ok(PerAppEnv {
        root: root.to_owned(),
        dir: root.join(CGROUP_NAME),
        nft,
        privileged,
    })
}

/// Builds the routing and marking plan of the per-application mode.
///
/// Marked packets (selected applications) use `table` with the TUN as default
/// route; every other packet keeps the main table, so the rest of the system
/// stays online. IPv6 of the selected applications is blackholed when the
/// tunnel is IPv4-only.
pub fn plan(
    cgroup_id: u64,
    tun_name: &str,
    table: u32,
    mark: u32,
    ipv6: bool,
    ipv6_addr: Ipv6Addr,
) -> NetPlan {
    let table_text = table.to_string();
    let mark_text = mark.to_string();
    let cgroup_text = cgroup_id.to_string();
    let mut setup = vec![
        CommandSpec::new(
            "ip",
            &[
                "route",
                "add",
                "default",
                "dev",
                tun_name,
                "table",
                &table_text,
            ],
        ),
        CommandSpec::new(
            "ip",
            &[
                "rule",
                "add",
                "fwmark",
                &mark_text,
                "lookup",
                &table_text,
                "priority",
                "100",
            ],
        ),
        CommandSpec::new(
            "ip",
            &[
                "-6",
                "rule",
                "add",
                "fwmark",
                &mark_text,
                "lookup",
                &table_text,
                "priority",
                "100",
            ],
        ),
    ];
    let ipv6_route = if ipv6 {
        CommandSpec::new(
            "ip",
            &[
                "-6",
                "route",
                "add",
                "default",
                "dev",
                tun_name,
                "table",
                &table_text,
            ],
        )
    } else {
        CommandSpec::new(
            "ip",
            &[
                "-6",
                "route",
                "add",
                "blackhole",
                "default",
                "table",
                &table_text,
            ],
        )
    };
    setup.push(ipv6_route);
    if ipv6 {
        let address = format!("{ipv6_addr}/64");
        setup.push(CommandSpec::new(
            "ip",
            &["-6", "addr", "add", &address, "dev", tun_name],
        ));
    }
    setup.extend([
        CommandSpec::new("nft", &["add", "table", "inet", NFT_TABLE]),
        CommandSpec::new(
            "nft",
            &[
                "add",
                "chain",
                "inet",
                NFT_TABLE,
                NFT_CHAIN,
                "{ type route hook output priority -150 ; policy accept ; }",
            ],
        ),
        CommandSpec::new(
            "nft",
            &[
                "add",
                "rule",
                "inet",
                NFT_TABLE,
                NFT_CHAIN,
                "meta",
                "cgroup",
                &cgroup_text,
                "meta",
                "mark",
                "set",
                &mark_text,
            ],
        ),
    ]);
    let address = format!("{ipv6_addr}/64");
    let ipv6_route_restore = if ipv6 {
        CommandSpec::new(
            "ip",
            &[
                "-6",
                "route",
                "del",
                "default",
                "dev",
                tun_name,
                "table",
                &table_text,
            ],
        )
    } else {
        CommandSpec::new(
            "ip",
            &[
                "-6",
                "route",
                "del",
                "blackhole",
                "default",
                "table",
                &table_text,
            ],
        )
    };
    let mut restore = vec![CommandSpec::new(
        "nft",
        &["delete", "table", "inet", NFT_TABLE],
    )];
    if ipv6 {
        restore.push(CommandSpec::new(
            "ip",
            &["-6", "addr", "del", &address, "dev", tun_name],
        ));
    }
    restore.extend([
        CommandSpec::new(
            "ip",
            &[
                "-6",
                "rule",
                "del",
                "fwmark",
                &mark_text,
                "lookup",
                &table_text,
                "priority",
                "100",
            ],
        ),
        ipv6_route_restore,
        CommandSpec::new(
            "ip",
            &[
                "rule",
                "del",
                "fwmark",
                &mark_text,
                "lookup",
                &table_text,
                "priority",
                "100",
            ],
        ),
        CommandSpec::new(
            "ip",
            &[
                "route",
                "del",
                "default",
                "dev",
                tun_name,
                "table",
                &table_text,
            ],
        ),
    ]);
    NetPlan { setup, restore }
}

/// Removes rules a killed previous instance could have left behind.
///
/// The nftables table is the dangerous leftover: its mark rule survives the
/// TUN interface and would keep marking selected applications for a table
/// without a route. Stale policy rules are removed too so the fresh `add`
/// does not fail with "File exists". Routes are never flushed: the table is
/// chosen free at startup, and a leftover route only makes a slot look
/// occupied to the selection.
pub fn cleanup_plan(table: u32, mark: u32) -> Vec<CommandSpec> {
    let table = table.to_string();
    let mark = mark.to_string();
    vec![
        CommandSpec::new("nft", &["delete", "table", "inet", NFT_TABLE]),
        CommandSpec::new(
            "ip",
            &[
                "-6", "rule", "del", "fwmark", &mark, "lookup", &table, "priority", "100",
            ],
        ),
        CommandSpec::new(
            "ip",
            &[
                "rule", "del", "fwmark", &mark, "lookup", &table, "priority", "100",
            ],
        ),
    ]
}

/// Applies the per-application plan and restores it on drop.
#[derive(Debug)]
pub struct PerAppGuard {
    plan: NetPlan,
    dir: PathBuf,
    root: PathBuf,
    active: bool,
}

impl PerAppGuard {
    /// Creates the cgroup and applies the marking/routing plan.
    ///
    /// # Errors
    ///
    /// [`PerAppError`] when the cgroup cannot be created or a command fails;
    /// the applied commands are rolled back and the cgroup is removed.
    pub fn apply(
        env: &PerAppEnv,
        tun_name: &str,
        table: u32,
        mark: u32,
        ipv6: bool,
        ipv6_addr: Ipv6Addr,
    ) -> Result<Self, PerAppError> {
        std::fs::create_dir_all(&env.dir).map_err(|error| PerAppError::Io {
            path: env.dir.display().to_string(),
            source: error,
        })?;
        let cgroup_id = cgroup_id(&env.dir).map_err(|error| PerAppError::Io {
            path: env.dir.display().to_string(),
            source: error,
        })?;
        let mut guard = Self {
            plan: plan(cgroup_id, tun_name, table, mark, ipv6, ipv6_addr),
            dir: env.dir.clone(),
            root: env.root.clone(),
            active: true,
        };
        for command in cleanup_plan(table, mark) {
            if let Err(error) = run_spec(&command) {
                log::debug!("stale rule cleanup {}: {error}", command.args.join(" "));
            }
        }
        for command in guard.plan.setup.clone() {
            if let Err(error) = run_spec(&command) {
                guard.restore();
                return Err(PerAppError::Command(format!(
                    "{} {}: {error}",
                    command.program,
                    command.args.join(" ")
                )));
            }
        }
        Ok(guard)
    }

    /// cgroup directory of the selected applications.
    pub fn cgroup_dir(&self) -> &Path {
        &self.dir
    }

    /// Root of the cgroup v2 hierarchy.
    pub fn root_dir(&self) -> &Path {
        &self.root
    }

    /// Moves `pids` into the client cgroup; returns how many were moved.
    ///
    /// A process that exited between the scan and the move is skipped.
    ///
    /// # Errors
    ///
    /// [`PerAppError::Io`] for an unexpected write error.
    pub fn move_pids(&mut self, pids: &[u32]) -> Result<usize, PerAppError> {
        move_pids_into(&self.dir, pids)
    }

    /// Moves `pids` back to the root cgroup; returns how many were moved.
    ///
    /// # Errors
    ///
    /// [`PerAppError::Io`] for an unexpected write error.
    pub fn remove_pids(&mut self, pids: &[u32]) -> Result<usize, PerAppError> {
        move_pids_into(&self.root, pids)
    }

    /// PIDs currently in the client cgroup.
    pub fn pids(&self) -> Vec<u32> {
        read_pids(&self.dir)
    }

    /// Restores routing, nftables, the cgroup membership and removes the
    /// cgroup. Idempotent.
    pub fn restore(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let pids = self.pids();
        for command in &self.plan.restore {
            if let Err(error) = run_spec(command) {
                log::debug!(
                    "restore {} {}: {error}",
                    command.program,
                    command.args.join(" ")
                );
            }
        }
        if !pids.is_empty()
            && let Err(error) = move_pids_into(&self.root, &pids)
        {
            log::warn!("cannot return PIDs to the root cgroup: {error}");
        }
        if let Err(error) = std::fs::remove_dir(&self.dir)
            && error.kind() != io::ErrorKind::NotFound
        {
            log::warn!("cannot remove {}: {error}", self.dir.display());
        }
    }
}

impl Drop for PerAppGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

/// Moves `pids` into the cgroup mounted at `dir` (`dir/cgroup.procs`).
pub fn move_pids_into(dir: &Path, pids: &[u32]) -> Result<usize, PerAppError> {
    let path = dir.join("cgroup.procs");
    let mut moved = 0;
    for pid in pids {
        let mut file = match std::fs::OpenOptions::new().write(true).open(&path) {
            Ok(file) => file,
            Err(error) => {
                return Err(PerAppError::Io {
                    path: path.display().to_string(),
                    source: error,
                });
            }
        };
        match writeln!(file, "{pid}") {
            Ok(()) => moved += 1,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(PerAppError::Io {
                    path: path.display().to_string(),
                    source: error,
                });
            }
        }
    }
    Ok(moved)
}

/// PIDs listed in `dir/cgroup.procs`.
pub fn read_pids(dir: &Path) -> Vec<u32> {
    std::fs::read_to_string(dir.join("cgroup.procs"))
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.trim().parse().ok())
        .collect()
}

/// Tracks which processes were already moved into the cgroup.
#[derive(Debug, Clone, Default)]
pub struct PidTracker {
    apps: BTreeSet<String>,
    known: BTreeSet<u32>,
    excluded: BTreeSet<u32>,
}

impl PidTracker {
    /// Creates a tracker for `apps`.
    pub fn new<I, S>(apps: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut tracker = Self::default();
        tracker.set_apps(apps);
        tracker
    }

    /// Replaces the application list.
    pub fn set_apps<I, S>(&mut self, apps: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.apps = apps
            .into_iter()
            .map(|app| app.as_ref().trim().to_owned())
            .filter(|app| !app.is_empty())
            .collect();
        // A new list is an explicit statement of intent: manual removals no
        // longer apply.
        self.excluded.clear();
    }

    /// Selected application names.
    pub fn apps(&self) -> Vec<String> {
        self.apps.iter().cloned().collect()
    }

    /// Whether `comm` is selected.
    pub fn selects(&self, comm: &str) -> bool {
        self.apps.contains(comm)
    }

    /// PIDs that appeared since the last call and match the selection.
    ///
    /// Exited PIDs are forgotten, so a reused PID is moved again.
    pub fn observe(&mut self, processes: &[ProcessEntry]) -> Vec<u32> {
        let alive: BTreeSet<u32> = processes.iter().map(|process| process.pid).collect();
        self.known.retain(|pid| alive.contains(pid));
        self.excluded.retain(|pid| alive.contains(pid));
        let mut fresh = Vec::new();
        for process in processes {
            if self.apps.contains(&process.comm)
                && !self.known.contains(&process.pid)
                && !self.excluded.contains(&process.pid)
            {
                self.known.insert(process.pid);
                fresh.push(process.pid);
            }
        }
        fresh
    }

    /// Forgets a PID (it was removed by the user or exited).
    pub fn forget(&mut self, pid: u32) {
        self.known.remove(&pid);
    }

    /// Forgets a PID and keeps the two-second watcher from moving it back.
    ///
    /// The exclusion is dropped when the process exits, so a reused PID is
    /// moved again.
    pub fn exclude(&mut self, pid: u32) {
        self.known.remove(&pid);
        self.excluded.insert(pid);
    }

    /// Remembers a PID added through the control socket.
    pub fn track(&mut self, pid: u32) {
        self.known.insert(pid);
        self.excluded.remove(&pid);
    }

    /// PIDs currently tracked.
    pub fn known(&self) -> Vec<u32> {
        self.known.iter().copied().collect()
    }
}

/// Lists the desktop applications of this host.
///
/// Reads `/proc` and `$XDG_DATA_HOME`/`$XDG_DATA_DIRS/applications`.
pub fn list_apps(selected: &[String]) -> Vec<ProcessInfo> {
    scan_proc(Path::new("/proc"), &desktop_dirs(), selected)
}

/// [`list_apps`] with explicit roots (tests).
pub fn scan_proc(root: &Path, desktop_dirs: &[PathBuf], selected: &[String]) -> Vec<ProcessInfo> {
    let entries = scan_processes(root);
    let desktops = load_desktop_entries(desktop_dirs);
    let display_sockets = display_socket_inodes(root);
    let mut apps: Vec<ProcessInfo> = entries
        .into_iter()
        .filter(|process| is_graphical(root, process.pid, &display_sockets))
        .map(|process| {
            let exe = std::fs::read_link(root.join(process.pid.to_string()).join("exe")).ok();
            let desktop = desktops
                .iter()
                .find(|entry| entry.matches(&process.comm, exe.as_deref()));
            let selected = selected.iter().any(|app| app == &process.comm);
            let display_name =
                desktop.map_or_else(|| process.comm.clone(), |entry| entry.name.clone());
            let icon = desktop
                .and_then(|entry| entry.icon.as_deref())
                .and_then(resolve_icon);
            ProcessInfo {
                pid: process.pid,
                comm: process.comm,
                exe,
                display_name,
                icon,
                desktop_file: desktop.map(|entry| entry.path.clone()),
                selected,
            }
        })
        .collect();
    apps.sort_by(|left, right| {
        left.display_name
            .to_lowercase()
            .cmp(&right.display_name.to_lowercase())
            .then(left.pid.cmp(&right.pid))
    });
    apps
}

/// Every process of `root` with its `comm`, sorted by PID.
pub fn scan_processes(root: &Path) -> Vec<ProcessEntry> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut processes: Vec<ProcessEntry> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let pid = entry.file_name().to_string_lossy().parse::<u32>().ok()?;
            let comm = std::fs::read_to_string(entry.path().join("comm")).ok()?;
            let comm = comm.trim_end_matches(['\n', '\r']).to_owned();
            (!comm.is_empty()).then_some(ProcessEntry { pid, comm })
        })
        .collect();
    processes.sort();
    processes
}

/// Inodes of the Wayland/X11 sockets in `/proc/net/unix`.
///
/// A desktop process keeps an open socket to its display server; daemons that
/// merely inherit `DISPLAY` from the session manager do not. When the file is
/// unreadable the set is empty and the environment check decides alone.
fn display_socket_inodes(root: &Path) -> BTreeSet<u64> {
    let Ok(text) = std::fs::read_to_string(root.join("net/unix")) else {
        return BTreeSet::new();
    };
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let inode = fields.nth(6)?.parse::<u64>().ok()?;
            let path = fields.next().unwrap_or_default();
            let display = path.contains("wayland-")
                || path.contains(".X11-unix")
                || (path.starts_with('@') && path.contains("X11"));
            display.then_some(inode)
        })
        .collect()
}

/// Whether `pid` keeps an open socket to the display server.
fn has_display_socket(root: &Path, pid: u32, sockets: &BTreeSet<u64>) -> bool {
    let Ok(fds) = std::fs::read_dir(root.join(pid.to_string()).join("fd")) else {
        return false;
    };
    fds.filter_map(Result::ok)
        .filter_map(|entry| std::fs::read_link(entry.path()).ok())
        .filter_map(|target| {
            let target = target.to_str()?;
            let inode = target.strip_prefix("socket:[")?.strip_suffix(']')?;
            inode.parse::<u64>().ok()
        })
        .any(|inode| sockets.contains(&inode))
}

/// Whether `pid` is a desktop application.
///
/// The process must carry a display variable in its environment and, when the
/// display sockets are known, must actually be connected to one of them.
fn is_graphical(root: &Path, pid: u32, display_sockets: &BTreeSet<u64>) -> bool {
    let Ok(environ) = std::fs::read(root.join(pid.to_string()).join("environ")) else {
        return false;
    };
    let has_env = environ.split(|byte| *byte == 0).any(|pair| {
        let graphical = pair.starts_with(b"DISPLAY=") || pair.starts_with(b"WAYLAND_DISPLAY=");
        graphical
            && pair
                .iter()
                .position(|byte| *byte == b'=')
                .is_some_and(|index| index + 1 < pair.len())
    });
    has_env && (display_sockets.is_empty() || has_display_socket(root, pid, display_sockets))
}

/// Parses `/etc`-style application list files: one `comm` per line, `#`
/// comments allowed, or a JSON array of strings.
///
/// # Errors
///
/// I/O errors from reading `path`.
pub fn load_apps_file(path: &Path) -> io::Result<Vec<String>> {
    let text = std::fs::read_to_string(path)?;
    Ok(parse_apps_file(&text))
}

/// Writes the selected application names as a plain list file that
/// [`load_apps_file`] reads back.
///
/// # Errors
///
/// I/O errors from creating the parent directory or writing the file.
pub fn save_apps_file(path: &Path, apps: &[String]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut text = String::new();
    for app in apps {
        let app = app.trim();
        if !app.is_empty() && !app.contains('\n') {
            text.push_str(app);
            text.push('\n');
        }
    }
    std::fs::write(path, text)
}

/// [`load_apps_file`] without the filesystem.
pub fn parse_apps_file(text: &str) -> Vec<String> {
    let trimmed = text.trim_start();
    if trimmed.starts_with('[')
        && let Ok(values) = serde_json::from_str::<Vec<serde_json::Value>>(trimmed)
    {
        let mut apps: Vec<String> = values
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|app| !app.is_empty())
            .map(str::to_owned)
            .collect();
        apps.sort();
        apps.dedup();
        return apps;
    }
    let mut apps: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect();
    apps.sort();
    apps.dedup();
    apps
}

/// `.desktop` entry of a GUI application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopEntry {
    /// `Name` of the entry.
    pub name: String,
    /// `Icon` name.
    pub icon: Option<String>,
    /// `StartupWMClass`.
    pub wm_class: Option<String>,
    /// `Exec` line.
    pub exec: Option<String>,
    /// File the entry came from.
    pub path: PathBuf,
}

impl DesktopEntry {
    /// Whether the entry describes `comm`/`exe`.
    pub fn matches(&self, comm: &str, exe: Option<&Path>) -> bool {
        if let Some(wm_class) = &self.wm_class
            && wm_class.eq_ignore_ascii_case(comm)
        {
            return true;
        }
        let exe_name = exe
            .and_then(Path::file_name)
            .map(|name| name.to_string_lossy().to_ascii_lowercase());
        if let Some(exec) = &self.exec {
            let program = exec
                .split_whitespace()
                .next()
                .map(|program| program.trim_matches('"').to_ascii_lowercase());
            if let Some(program) = program {
                let program_name = Path::new(&program)
                    .file_name()
                    .map(|name| name.to_string_lossy().to_ascii_lowercase())
                    .unwrap_or(program.clone());
                if program_name == comm.to_ascii_lowercase()
                    || exe_name.as_deref() == Some(program_name.as_str())
                {
                    return true;
                }
            }
        }
        self.path
            .file_stem()
            .is_some_and(|stem| stem.to_string_lossy().eq_ignore_ascii_case(comm))
    }
}

/// Parses the `[Desktop Entry]` group of a `.desktop` file.
pub fn parse_desktop_entry(text: &str, path: &Path) -> Option<DesktopEntry> {
    let mut in_group = false;
    let mut name = None;
    let mut icon = None;
    let mut wm_class = None;
    let mut exec = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_group = line == "[Desktop Entry]";
            continue;
        }
        if !in_group {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match key {
            "Name" => name = Some(value.to_owned()),
            "Icon" => icon = Some(value.to_owned()),
            "StartupWMClass" => wm_class = Some(value.to_owned()),
            "Exec" => exec = Some(value.to_owned()),
            _ => {}
        }
    }
    Some(DesktopEntry {
        name: name?,
        icon,
        wm_class,
        exec,
        path: path.to_owned(),
    })
}

fn desktop_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(data) = std::env::var_os("XDG_DATA_HOME").filter(|value| !value.is_empty()) {
        dirs.push(PathBuf::from(data).join("applications"));
    } else if let Some(home) = std::env::var_os("HOME") {
        dirs.push(PathBuf::from(home).join(".local/share/applications"));
    }
    let data_dirs =
        std::env::var("XDG_DATA_DIRS").unwrap_or_else(|_| "/usr/local/share:/usr/share".to_owned());
    for dir in data_dirs.split(':').filter(|dir| !dir.is_empty()) {
        dirs.push(PathBuf::from(dir).join("applications"));
    }
    dirs
}

fn load_desktop_entries(dirs: &[PathBuf]) -> Vec<DesktopEntry> {
    let mut entries = Vec::new();
    for dir in dirs {
        let Ok(files) = std::fs::read_dir(dir) else {
            continue;
        };
        for file in files.filter_map(Result::ok) {
            let path = file.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("desktop") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            if let Some(entry) = parse_desktop_entry(&text, &path) {
                entries.push(entry);
            }
        }
    }
    entries
}

/// Resolves an icon name to a file in the system icon themes.
pub fn resolve_icon(name: &str) -> Option<PathBuf> {
    if Path::new(name).is_absolute() {
        return Path::new(name).is_file().then(|| PathBuf::from(name));
    }
    let mut roots = Vec::new();
    if let Some(data) = std::env::var_os("XDG_DATA_HOME").filter(|value| !value.is_empty()) {
        roots.push(PathBuf::from(data));
    } else if let Some(home) = std::env::var_os("HOME") {
        roots.push(PathBuf::from(home).join(".local/share"));
    }
    let data_dirs =
        std::env::var("XDG_DATA_DIRS").unwrap_or_else(|_| "/usr/local/share:/usr/share".to_owned());
    roots.extend(
        data_dirs
            .split(':')
            .filter(|dir| !dir.is_empty())
            .map(PathBuf::from),
    );
    const SIZES: [&str; 8] = [
        "scalable", "512x512", "256x256", "128x128", "96x96", "64x64", "48x48", "32x32",
    ];
    for root in &roots {
        for size in SIZES {
            for extension in ["svg", "png", "xpm"] {
                let path = root
                    .join("icons/hicolor")
                    .join(size)
                    .join("apps")
                    .join(format!("{name}.{extension}"));
                if path.is_file() {
                    return Some(path);
                }
            }
        }
        let pixmap = root.join("pixmaps").join(format!("{name}.png"));
        if pixmap.is_file() {
            return Some(pixmap);
        }
    }
    None
}

fn nft_available() -> bool {
    Command::new("nft")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
}

#[cfg(unix)]
fn is_root() -> bool {
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(not(unix))]
fn is_root() -> bool {
    false
}

#[cfg(unix)]
fn cgroup_id(path: &Path) -> io::Result<u64> {
    use std::os::unix::fs::MetadataExt as _;
    Ok(std::fs::metadata(path)?.ino())
}

#[cfg(not(unix))]
fn cgroup_id(_path: &Path) -> io::Result<u64> {
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "svwin-desktop-perapp-{}-{name}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        dir
    }

    fn fake_process(root: &Path, pid: u32, comm: &str, environ: &str) {
        let dir = root.join(pid.to_string());
        std::fs::create_dir_all(&dir).expect("pid dir");
        std::fs::write(dir.join("comm"), format!("{comm}\n")).expect("comm");
        let body = environ.replace('|', "\0");
        std::fs::write(dir.join("environ"), body.as_bytes()).expect("environ");
    }

    fn display_socket(root: &Path, pid: u32, inode: u64) {
        let dir = root.join(pid.to_string()).join("fd");
        std::fs::create_dir_all(&dir).expect("fd dir");
        std::os::unix::fs::symlink(format!("socket:[{inode}]"), dir.join("7")).expect("fd link");
    }

    fn fake_unix_sockets(root: &Path) {
        std::fs::create_dir_all(root.join("net")).expect("net");
        std::fs::write(
            root.join("net/unix"),
            "Num RefCount Protocol Flags Type St Inode Path\n\
             0000: 00000002 00000000 00010000 0001 01 12345 /run/user/1000/wayland-0\n\
             0000: 00000002 00000000 00010000 0001 01 12346 @/tmp/.X11-unix/X0\n\
             0000: 00000002 00000000 00010000 0001 01 12347 /run/user/1000/bus\n",
        )
        .expect("unix sockets");
    }

    #[test]
    fn lists_graphical_processes_only() {
        let root = temp_dir("proc");
        let desktops = temp_dir("applications");
        fake_unix_sockets(&root);
        fake_process(&root, 100, "firefox", "HOME=/home/q|DISPLAY=:0|");
        display_socket(&root, 100, 12345);
        fake_process(&root, 50, "telegram-desktop", "WAYLAND_DISPLAY=wayland-0|");
        display_socket(&root, 50, 12346);
        // A daemon that inherited DISPLAY but never connected to the server.
        fake_process(&root, 400, "dbus-broker", "DISPLAY=:0|");
        fake_process(&root, 200, "systemd", "HOME=/root|");
        fake_process(&root, 300, "stale", "DISPLAY=");
        std::fs::write(
            desktops.join("firefox.desktop"),
            "[Desktop Entry]\nName=Firefox\nIcon=firefox\nStartupWMClass=firefox\nExec=firefox %u\n",
        )
        .expect("desktop");
        let apps = scan_proc(&root, &[desktops], &["firefox".to_owned()]);
        assert_eq!(apps.len(), 2, "{apps:?}");
        assert_eq!(apps[0].display_name, "Firefox");
        assert_eq!(apps[0].comm, "firefox");
        assert!(apps[0].selected);
        assert_eq!(
            apps[0].desktop_file.as_deref().and_then(Path::file_name),
            Some(std::ffi::OsStr::new("firefox.desktop"))
        );
        assert_eq!(apps[1].display_name, "telegram-desktop");
        assert!(!apps[1].selected);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn desktop_entry_parsing_and_matching() {
        let path = PathBuf::from("/tmp/org.example.App.desktop");
        let entry = parse_desktop_entry(
            "[Desktop Entry]\nName=Example\nName[ru]=Пример\nIcon=example\nStartupWMClass=Org.Example.App\nExec=example --flag\n[Other]\nName=Wrong\n",
            &path,
        )
        .expect("entry");
        assert_eq!(entry.name, "Example");
        assert_eq!(entry.icon.as_deref(), Some("example"));
        assert!(entry.matches("org.example.app", None));
        assert!(entry.matches("example", None));
        assert!(!entry.matches("other", None));
    }

    #[test]
    fn processes_of_apps_file_are_parsed() {
        assert_eq!(
            parse_apps_file("firefox\n# comment\n\n telegram\nfirefox\n"),
            vec!["firefox", "telegram"]
        );
        assert_eq!(parse_apps_file(r#"["b"," a ", "a"]"#), vec!["a", "b"]);
        assert!(parse_apps_file("").is_empty());
    }

    #[test]
    fn apps_file_round_trip() {
        let path = temp_dir("apps").join("apps.txt");
        save_apps_file(&path, &["firefox".to_owned(), "telegram".to_owned()]).expect("save");
        assert_eq!(
            load_apps_file(&path).expect("load"),
            vec!["firefox", "telegram"]
        );
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn tracker_reports_new_matching_pids_only_once() {
        let mut tracker = PidTracker::new(["firefox"]);
        let first = scan_processes(&temp_dir("empty"));
        assert!(first.is_empty());
        let processes = vec![
            ProcessEntry {
                pid: 10,
                comm: "firefox".to_owned(),
            },
            ProcessEntry {
                pid: 11,
                comm: "bash".to_owned(),
            },
            ProcessEntry {
                pid: 12,
                comm: "firefox".to_owned(),
            },
        ];
        assert_eq!(tracker.observe(&processes), vec![10, 12]);
        assert!(tracker.observe(&processes).is_empty());
        let after_exit = vec![processes[1].clone(), processes[2].clone()];
        assert!(tracker.observe(&after_exit).is_empty());
        tracker.forget(12);
        assert_eq!(tracker.observe(&after_exit), vec![12]);
        tracker.exclude(12);
        assert!(
            tracker.observe(&after_exit).is_empty(),
            "removed PID must not be moved back by the watcher"
        );
        let after_exit_again = vec![processes[1].clone()];
        assert!(tracker.observe(&after_exit_again).is_empty());
        tracker.set_apps(["firefox", "telegram"]);
        assert_eq!(tracker.apps(), vec!["firefox", "telegram"]);
        assert!(tracker.selects("telegram"));
    }

    #[test]
    fn plan_marks_only_the_selected_cgroup() {
        let plan = plan(
            4242,
            "tun9",
            100,
            2,
            true,
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2),
        );
        let setup: Vec<String> = plan
            .setup
            .iter()
            .map(|command| format!("{} {}", command.program, command.args.join(" ")))
            .collect();
        assert_eq!(
            setup,
            vec![
                "ip route add default dev tun9 table 100",
                "ip rule add fwmark 2 lookup 100 priority 100",
                "ip -6 rule add fwmark 2 lookup 100 priority 100",
                "ip -6 route add default dev tun9 table 100",
                "ip -6 addr add fd00::2/64 dev tun9",
                "nft add table inet svwin",
                "nft add chain inet svwin output { type route hook output priority -150 ; policy accept ; }",
                "nft add rule inet svwin output meta cgroup 4242 meta mark set 2",
            ]
        );
        assert!(
            !plan
                .setup
                .iter()
                .any(|command| command.args.contains(&"priority".to_owned())
                    && command.args.contains(&"200".to_owned())),
            "per-app must not add a catch-all rule: {setup:?}"
        );
        let restore: Vec<String> = plan
            .restore
            .iter()
            .map(|command| format!("{} {}", command.program, command.args.join(" ")))
            .collect();
        assert_eq!(
            restore,
            vec![
                "nft delete table inet svwin",
                "ip -6 addr del fd00::2/64 dev tun9",
                "ip -6 rule del fwmark 2 lookup 100 priority 100",
                "ip -6 route del default dev tun9 table 100",
                "ip rule del fwmark 2 lookup 100 priority 100",
                "ip route del default dev tun9 table 100",
            ]
        );
    }

    #[test]
    fn cleanup_removes_leftovers_of_a_killed_instance() {
        let commands: Vec<String> = cleanup_plan(100, 2)
            .iter()
            .map(|command| format!("{} {}", command.program, command.args.join(" ")))
            .collect();
        assert_eq!(
            commands,
            vec![
                "nft delete table inet svwin",
                "ip -6 rule del fwmark 2 lookup 100 priority 100",
                "ip rule del fwmark 2 lookup 100 priority 100",
            ],
            "cleanup must not flush routes it did not add"
        );
    }

    #[test]
    fn ipv6_off_blackholes_selected_apps_only() {
        let plan = plan(1, "tun0", 100, 2, false, Ipv6Addr::LOCALHOST);
        assert!(plan.setup.iter().any(|command| command.args
            == ["-6", "route", "add", "blackhole", "default", "table", "100"]));
        assert!(
            !plan
                .setup
                .iter()
                .any(|command| command.args.contains(&"addr".to_owned()))
        );
        assert!(plan.restore.iter().any(|command| command.args
            == ["-6", "route", "del", "blackhole", "default", "table", "100"]));
    }

    #[test]
    fn detection_refuses_without_cgroup_v2_or_nft() {
        let root = temp_dir("cgroup");
        let error = detect_with(&root, true, true).expect_err("no cgroup v2");
        assert!(matches!(error, PerAppError::Unsupported(_)));
        assert!(error.to_string().contains("cgroup v2"), "{error}");

        std::fs::write(root.join("cgroup.controllers"), "cpu\n").expect("controllers");
        std::fs::write(root.join("cgroup.procs"), "").expect("procs");
        let error = detect_with(&root, false, true).expect_err("no nft");
        assert!(error.to_string().contains("nftables"), "{error}");
        let error = detect_with(&root, true, false).expect_err("no root");
        assert!(error.to_string().contains("root"), "{error}");
        let env = detect_with(&root, true, true).expect("supported");
        assert_eq!(env.dir, root.join(CGROUP_NAME));
        let _ = std::fs::remove_dir_all(&root);
    }
}
