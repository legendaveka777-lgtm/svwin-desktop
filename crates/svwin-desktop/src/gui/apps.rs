//! Running applications of the current user, for per-app split tunneling.

use std::path::Path;
use std::sync::OnceLock;

/// One process row of the "Приложения через VPN" section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppEntry {
    /// Process id.
    pub pid: u32,
    /// Executable name (`comm`, at most 15 characters on Linux).
    pub name: String,
    /// Directory of the executable, for disambiguation.
    pub detail: String,
}

impl AppEntry {
    /// Stable key used by the per-app selection.
    pub fn key(&self) -> &str {
        &self.name
    }
}

/// Scans `/proc` for processes owned by the current user.
///
/// Kernel threads (empty command line) and the GUI itself are skipped.
pub fn scan() -> Vec<AppEntry> {
    #[cfg(unix)]
    {
        scan_unix()
    }
    #[cfg(not(unix))]
    {
        Vec::new()
    }
}

#[cfg(unix)]
fn scan_unix() -> Vec<AppEntry> {
    use std::os::unix::fs::MetadataExt;

    let Ok(own) = std::fs::metadata("/proc/self") else {
        return Vec::new();
    };
    let uid = own.uid();
    let self_pid = std::process::id();
    let mut apps = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return apps;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|name| name.parse::<u32>().ok()) else {
            continue;
        };
        if pid == self_pid {
            continue;
        }
        let dir = entry.path();
        let Ok(metadata) = std::fs::metadata(&dir) else {
            continue;
        };
        if metadata.uid() != uid {
            continue;
        }
        let cmdline = std::fs::read(dir.join("cmdline")).unwrap_or_default();
        if cmdline.is_empty() {
            continue;
        }
        // Only desktop applications: system daemons never inherit the display.
        let environ = std::fs::read(dir.join("environ")).unwrap_or_default();
        let has_display = environ
            .split(|byte| *byte == 0)
            .any(|entry| entry.starts_with(b"DISPLAY=") || entry.starts_with(b"WAYLAND_DISPLAY="));
        if !has_display {
            continue;
        }
        let argv: Vec<String> = cmdline
            .split(|byte| *byte == 0)
            .filter(|part| !part.is_empty())
            .map(|part| String::from_utf8_lossy(part).into_owned())
            .collect();
        let Some(program) = argv.first() else {
            continue;
        };
        let comm = std::fs::read_to_string(dir.join("comm"))
            .ok()
            .map(|text| text.trim().to_owned())
            .filter(|text| !text.is_empty());
        let name = comm
            .or_else(|| file_name(program))
            .unwrap_or_else(|| program.clone());
        if name.is_empty()
            || name.starts_with(['[', '('])
            || INFRASTRUCTURE.contains(&name.as_str())
            || !is_desktop_application(program)
        {
            continue;
        }
        let detail = file_name(program)
            .and_then(|file| {
                Path::new(program)
                    .parent()
                    .and_then(Path::to_str)
                    .map(|dir| (file, dir.to_owned()))
            })
            .map_or_else(|| program.clone(), |(_file, dir)| shorten_home(&dir));
        apps.push(AppEntry { pid, name, detail });
        if apps.len() >= 512 {
            break;
        }
    }
    apps.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then(a.pid.cmp(&b.pid))
    });
    apps
}

#[cfg(unix)]
fn file_name(path: &str) -> Option<String> {
    Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .map(str::to_owned)
}

#[cfg(unix)]
fn shorten_home(path: &str) -> String {
    let home = std::env::var("HOME").unwrap_or_default();
    if !home.is_empty()
        && let Some(rest) = path.strip_prefix(&home)
    {
        return format!("~{rest}");
    }
    path.to_owned()
}

/// Whether `program` is launched by an installed `.desktop` entry.
///
/// The set is read once per run: applications installed later show up after a
/// restart, which is fine for a split-tunnel selection screen.
fn is_desktop_application(program: &str) -> bool {
    static EXECUTABLES: OnceLock<std::collections::HashSet<String>> = OnceLock::new();
    let executables = EXECUTABLES.get_or_init(|| {
        let mut set = std::collections::HashSet::new();
        let mut dirs: Vec<std::path::PathBuf> = Vec::new();
        if let Some(home) = std::env::var_os("HOME") {
            dirs.push(Path::new(&home).join(".local/share/applications"));
        }
        if let Some(data) = std::env::var_os("XDG_DATA_DIRS") {
            for dir in data.to_string_lossy().split(':') {
                if !dir.is_empty() {
                    dirs.push(Path::new(dir).join("applications"));
                }
            }
        } else {
            dirs.push(Path::new("/usr/local/share/applications").to_owned());
            dirs.push(Path::new("/usr/share/applications").to_owned());
        }
        for dir in dirs {
            let Ok(entries) = std::fs::read_dir(dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|ext| ext.to_str()) != Some("desktop") {
                    continue;
                }
                let Ok(text) = std::fs::read_to_string(&path) else {
                    continue;
                };
                let mut no_display = false;
                for line in text.lines() {
                    let line = line.trim();
                    if line == "NoDisplay=true" || line == "Hidden=true" {
                        no_display = true;
                    } else if let Some(value) = line.strip_prefix("Exec=") {
                        if no_display {
                            continue;
                        }
                        let first = value.split_whitespace().next().unwrap_or_default();
                        let first = first.trim_matches('"');
                        if let Some(name) = Path::new(first).file_name()
                            && let Some(name) = name.to_str()
                        {
                            set.insert(name.to_owned());
                        }
                    }
                }
            }
        }
        set
    });
    if executables.is_empty() {
        // No desktop entries at all: show the display-owned processes instead.
        return true;
    }
    let Some(file) = Path::new(program)
        .file_name()
        .and_then(|name| name.to_str())
    else {
        return false;
    };
    if file == "svwin-desktop-gui" || file == "svwin-desktop" {
        return false;
    }
    executables.contains(file)
}

/// Helpers and daemons that inherit the display but are not user applications.
const INFRASTRUCTURE: [&str; 14] = [
    "at-spi-bus-laun",
    "at-spi2-registryd",
    "chrome_crashpad",
    "dconf-service",
    "dbus-broker",
    "dbus-daemon",
    "gvfsd",
    "pipewire",
    "pulseaudio",
    "wireplumber",
    "xdg-desktop-por",
    "xdg-document-po",
    "xdg-permission-",
    "Xwayland",
];

/// Filters `apps` by a case-insensitive query over name and pid.
pub fn filter<'a>(apps: &'a [AppEntry], query: &str) -> Vec<&'a AppEntry> {
    let query = query.trim().to_lowercase();
    if query.is_empty() {
        return apps.iter().collect();
    }
    apps.iter()
        .filter(|app| {
            app.name.to_lowercase().contains(&query)
                || app.pid.to_string().contains(&query)
                || app.detail.to_lowercase().contains(&query)
        })
        .collect()
}

/// Selected names in sorted order (stable settings file).
pub fn sorted_selection(selection: &std::collections::BTreeSet<String>) -> Vec<String> {
    selection.iter().cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(pid: u32, name: &str, detail: &str) -> AppEntry {
        AppEntry {
            pid,
            name: name.to_owned(),
            detail: detail.to_owned(),
        }
    }

    #[test]
    fn filters_by_name_pid_and_path() {
        let apps = vec![
            app(101, "firefox", "/usr/lib/firefox"),
            app(202, "Telegram", "/opt/telegram"),
            app(303, "code", "/usr/share/code"),
        ];
        let found: Vec<u32> = filter(&apps, "fire").iter().map(|a| a.pid).collect();
        assert_eq!(found, [101]);
        let found: Vec<u32> = filter(&apps, "20").iter().map(|a| a.pid).collect();
        assert_eq!(found, [202]);
        let found: Vec<u32> = filter(&apps, "OPT").iter().map(|a| a.pid).collect();
        assert_eq!(found, [202]);
        assert_eq!(filter(&apps, "  ").len(), 3);
    }

    #[test]
    fn scan_returns_current_processes_without_self() {
        // /proc exists on the test hosts; the list may be small but must not
        // contain the test binary itself or kernel threads.
        let apps = scan();
        assert!(apps.iter().all(|app| app.pid != std::process::id()));
        assert!(apps.iter().all(|app| !app.name.starts_with('[')));
    }

    #[test]
    fn selection_order_is_stable() {
        let mut set = std::collections::BTreeSet::new();
        set.insert("telegram".to_owned());
        set.insert("firefox".to_owned());
        assert_eq!(sorted_selection(&set), ["firefox", "telegram"]);
    }
}
