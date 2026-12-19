//! Privileged TUN launcher for the GUI.
//!
//! The desktop GUI runs as the user, while TUN needs root. On this system
//! `sudo -n` works without a password, so the GUI starts the helper itself:
//!
//! ```text
//! sudo -n /usr/bin/svwin-desktop --settings ~/.config/svwin-desktop/settings.json \
//!     run --tun [--split-apps apps.txt] [--control-socket ...]
//! ```
//!
//! [`TunLaunch`] builds exactly this command, [`TunProcess`] starts it and
//! stops it gracefully with `SIGTERM` (the TUN process restores routes, DNS,
//! cgroup membership and nftables rules on that signal). The subscription and
//! the HWID are read by the child from `--settings`, so a URL with a token does
//! not appear in the process list when it was already saved.
//!
//! Nothing here touches the network: the command line is pure data and tested
//! without spawning.

use std::io;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use thiserror::Error;

/// Program used to gain root.
pub const SUDO: &str = "sudo";

/// How long [`TunProcess::stop`] waits for a graceful exit.
pub const STOP_TIMEOUT: Duration = Duration::from_secs(10);

/// Default path of the `svwin-desktop` binary next to the GUI binary.
pub fn default_binary() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|path| {
            path.parent().map(|dir| {
                dir.join(if cfg!(windows) {
                    "svwin-desktop.exe"
                } else {
                    "svwin-desktop"
                })
            })
        })
        .unwrap_or_else(|| PathBuf::from("svwin-desktop"))
}

/// Errors of the launcher.
#[derive(Debug, Error)]
pub enum LaunchError {
    /// The helper could not be started.
    #[error("cannot start {program}: {source}")]
    Spawn {
        /// Program that failed.
        program: String,
        /// Underlying error.
        #[source]
        source: io::Error,
    },
    /// The helper could not be stopped.
    #[error("cannot stop the TUN process: {0}")]
    Stop(#[source] io::Error),
}

/// One command line: program and arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandLine {
    /// Program to execute.
    pub program: String,
    /// Arguments, in order.
    pub args: Vec<String>,
}

impl CommandLine {
    /// Renders the line for logs and error messages.
    pub fn display(&self) -> String {
        std::iter::once(self.program.as_str())
            .chain(self.args.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Everything needed to start the privileged TUN helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunLaunch {
    /// Path of the `svwin-desktop` binary.
    pub binary: PathBuf,
    /// Explicit configuration source; `None` uses the saved subscription.
    pub config_source: Option<String>,
    /// Settings file the child must use (the user's file, not root's).
    pub settings_path: Option<PathBuf>,
    /// Server tag to select.
    pub server: Option<String>,
    /// Pick the fastest server by a real probe.
    pub ping: bool,
    /// File with the selected application names (per-app split tunnel).
    pub split_apps_file: Option<PathBuf>,
    /// Live control socket of the TUN process.
    pub control_socket: Option<PathBuf>,
    /// Start through `sudo -n` (the GUI case). `false` starts the binary
    /// directly, for an already privileged parent.
    pub use_sudo: bool,
    /// Optional log file receiving stdout and stderr of the helper.
    pub log_path: Option<PathBuf>,
}

impl TunLaunch {
    /// Creates a launcher that starts the helper through `sudo -n`.
    pub fn new(binary: impl Into<PathBuf>) -> Self {
        Self {
            binary: binary.into(),
            config_source: None,
            settings_path: None,
            server: None,
            ping: false,
            split_apps_file: None,
            control_socket: None,
            use_sudo: true,
            log_path: None,
        }
    }

    /// One-click session of the GUI: the helper next to the GUI binary, the
    /// user's settings file and TUN mode.
    ///
    /// The subscription and the HWID are read by the helper from the settings,
    /// so the GUI only has to call [`Self::spawn`] (and [`TunProcess::stop`] on
    /// exit). Adding [`Self::with_split_apps`] also enables the default live
    /// control socket.
    pub fn default_session() -> Self {
        let mut launch = Self::new(default_binary());
        launch.settings_path = crate::settings::Settings::config_path();
        launch
    }

    /// Sets an explicit configuration source.
    pub fn with_config(mut self, source: impl Into<String>) -> Self {
        self.config_source = Some(source.into());
        self
    }

    /// Sets the settings file of the invoking user.
    pub fn with_settings(mut self, path: impl Into<PathBuf>) -> Self {
        self.settings_path = Some(path.into());
        self
    }

    /// Enables the per-application split tunnel with a saved list.
    ///
    /// The default live control socket is added when one is available, so the
    /// GUI can change PIDs without restarting the tunnel.
    pub fn with_split_apps(mut self, path: impl Into<PathBuf>) -> Self {
        self.split_apps_file = Some(path.into());
        if self.control_socket.is_none() {
            self.control_socket = crate::control::default_socket_path();
        }
        self
    }

    /// Sets the live control socket path.
    pub fn with_control_socket(mut self, path: impl Into<PathBuf>) -> Self {
        self.control_socket = Some(path.into());
        self
    }

    /// Starts the helper without `sudo` (the caller is already root).
    pub fn without_sudo(mut self) -> Self {
        self.use_sudo = false;
        self
    }

    /// Builds the command line.
    pub fn command_line(&self) -> CommandLine {
        let mut args = Vec::new();
        let program = if self.use_sudo {
            args.push("-n".to_owned());
            SUDO.to_owned()
        } else {
            self.binary.display().to_string()
        };
        if self.use_sudo {
            args.push(self.binary.display().to_string());
        }
        if let Some(settings) = &self.settings_path {
            args.push("--settings".to_owned());
            args.push(settings.display().to_string());
        }
        args.push("run".to_owned());
        args.push("--tun".to_owned());
        if let Some(source) = &self.config_source {
            args.push("--config".to_owned());
            args.push(source.clone());
        }
        if let Some(server) = &self.server {
            args.push("--server".to_owned());
            args.push(server.clone());
        }
        if self.ping {
            args.push("--ping".to_owned());
        }
        if let Some(apps) = &self.split_apps_file {
            args.push("--split-apps".to_owned());
            args.push(apps.display().to_string());
        }
        if let Some(socket) = &self.control_socket {
            args.push("--control-socket".to_owned());
            args.push(socket.display().to_string());
        }
        CommandLine { program, args }
    }

    /// Builds the [`Command`] with the configured stdio.
    fn command(&self) -> Result<Command, LaunchError> {
        let line = self.command_line();
        let mut command = Command::new(&line.program);
        command.args(&line.args);
        match &self.log_path {
            Some(path) => {
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent).map_err(|source| LaunchError::Spawn {
                        program: line.program.clone(),
                        source,
                    })?;
                }
                let file = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .map_err(|source| LaunchError::Spawn {
                        program: line.program.clone(),
                        source,
                    })?;
                let error_file = file.try_clone().map_err(|source| LaunchError::Spawn {
                    program: line.program.clone(),
                    source,
                })?;
                command.stdout(Stdio::from(file));
                command.stderr(Stdio::from(error_file));
                command.stdin(Stdio::null());
            }
            None => {
                command.stdin(Stdio::null());
            }
        }
        Ok(command)
    }

    /// Starts the helper.
    ///
    /// # Errors
    ///
    /// [`LaunchError::Spawn`] when the program cannot be executed (including a
    /// missing `sudo`); an authentication refusal of `sudo -n` shows up as a
    /// non-zero exit of the returned process.
    pub fn spawn(&self) -> Result<TunProcess, LaunchError> {
        let line = self.command_line();
        let mut command = self.command()?;
        let child = command.spawn().map_err(|source| LaunchError::Spawn {
            program: line.program.clone(),
            source,
        })?;
        Ok(TunProcess {
            child,
            command: line,
        })
    }
}

/// Running privileged TUN helper.
#[derive(Debug)]
pub struct TunProcess {
    child: Child,
    command: CommandLine,
}

impl TunProcess {
    /// Process id.
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Command line used to start it.
    pub fn command(&self) -> &CommandLine {
        &self.command
    }

    /// Whether the helper is still running.
    pub fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Waits for the helper to exit.
    ///
    /// # Errors
    ///
    /// [`LaunchError::Stop`] when `wait` fails.
    pub fn wait(&mut self) -> Result<ExitStatus, LaunchError> {
        self.child.wait().map_err(LaunchError::Stop)
    }

    /// Asks the helper to shut down (`SIGTERM`), which restores the system,
    /// and kills it only if it does not exit within [`STOP_TIMEOUT`].
    ///
    /// # Errors
    ///
    /// [`LaunchError::Stop`] when signalling or waiting fails.
    pub fn stop(&mut self) -> Result<(), LaunchError> {
        if self.child.try_wait().map_err(LaunchError::Stop)?.is_some() {
            return Ok(());
        }
        #[cfg(unix)]
        {
            // SAFETY: `pid` is the child of this process; `kill` has no other
            // preconditions, and an already exited child is handled above.
            unsafe { libc::kill(self.child.id() as libc::pid_t, libc::SIGTERM) };
        }
        let deadline = Instant::now() + STOP_TIMEOUT;
        while Instant::now() < deadline {
            match self.child.try_wait().map_err(LaunchError::Stop)? {
                Some(_) => return Ok(()),
                None => std::thread::sleep(Duration::from_millis(100)),
            }
        }
        log::warn!(
            "TUN did not stop in {} s, killing it",
            STOP_TIMEOUT.as_secs()
        );
        self.child.kill().map_err(LaunchError::Stop)?;
        self.child.wait().map_err(LaunchError::Stop)?;
        Ok(())
    }
}

impl Drop for TunProcess {
    fn drop(&mut self) {
        if self.is_running() {
            let _ = self.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_uses_sudo_and_the_user_settings() {
        let mut launch = TunLaunch::new("/usr/bin/svwin-desktop")
            .with_settings("/home/q/.config/svwin-desktop/settings.json")
            .with_split_apps("/home/q/.config/svwin-desktop/apps.txt")
            .with_control_socket("/run/user/1000/svwin-tun.sock");
        launch.server = Some("nl-1".to_owned());
        launch.ping = true;
        let line = launch.command_line();
        assert_eq!(line.program, "sudo");
        assert_eq!(
            line.args,
            vec![
                "-n",
                "/usr/bin/svwin-desktop",
                "--settings",
                "/home/q/.config/svwin-desktop/settings.json",
                "run",
                "--tun",
                "--server",
                "nl-1",
                "--ping",
                "--split-apps",
                "/home/q/.config/svwin-desktop/apps.txt",
                "--control-socket",
                "/run/user/1000/svwin-tun.sock",
            ]
        );
        assert!(line.display().starts_with("sudo -n /usr/bin/svwin-desktop"));
    }

    #[test]
    fn saved_subscription_is_read_from_settings_not_the_command_line() {
        let launch = TunLaunch::new("svwin-desktop")
            .with_settings("/home/q/.config/svwin-desktop/settings.json");
        let line = launch.command_line();
        assert!(!line.args.iter().any(|arg| arg == "--config"));
        assert!(line.args.contains(&"--settings".to_owned()));
    }

    #[test]
    fn without_sudo_runs_the_binary_directly() {
        let launch = TunLaunch::new("/usr/bin/svwin-desktop")
            .with_config("https://example.com/sub")
            .without_sudo();
        let line = launch.command_line();
        assert_eq!(line.program, "/usr/bin/svwin-desktop");
        assert_eq!(
            line.args,
            vec!["run", "--tun", "--config", "https://example.com/sub"]
        );
    }

    #[test]
    fn default_session_is_a_one_click_tun() {
        let launch = TunLaunch::default_session();
        let line = launch.command_line();
        assert_eq!(line.program, "sudo");
        assert!(line.args.contains(&"run".to_owned()));
        assert!(line.args.contains(&"--tun".to_owned()));
        assert!(launch.split_apps_file.is_none());
        assert!(launch.settings_path.is_some());
    }

    #[test]
    fn missing_binary_is_reported() {
        let launch = TunLaunch::new("/nonexistent/svwin-desktop").without_sudo();
        let error = launch.spawn().expect_err("missing binary");
        assert!(matches!(error, LaunchError::Spawn { .. }));
        assert!(error.to_string().contains("/nonexistent/svwin-desktop"));
    }
}
