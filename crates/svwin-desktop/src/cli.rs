//! Command line of `svwin-desktop`: parsing and validation.
//!
//! [`Cli`] is the clap definition shared by the binary and the tests. Clap
//! checks syntax (addresses, ports, unknown flags); [`Cli::validate`] adds the
//! semantic checks clap cannot express (port zero, conflicting modes, log
//! levels).

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use svwin_transport::gso::GsoMode;

use crate::tun::QueueCount;

/// Default SOCKS5 listen address.
pub const DEFAULT_SOCKS: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 1080);

/// Log filters accepted by `--log-level`.
pub const LOG_LEVELS: [&str; 6] = ["off", "error", "warn", "info", "debug", "trace"];

/// Upper bound of the automatic tokio worker count on desktop.
///
/// A personal proxy carries a handful of connections: more workers than this
/// only add wakeups and cross-CPU scheduling (T167 measured 4-5% CPU in
/// `try_to_wake_up`/scheduler with 12 workers on 16 connections).
pub const AUTO_WORKERS_MAX: usize = 4;

/// Resolves `--workers`: `0` means auto, i.e. `min(4, cores)`.
///
/// An explicit value is kept as given (at least one): the user may want more
/// workers for many parallel connections.
pub fn resolve_workers(requested: usize) -> usize {
    if requested > 0 {
        return requested;
    }
    std::thread::available_parallelism()
        .map_or(1, |cores| cores.get())
        .clamp(1, AUTO_WORKERS_MAX)
}

/// SvWin desktop client.
#[derive(Debug, Parser)]
#[command(name = "svwin-desktop", version, about)]
pub struct Cli {
    /// Log filter (`error`, `warn`, `info`, `debug`, `trace`).
    #[arg(long, global = true, default_value = "info")]
    pub log_level: String,
    /// Tokio worker threads (default: min(4, cores)).
    #[arg(long, global = true, value_name = "N")]
    pub workers: Option<usize>,
    /// Settings file (defaults to ~/.config/svwin-desktop/settings.json).
    ///
    /// The privileged TUN helper receives the user's file here, so it reads the
    /// saved HWID, subscription and application list from the same place.
    #[arg(long, global = true)]
    pub settings: Option<PathBuf>,
    /// Subcommand to run.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Runs the tunnel (SOCKS5 by default, TUN with --tun).
    Run(RunArgs),
    /// Probes the servers of a configuration and prints their latency.
    Ping(PingArgs),
    /// Measures the desktop data plane (and optionally SvWin vs Xray).
    Bench(BenchArgs),
    /// Lists desktop applications and edits the split-tunnel selection.
    Apps(AppsArgs),
    /// Shows or changes the HWID of the saved settings.
    Hwid(HwidArgs),
    /// Sends a live command to a running per-app TUN.
    Control(ControlArgs),
}

/// Arguments of `run`.
#[derive(Debug, Args)]
pub struct RunArgs {
    /// Share link, subscription URL, JSON document or path to one.
    ///
    /// Omitted: the subscription saved in the settings is used.
    #[arg(long)]
    pub config: Option<String>,
    /// SOCKS5 listen address (defaults to 127.0.0.1:1080).
    #[arg(long)]
    pub socks: Option<SocketAddr>,
    /// Reply to SOCKS5 CONNECT before the outbound tunnel is ready.
    ///
    /// Xray-style optimistic reply: `setup` drops to microseconds, the dial
    /// continues in the background, and a dial that fails after the reply
    /// closes the client stream (a failure known immediately still gets a
    /// SOCKS error reply). Off by default.
    #[arg(long)]
    pub socks_lazy_reply: bool,
    /// One SO_REUSEPORT listener per worker instead of one shared accept
    /// loop (Linux; falls back to one listener elsewhere).
    #[arg(long)]
    pub reuseport: bool,
    /// UDP ASSOCIATE mapping mode.
    ///
    /// `endpoint-dependent` opens one upstream flow per destination (works
    /// with every transport); `address-restricted` and `full-cone` share one
    /// upstream channel per client when the transport supports it (TUIC,
    /// Hysteria2, Shadowsocks) and fall back per destination otherwise.
    #[arg(long, value_enum, default_value_t = UdpMappingArg::AddressRestricted)]
    pub udp_mapping: UdpMappingArg,
    /// Use a TUN interface instead of the SOCKS5 server (Linux, root).
    #[arg(long)]
    pub tun: bool,
    /// TUN segmentation offload (GSO/GRO vnet headers).
    ///
    /// `auto` negotiates it and falls back to one syscall per packet; `on`
    /// refuses to start without it; `off` forces the per-packet path.
    #[arg(long, value_enum, default_value_t = TunGsoArg::Auto)]
    pub tun_gso: TunGsoArg,
    /// TUN queues (`auto`: min(4, max(1, cores/2)); `off`/1: one queue).
    ///
    /// Several queues give each netstack its own kernel queue, so flows are
    /// sharded across cores by their 5-tuple hash.
    #[arg(long, value_name = "auto|N", default_value_t = QueueCount::Auto)]
    pub tun_queues: QueueCount,
    /// Carry only the applications listed in this file (per-app split tunnel).
    #[arg(long, value_name = "FILE")]
    pub split_apps: Option<PathBuf>,
    /// Live control socket of the TUN mode (defaults to
    /// $XDG_RUNTIME_DIR/svwin-tun.sock): statistics in every mode, PID and
    /// application commands in the per-app mode.
    #[arg(long, value_name = "PATH")]
    pub control_socket: Option<PathBuf>,
    /// Server tag to use as the default route.
    #[arg(long)]
    pub server: Option<String>,
    /// Fail on the first outbound that cannot be built instead of skipping it.
    #[arg(long)]
    pub strict_config: bool,
    /// Pick the fastest server by a real probe instead of the first one.
    #[arg(long)]
    pub ping: bool,
    /// Explicit HWID sent to subscription servers.
    #[arg(long)]
    pub hwid: Option<String>,
    /// File holding the HWID.
    #[arg(long)]
    pub hwid_file: Option<PathBuf>,
    /// Seconds between health probes.
    #[arg(long, default_value_t = 30)]
    pub health_interval: u64,
    /// Seconds before a health probe times out.
    #[arg(long, default_value_t = 5)]
    pub health_timeout: u64,
    /// Disables the background health probe and failover.
    #[arg(long)]
    pub no_health: bool,
    /// Disables the background subscription auto-refresh (the subscription
    /// is still fetched once at startup).
    #[arg(long)]
    pub no_sub_refresh: bool,
}

/// Arguments of `ping`.
#[derive(Debug, Args)]
pub struct PingArgs {
    /// Share link, subscription URL, JSON document or path to one.
    ///
    /// Omitted: the subscription saved in the settings is used.
    pub config: Option<String>,
    /// Probe every server (the default; conflicts with --server).
    #[arg(long)]
    pub all: bool,
    /// Sort the report by latency, unreachable servers last.
    #[arg(long)]
    pub sort: bool,
    /// Keep only servers whose proxy answered.
    #[arg(long)]
    pub available: bool,
    /// Ignore the five-minute cache.
    #[arg(long)]
    pub no_cache: bool,
    /// Only probe this server tag.
    #[arg(long)]
    pub server: Option<String>,
    /// Probe timeout, in seconds.
    #[arg(long, default_value_t = 5)]
    pub timeout: u64,
    /// Explicit HWID sent to subscription servers.
    #[arg(long)]
    pub hwid: Option<String>,
    /// File holding the HWID.
    #[arg(long)]
    pub hwid_file: Option<PathBuf>,
}

/// Split-tunnel mode accepted by `apps --mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AppsModeArg {
    /// Every application.
    All,
    /// Only the selected applications.
    Selected,
}

/// TUN segmentation offload mode accepted by `run --tun-gso`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TunGsoArg {
    /// Negotiate GSO and fall back to the per-packet path.
    Auto,
    /// Require GSO.
    On,
    /// Never negotiate GSO.
    Off,
}

impl From<TunGsoArg> for GsoMode {
    fn from(value: TunGsoArg) -> Self {
        match value {
            TunGsoArg::Auto => Self::Auto,
            TunGsoArg::On => Self::On,
            TunGsoArg::Off => Self::Off,
        }
    }
}

/// UDP ASSOCIATE mapping accepted by `run --udp-mapping`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum UdpMappingArg {
    /// One upstream flow per destination (historical behaviour).
    EndpointDependent,
    /// One upstream channel per client when the transport supports it, and
    /// replies only from contacted destinations.
    AddressRestricted,
    /// One upstream channel per client and replies from any address (full
    /// cone).
    FullCone,
}

impl From<UdpMappingArg> for crate::socks5::UdpMappingMode {
    fn from(value: UdpMappingArg) -> Self {
        match value {
            UdpMappingArg::EndpointDependent => Self::EndpointDependent,
            UdpMappingArg::AddressRestricted => Self::AddressRestricted,
            UdpMappingArg::FullCone => Self::FullCone,
        }
    }
}

/// Arguments of `apps`.
#[derive(Debug, Args)]
pub struct AppsArgs {
    /// Switches the saved split-tunnel mode.
    #[arg(long, value_enum)]
    pub mode: Option<AppsModeArg>,
    /// Replaces the selection with these comma-separated `comm` names.
    #[arg(long, value_name = "COMM[,COMM]")]
    pub select: Option<String>,
    /// Clears the saved selection.
    #[arg(long)]
    pub clear: bool,
    /// List every process, not only desktop applications.
    #[arg(long)]
    pub all: bool,
}

/// Arguments of `hwid`.
#[derive(Debug, Args)]
pub struct HwidArgs {
    /// Switch to Auto (the machine id).
    #[arg(long)]
    pub auto: bool,
    /// Switch to Custom with this value.
    #[arg(long, value_name = "VALUE")]
    pub custom: Option<String>,
    /// Switch to Preset with this value.
    #[arg(long, value_name = "VALUE")]
    pub preset: Option<String>,
}

/// Arguments of `control`.
#[derive(Debug, Args)]
pub struct ControlArgs {
    /// Control socket (defaults to $XDG_RUNTIME_DIR/svwin-tun.sock).
    #[arg(long, value_name = "PATH")]
    pub socket: Option<PathBuf>,
    /// Command to send.
    #[command(subcommand)]
    pub action: ControlAction,
}

/// Commands sent by `control` to a running per-app TUN.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum ControlAction {
    /// Print the current state.
    Status,
    /// Move one PID into the tunnel cgroup.
    AddPid {
        /// Process id.
        pid: u32,
    },
    /// Move one PID back to the root cgroup.
    RemovePid {
        /// Process id.
        pid: u32,
    },
    /// Replace the applied application list.
    SetApps {
        /// Application names (`comm`).
        #[arg(required = true)]
        apps: Vec<String>,
    },
}

/// Arguments of `bench`.
#[derive(Debug, Args)]
pub struct BenchArgs {
    /// Runs the SvWin vs Xray harness (`scripts/bench/xray-vs-svwin.sh`).
    #[arg(long)]
    pub against_xray: bool,
    /// Repository root for --against-xray (defaults to the current directory).
    #[arg(long)]
    pub repo: Option<PathBuf>,
    /// Payload of the local SOCKS5 bench, in MiB.
    #[arg(long, default_value_t = 256)]
    pub mib: usize,
    /// Measured runs of the local SOCKS5 bench.
    #[arg(long, default_value_t = 3)]
    pub runs: usize,
    /// Payload sizes passed to the Xray harness.
    #[arg(long, default_value = "10 100")]
    pub sizes: String,
    /// Measured runs per size passed to the Xray harness.
    #[arg(long, default_value_t = 1)]
    pub xray_runs: usize,
}

/// A semantic error found after clap parsed the arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError(String);

impl CliError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    /// Human-readable message.
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for CliError {}

impl Cli {
    /// Validates the values clap accepted syntactically.
    ///
    /// # Errors
    ///
    /// [`CliError`] for an unknown log level or invalid `run` arguments.
    pub fn validate(&self) -> Result<(), CliError> {
        let level = self.log_level.to_ascii_lowercase();
        if !LOG_LEVELS.contains(&level.as_str()) {
            return Err(CliError::new(format!(
                "invalid log level {:?}; expected one of: {}",
                self.log_level,
                LOG_LEVELS.join(", ")
            )));
        }
        match &self.command {
            Command::Run(args) => args.validate(),
            Command::Ping(args) => args.validate(),
            Command::Hwid(args) => args.validate(),
            Command::Bench(_) | Command::Apps(_) | Command::Control(_) => Ok(()),
        }
    }
}

impl RunArgs {
    /// Validates the `run` arguments.
    ///
    /// # Errors
    ///
    /// [`CliError`] for an empty config, port zero or conflicting modes.
    pub fn validate(&self) -> Result<(), CliError> {
        if self
            .config
            .as_deref()
            .is_some_and(|config| config.trim().is_empty())
        {
            return Err(CliError::new("--config must not be empty"));
        }
        if self.tun && self.socks.is_some() {
            return Err(CliError::new("--socks cannot be combined with --tun"));
        }
        if self.split_apps.is_some() && !self.tun {
            return Err(CliError::new("--split-apps requires --tun"));
        }
        if self.control_socket.is_some() && !self.tun {
            return Err(CliError::new("--control-socket requires --tun"));
        }
        if let Some(socks) = self.socks
            && socks.port() == 0
        {
            return Err(CliError::new("--socks port must not be 0"));
        }
        Ok(())
    }
}

impl PingArgs {
    /// Validates the `ping` arguments.
    ///
    /// # Errors
    ///
    /// [`CliError`] when `--all` and `--server` are combined.
    pub fn validate(&self) -> Result<(), CliError> {
        if self.all && self.server.is_some() {
            return Err(CliError::new(
                "--all cannot be combined with --server; drop one of them",
            ));
        }
        Ok(())
    }
}

impl HwidArgs {
    /// Validates the `hwid` arguments.
    ///
    /// # Errors
    ///
    /// [`CliError`] when more than one mode is requested.
    pub fn validate(&self) -> Result<(), CliError> {
        let actions = usize::from(self.auto)
            + usize::from(self.custom.is_some())
            + usize::from(self.preset.is_some());
        if actions > 1 {
            return Err(CliError::new(
                "--auto, --custom and --preset are mutually exclusive",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("svwin-desktop").chain(args.iter().copied()))
    }

    fn parse_ok(args: &[&str]) -> Cli {
        parse(args).expect("parses")
    }

    #[test]
    fn tun_queues_accepts_auto_off_and_a_count() {
        let queues = |args: &[&str]| -> QueueCount {
            let cli = parse_ok(args);
            let Command::Run(run) = cli.command else {
                panic!("run subcommand");
            };
            run.tun_queues
        };
        assert_eq!(
            queues(&["run", "--config", "c.json"]),
            QueueCount::Auto,
            "the default is auto"
        );
        assert_eq!(
            queues(&["run", "--config", "c.json", "--tun-queues", "4"]),
            QueueCount::Fixed(4)
        );
        assert_eq!(
            queues(&["run", "--config", "c.json", "--tun-queues", "off"]),
            QueueCount::Fixed(1)
        );
        assert!(parse(&["run", "--config", "c.json", "--tun-queues", "many"]).is_err());
    }

    #[test]
    fn workers_default_to_auto_and_cap_at_four() {
        let cli = parse_ok(&["run", "--config", "c.json"]);
        assert_eq!(cli.workers, None, "no flag means auto");
        let auto = resolve_workers(0);
        let cores = std::thread::available_parallelism().map_or(1, |cores| cores.get());
        assert_eq!(auto, cores.clamp(1, AUTO_WORKERS_MAX));
        assert!((1..=AUTO_WORKERS_MAX).contains(&auto));
    }

    #[test]
    fn explicit_workers_are_kept() {
        for workers in [1, 2, 8, 64] {
            assert_eq!(resolve_workers(workers), workers);
        }
        let cli = parse_ok(&["--workers", "3", "ping", "config.json"]);
        assert_eq!(cli.workers, Some(3));
    }

    #[test]
    fn accepts_a_valid_socks_combination() {
        let cli = parse_ok(&[
            "--log-level",
            "debug",
            "run",
            "--config",
            "config.json",
            "--socks",
            "127.0.0.1:1080",
            "--server",
            "a",
        ]);
        assert_eq!(cli.log_level, "debug");
        cli.validate().expect("valid");
        match cli.command {
            Command::Run(args) => {
                assert_eq!(args.socks, Some("127.0.0.1:1080".parse().expect("addr")));
                assert!(!args.tun);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn reuseport_is_opt_in() {
        let cli = parse_ok(&["run", "--config", "c.json"]);
        match cli.command {
            Command::Run(args) => assert!(!args.reuseport, "off by default"),
            other => panic!("unexpected command: {other:?}"),
        }
        let cli = parse_ok(&["run", "--config", "c.json", "--reuseport"]);
        match cli.command {
            Command::Run(args) => assert!(args.reuseport),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn accepts_a_valid_tun_combination() {
        let cli = parse_ok(&[
            "--log-level",
            "warn",
            "run",
            "--config",
            "vless://id@127.0.0.1:443",
            "--tun",
            "--no-health",
        ]);
        cli.validate().expect("valid");
        match cli.command {
            Command::Run(args) => assert!(args.tun && args.no_health),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn accepts_a_valid_ping_and_bench() {
        parse_ok(&["ping", "config.json", "--timeout", "2"])
            .validate()
            .expect("ping valid");
        parse_ok(&["bench", "--mib", "16", "--runs", "1"])
            .validate()
            .expect("bench valid");
    }

    #[test]
    fn rejects_port_zero() {
        let cli = parse_ok(&["run", "--config", "c.json", "--socks", "127.0.0.1:0"]);
        let error = cli.validate().expect_err("port zero");
        assert!(error.message().contains("port must not be 0"), "{error}");
    }

    #[test]
    fn rejects_port_above_the_limit() {
        let error = parse(&["run", "--config", "c.json", "--socks", "127.0.0.1:65536"])
            .expect_err("port 65536");
        assert_eq!(error.kind(), ErrorKind::ValueValidation);
        let rendered = error.to_string();
        assert!(rendered.contains("--socks"), "{rendered}");
    }

    #[test]
    fn rejects_a_non_numeric_port() {
        let error = parse(&["run", "--config", "c.json", "--socks", "127.0.0.1:http"])
            .expect_err("non-numeric port");
        assert_eq!(error.kind(), ErrorKind::ValueValidation);
        assert!(error.to_string().contains("--socks"), "{error}");
    }

    #[test]
    fn rejects_an_unknown_flag() {
        let error = parse(&["run", "--config", "c.json", "--nope"]).expect_err("unknown flag");
        assert_eq!(error.kind(), ErrorKind::UnknownArgument);
    }

    #[test]
    fn rejects_socks_with_tun() {
        let cli = parse_ok(&[
            "run",
            "--config",
            "c.json",
            "--tun",
            "--socks",
            "127.0.0.1:1080",
        ]);
        let error = cli.validate().expect_err("conflict");
        assert!(error.message().contains("--socks"), "{error}");
        assert!(error.message().contains("--tun"), "{error}");
    }

    #[test]
    fn rejects_an_unknown_log_level() {
        let cli = parse_ok(&["--log-level", "loud", "run", "--config", "c.json"]);
        let error = cli.validate().expect_err("bad level");
        assert!(error.message().contains("loud"), "{error}");
        assert!(error.message().contains("debug"), "{error}");
    }

    #[test]
    fn log_level_is_case_insensitive() {
        parse_ok(&["--log-level", "DEBUG", "run", "--config", "c.json"])
            .validate()
            .expect("valid");
    }

    #[test]
    fn rejects_an_empty_config() {
        let cli = parse_ok(&["run", "--config", ""]);
        let error = cli.validate().expect_err("empty config");
        assert!(error.message().contains("--config"), "{error}");
    }

    #[test]
    fn run_without_config_uses_the_saved_subscription() {
        let cli = parse_ok(&["run", "--tun"]);
        cli.validate().expect("valid");
        match cli.command {
            Command::Run(args) => assert!(args.config.is_none() && args.tun),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn split_apps_requires_tun() {
        let cli = parse_ok(&["run", "--split-apps", "apps.txt"]);
        let error = cli.validate().expect_err("needs tun");
        assert!(error.message().contains("--tun"), "{error}");

        let cli = parse_ok(&[
            "run",
            "--tun",
            "--split-apps",
            "apps.txt",
            "--control-socket",
            "/run/user/1000/svwin-tun.sock",
        ]);
        cli.validate().expect("valid per-app");
    }

    #[test]
    fn control_socket_requires_tun() {
        let cli = parse_ok(&["run", "--control-socket", "/tmp/x.sock"]);
        let error = cli.validate().expect_err("needs tun");
        assert!(error.message().contains("--tun"), "{error}");

        // Statistics are served in the full tunnel too, without split apps.
        let cli = parse_ok(&["run", "--tun", "--control-socket", "/tmp/x.sock"]);
        cli.validate().expect("valid full-tunnel control");
    }

    #[test]
    fn ping_calibration_flags_parse() {
        let cli = parse_ok(&["ping", "--all", "--sort", "--available", "--no-cache"]);
        cli.validate().expect("valid");
        match cli.command {
            Command::Ping(args) => {
                assert!(args.config.is_none());
                assert!(args.all && args.sort && args.available && args.no_cache);
            }
            other => panic!("unexpected command: {other:?}"),
        }
        let cli = parse_ok(&["ping", "--all", "--server", "nl"]);
        assert!(cli.validate().is_err());
    }

    #[test]
    fn hwid_actions_are_mutually_exclusive() {
        parse_ok(&["hwid", "--auto"]).validate().expect("auto");
        parse_ok(&["hwid", "--custom", "abc"])
            .validate()
            .expect("custom");
        parse_ok(&["hwid", "--preset", "abc"])
            .validate()
            .expect("preset");
        let cli = parse_ok(&["hwid", "--auto", "--custom", "abc"]);
        assert!(cli.validate().is_err());
    }

    #[test]
    fn apps_and_control_commands_parse() {
        let cli = parse_ok(&["apps", "--mode", "selected", "--select", "firefox,telegram"]);
        cli.validate().expect("apps valid");
        match cli.command {
            Command::Apps(args) => {
                assert_eq!(args.mode, Some(AppsModeArg::Selected));
                assert_eq!(args.select.as_deref(), Some("firefox,telegram"));
            }
            other => panic!("unexpected command: {other:?}"),
        }
        let cli = parse_ok(&["control", "add-pid", "4242"]);
        match cli.command {
            Command::Control(args) => {
                assert_eq!(args.action, ControlAction::AddPid { pid: 4242 });
            }
            other => panic!("unexpected command: {other:?}"),
        }
        assert!(parse(&["apps", "--mode", "some"]).is_err());
    }

    #[test]
    fn global_settings_path_is_accepted_before_and_after_the_subcommand() {
        let cli = parse_ok(&[
            "--settings",
            "/tmp/settings.json",
            "run",
            "--config",
            "c.json",
        ]);
        assert_eq!(cli.settings, Some(PathBuf::from("/tmp/settings.json")));
        let cli = parse_ok(&["run", "--config", "c.json", "--settings", "/tmp/other.json"]);
        assert_eq!(cli.settings, Some(PathBuf::from("/tmp/other.json")));
    }
}
