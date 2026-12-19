//! Persistent desktop settings: HWID, the last subscription and the split
//! tunnel application list.
//!
//! The file lives at `~/.config/svwin-desktop/settings.json` (or
//! `$XDG_CONFIG_HOME/svwin-desktop/settings.json`, or
//! `$SVWIN_CONFIG_DIR/svwin-desktop/settings.json`). It is shared by the CLI
//! and the GUI: every value the desktop client must remember between runs
//! lives here, and the GUI talks to this module instead of keeping a private
//! copy. The old GUI file `~/.config/svwin/desktop-gui.json` is migrated once
//! and renamed to `.bak`.
//!
//! The file is loaded tolerantly (a missing or corrupt value falls back to its
//! default) and saved by merging into the existing JSON object, so fields
//! written by another component survive. Unknown fields are preserved.
//!
//! HWID semantics: [`HwidChoice::Auto`] (the default) derives a stable hex
//! identifier from the system machine id, [`HwidChoice::Custom`] uses a value
//! the user typed (validated as 16..=64 hex digits), and [`HwidChoice::Preset`]
//! a second stored value. The value is resolved when a configuration is loaded
//! and sent to the subscription server verbatim. Placeholder custom values
//! (empty, `1`, too short or not hex) are migrated to `Auto` on load: providers
//! answer them with an empty subscription instead of an error.
//!
//! Subscription compatibility is remembered here too: an explicit `User-Agent`
//! ([`Settings::subscription_user_agent`]) and the per-host cache of providers
//! that rejected our own agent ([`Settings::subscription_user_agents`]). Only
//! host names are cached, never the URL with its token.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use svwin_identity::{Hwid, HwidMode, IdentityConfig};
use svwin_proto::config::PreconnectMode;
use svwin_transport::regime::RegimeCache;

use crate::config;
use crate::tun::TUNNEL_MARK;

/// Starter value of the custom HWID field. Deliberately empty: a placeholder
/// like `1` is answered by providers with an empty subscription, and the mode
/// defaults to [`HwidChoice::Auto`] anyway.
pub const DEFAULT_HWID: &str = "";

/// Shortest custom HWID accepted: a provider-ready device id.
pub const HWID_MIN_LEN: usize = 16;

/// Longest custom HWID accepted.
pub const HWID_MAX_LEN: usize = 64;

/// Lowest MTU accepted by the TUN settings.
pub const MIN_MTU: usize = 576;

/// Highest MTU accepted by the TUN settings.
pub const MAX_MTU: usize = 65535;

/// Default local SOCKS5 port.
pub const DEFAULT_SOCKS_PORT: u16 = 1080;

/// Default TUN interface MTU.
pub const DEFAULT_MTU: usize = 1500;

/// Environment variable overriding the configuration root (like
/// `XDG_CONFIG_HOME`): the settings live in `$SVWIN_CONFIG_DIR/svwin-desktop/`.
pub const CONFIG_DIR_ENV: &str = "SVWIN_CONFIG_DIR";

/// Name of the settings file written before the settings were unified.
pub const LEGACY_SETTINGS_FILE: &str = "desktop-gui.json";

/// Colour theme of the desktop window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Theme {
    /// Dark.
    #[default]
    Dark,
    /// Light.
    Light,
    /// Follow the desktop.
    System,
}

impl Theme {
    /// All choices, in menu order.
    pub const ALL: [Self; 3] = [Self::Dark, Self::Light, Self::System];

    /// Russian label for the GUI.
    pub fn label(self) -> &'static str {
        match self {
            Self::Dark => "Тёмная",
            Self::Light => "Светлая",
            Self::System => "Системная",
        }
    }

    /// Stable name written to the settings file.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
            Self::System => "system",
        }
    }

    /// Parses a stored theme name.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "dark" => Some(Self::Dark),
            "light" => Some(Self::Light),
            "system" => Some(Self::System),
            _ => None,
        }
    }
}

/// Default mode: a stable identifier derived from the machine id.
pub const DEFAULT_HWID_MODE: HwidChoice = HwidChoice::Auto;

/// Upper bound of the saved application list.
pub const MAX_SELECTED_APPS: usize = 512;

/// Name of the settings file inside its directory.
pub const SETTINGS_FILE: &str = "settings.json";

/// How the HWID is chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HwidChoice {
    /// Derive it from the machine id (Android: `android_id`).
    #[default]
    Auto,
    /// Use [`Settings::hwid_value`].
    Custom,
    /// Use [`Settings::preset_value`].
    Preset,
}

impl HwidChoice {
    /// All choices, in menu order.
    pub const ALL: [Self; 3] = [Self::Auto, Self::Custom, Self::Preset];

    /// Stable name written to the settings file.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Custom => "custom",
            Self::Preset => "preset",
        }
    }

    /// Parses a stored mode, case-insensitively.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "custom" => Some(Self::Custom),
            "preset" => Some(Self::Preset),
            _ => None,
        }
    }

    /// Russian label for the GUI.
    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "Авто",
            Self::Custom => "Свой",
            Self::Preset => "Пресет",
        }
    }

    fn identity_mode(self) -> HwidMode {
        match self {
            Self::Auto => HwidMode::Auto,
            Self::Custom => HwidMode::Custom,
            Self::Preset => HwidMode::Preset,
        }
    }
}

/// Whether `value` is a provider-ready HWID: 16..=64 ASCII hex digits.
///
/// The providers we target expect a 32-hex device id and answer anything else
/// (notably the product placeholder `1`) with an empty subscription. The rule
/// is intentionally narrow for custom values; `Auto` always produces 32 hex.
pub fn is_valid_hwid(value: &str) -> bool {
    let value = value.trim();
    (HWID_MIN_LEN..=HWID_MAX_LEN).contains(&value.len())
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Length of the identifier derived from a non-hex machine id.
const AUTO_HWID_LEN: usize = 32;

/// Stable hex HWID for `Auto` mode.
///
/// The system machine id (`/etc/machine-id`, 32 hex) is used verbatim when it
/// already has the provider format; otherwise SHA-256 of the machine id is
/// truncated to 32 hex digits, so the value is stable between runs.
fn auto_hwid(machine_id: &str) -> String {
    let machine_id = machine_id.trim();
    if is_valid_hwid(machine_id) {
        return machine_id.to_ascii_lowercase();
    }
    let digest = Sha256::digest(machine_id.as_bytes());
    digest[..AUTO_HWID_LEN / 2].iter().fold(
        String::with_capacity(AUTO_HWID_LEN),
        |mut hex, byte| {
            use std::fmt::Write as _;
            let _ = write!(hex, "{byte:02x}");
            hex
        },
    )
}

/// Which applications the TUN interface carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppsMode {
    /// Every application (full tunnel).
    #[default]
    All,
    /// Only the applications in [`Settings::selected_apps`].
    Selected,
}

impl AppsMode {
    /// All choices, in menu order.
    pub const ALL: [Self; 2] = [Self::All, Self::Selected];

    /// Stable name written to the settings file.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Selected => "selected",
        }
    }

    /// Parses a stored mode, case-insensitively.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "all" => Some(Self::All),
            "selected" => Some(Self::Selected),
            _ => None,
        }
    }

    /// Russian label for the GUI.
    pub fn label(self) -> &'static str {
        match self {
            Self::All => "Все приложения",
            Self::Selected => "Только выбранные",
        }
    }
}

/// Errors of the settings file and the HWID resolution.
#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    /// The file could not be read or written.
    #[error("cannot access {path}: {source}")]
    Io {
        /// Path that failed.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// The file is not a JSON object.
    #[error("settings: {0}")]
    Invalid(String),
    /// The HWID value is invalid for the selected mode.
    #[error("identity: {0}")]
    Identity(#[from] svwin_identity::IdentityError),
    /// A custom HWID is a placeholder or not a hex device id.
    #[error("HWID: {0}")]
    InvalidHwid(String),
    /// `Auto` was selected but the machine has no machine id.
    #[error("cannot resolve the Auto HWID: no machine id (see /etc/machine-id)")]
    MissingMachineId,
    /// No subscription was saved yet.
    #[error("no saved subscription: pass --config or load a subscription in the client")]
    NoSavedSubscription,
    /// The split tunnel is enabled but the list is empty.
    #[error("split-tunnel mode is enabled but the application list is empty")]
    EmptyAppSelection,
}

/// Everything the desktop client remembers between runs.
///
/// The same type backs the CLI and the GUI: the GUI's window preferences
/// ([`theme`](Self::theme), [`socks_port`](Self::socks_port), ...) live next to
/// the HWID and the subscription, so there is exactly one settings file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// How the HWID is chosen.
    pub hwid_mode: HwidChoice,
    /// Custom HWID value.
    pub hwid_value: String,
    /// Preset HWID value.
    pub preset_value: String,
    /// Last subscription URL or share link.
    pub subscription_url: Option<String>,
    /// Unix time (seconds) the subscription was saved.
    pub subscription_saved_at: Option<u64>,
    /// Explicit `User-Agent` of subscription downloads; `None` is automatic.
    pub subscription_user_agent: Option<String>,
    /// Host -> `User-Agent` that a provider accepted after rejecting our own.
    /// Host names are kept (they are not secrets); the URL and its token are
    /// not duplicated here.
    pub subscription_user_agents: BTreeMap<String, String>,
    /// Last announced `profile-update-interval` (hours) of the saved
    /// subscription; the auto-refresh scheduler derives its interval from it.
    pub subscription_update_interval_hours: Option<u32>,
    /// Unix time (seconds) of the last successful subscription fetch.
    pub subscription_last_fetched_at: Option<u64>,
    /// Unix time (seconds) the next background refresh is due, if scheduled.
    pub subscription_next_refresh_at: Option<u64>,
    /// Consecutive failed background refreshes (drives exponential backoff).
    pub subscription_refresh_failures: u32,
    /// Which applications the TUN interface carries.
    pub apps_mode: AppsMode,
    /// Selected application names (`/proc/<pid>/comm`), sorted and unique.
    pub selected_apps: Vec<String>,
    /// Colour theme of the desktop window.
    pub theme: Theme,
    /// Local SOCKS5 port.
    pub socks_port: u16,
    /// Route through a TUN interface instead of SOCKS5 (Linux, root).
    pub tun: bool,
    /// Announce IPv6 to applications in TUN mode.
    pub ipv6: bool,
    /// TUN interface MTU.
    pub mtu: usize,
    /// Show the tray icon.
    pub tray: bool,
    /// Firewall mark of the system tunnel; probe sockets set it to bypass
    /// the tunnel.
    pub mark: u32,
    /// Override of the TUN firewall mark; `None` picks a free one at startup.
    pub tun_mark: Option<u32>,
    /// Override of the TUN routing table; `None` picks a free one at startup.
    pub tun_table: Option<u32>,
    /// Preconnect pool mode (`auto` default, `on`, `off`); `off` saves
    /// resources on metered/mobile links. Applied as the outbound
    /// factory's global override when the tunnel is built.
    pub preconnect: PreconnectMode,
    /// Network key -> remembered regime, in [`RegimeCache`]'s compact
    /// setting format. The key is an SSID, an operator or an interface name;
    /// entries are opaque strings so a malformed one is skipped, not fatal.
    pub regimes: BTreeMap<String, String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            hwid_mode: DEFAULT_HWID_MODE,
            hwid_value: DEFAULT_HWID.to_owned(),
            preset_value: String::new(),
            subscription_url: None,
            subscription_saved_at: None,
            subscription_user_agent: None,
            subscription_user_agents: BTreeMap::new(),
            subscription_update_interval_hours: None,
            subscription_last_fetched_at: None,
            subscription_next_refresh_at: None,
            subscription_refresh_failures: 0,
            apps_mode: AppsMode::All,
            selected_apps: Vec::new(),
            theme: Theme::default(),
            socks_port: DEFAULT_SOCKS_PORT,
            tun: true,
            ipv6: true,
            mtu: DEFAULT_MTU,
            tray: true,
            mark: TUNNEL_MARK,
            tun_mark: None,
            tun_table: None,
            preconnect: PreconnectMode::Auto,
            regimes: BTreeMap::new(),
        }
    }
}

impl Settings {
    /// Configuration root: `$SVWIN_CONFIG_DIR`, else `$XDG_CONFIG_HOME`,
    /// else `~/.config`.
    pub fn config_root() -> Option<PathBuf> {
        std::env::var_os(CONFIG_DIR_ENV)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("XDG_CONFIG_HOME")
                    .filter(|value| !value.is_empty())
                    .map(PathBuf::from)
            })
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
    }

    /// Directory of this application's settings.
    pub fn config_dir() -> Option<PathBuf> {
        Some(Self::config_root()?.join("svwin-desktop"))
    }

    /// Location of the settings file:
    /// `$SVWIN_CONFIG_DIR/svwin-desktop/settings.json`, else
    /// `$XDG_CONFIG_HOME/svwin-desktop/settings.json`, else
    /// `~/.config/svwin-desktop/settings.json`.
    pub fn config_path() -> Option<PathBuf> {
        Some(Self::config_dir()?.join(SETTINGS_FILE))
    }

    /// Settings file of the pre-unification GUI:
    /// `<root>/svwin/desktop-gui.json`.
    pub fn legacy_config_path() -> Option<PathBuf> {
        Some(
            Self::config_root()?
                .join("svwin")
                .join(LEGACY_SETTINGS_FILE),
        )
    }

    /// Default export path: `settings-export.json` next to the settings file.
    pub fn export_path() -> Option<PathBuf> {
        Self::config_path().map(|path| path.with_file_name("settings-export.json"))
    }

    /// Loads the settings from [`Self::config_path`], migrating the old GUI
    /// file once; never fails.
    pub fn load() -> Self {
        let Some(path) = Self::config_path() else {
            log::warn!("settings: no config directory, using defaults");
            return Self::default();
        };
        let legacy = Self::legacy_config_path();
        Self::load_with_migration(&path, legacy.as_deref())
    }

    /// Loads the settings from `path`; a missing or corrupt file gives defaults.
    pub fn load_from(path: &Path) -> Self {
        let document = Self::read_document(path);
        Self::from_loaded_document(&document, path)
    }

    /// Loads `path` and, when the legacy GUI file still exists, moves its
    /// values into the unified document and renames it to `.bak`.
    ///
    /// Only fields missing from the new file are taken from the legacy one,
    /// so a settings file already written by the CLI or a newer GUI is never
    /// overwritten by stale data.
    pub fn load_with_migration(path: &Path, legacy: Option<&Path>) -> Self {
        let mut document = Self::read_document(path);
        if let Some(legacy) = legacy
            && legacy.is_file()
        {
            match Self::migrate_legacy(&mut document, legacy) {
                Ok(()) => {
                    let settings = Self::from_loaded_document(&document, path);
                    if let Err(error) = settings.save_to(path) {
                        log::warn!(
                            "settings: cannot write the migrated settings {}: {error}",
                            path.display()
                        );
                        return settings;
                    }
                    let backup = legacy.with_file_name(format!("{LEGACY_SETTINGS_FILE}.bak"));
                    if let Err(error) = std::fs::rename(legacy, &backup) {
                        log::warn!(
                            "settings: cannot rename the old GUI settings {}: {error}",
                            legacy.display()
                        );
                    } else {
                        log::info!(
                            "settings: migrated {} to {}",
                            legacy.display(),
                            path.display()
                        );
                    }
                    return settings;
                }
                Err(error) => log::warn!(
                    "settings: cannot migrate the old GUI settings {}: {error}",
                    legacy.display()
                ),
            }
        }
        Self::from_loaded_document(&document, path)
    }

    /// Parses a loaded document and writes back a placeholder HWID migration.
    fn from_loaded_document(document: &serde_json::Value, path: &Path) -> Self {
        let placeholder = Self::has_placeholder_hwid(document);
        let settings = Self::from_document(document);
        if placeholder && let Err(error) = settings.save_to(path) {
            log::warn!(
                "settings: cannot save the auto HWID migration {}: {error}",
                path.display()
            );
        }
        settings
    }

    /// Whether the document stores a placeholder custom HWID.
    fn has_placeholder_hwid(document: &serde_json::Value) -> bool {
        let Some(hwid) = document.get("hwid") else {
            return false;
        };
        if hwid
            .get("mode")
            .and_then(serde_json::Value::as_str)
            .and_then(HwidChoice::parse)
            != Some(HwidChoice::Custom)
        {
            return false;
        }
        let value = hwid
            .get("value")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        !is_valid_hwid(value)
    }

    /// Reads a settings file as a JSON object; a missing or corrupt file is
    /// an empty document.
    fn read_document(path: &Path) -> serde_json::Value {
        // Only a regular file is a settings document: opening a FIFO or a
        // character device for reading blocks or streams forever, and the
        // settings path is user-controlled. The type is checked on the open
        // descriptor (see read_regular_file), so the path cannot be swapped
        // between the check and the read.
        let text = match read_regular_file(path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return serde_json::Value::Object(serde_json::Map::new());
            }
            Err(error) => {
                log::warn!("settings: cannot read {}: {error}", path.display());
                return serde_json::Value::Object(serde_json::Map::new());
            }
        };
        match serde_json::from_str(&text) {
            Ok(document @ serde_json::Value::Object(_)) => document,
            Ok(_) => {
                log::warn!("settings: {} is not a JSON object", path.display());
                serde_json::Value::Object(serde_json::Map::new())
            }
            Err(error) => {
                log::warn!("settings: corrupt {}: {error}", path.display());
                serde_json::Value::Object(serde_json::Map::new())
            }
        }
    }

    /// Copies the fields of the old GUI file that `document` does not have.
    fn migrate_legacy(document: &mut serde_json::Value, legacy: &Path) -> Result<(), String> {
        let text = read_regular_file(legacy).map_err(|error| error.to_string())?;
        let old: serde_json::Value =
            serde_json::from_str(&text).map_err(|error| format!("corrupt JSON: {error}"))?;
        let old = old
            .as_object()
            .ok_or_else(|| "expected a JSON object".to_owned())?;
        let object = document
            .as_object_mut()
            .ok_or_else(|| "expected a JSON object".to_owned())?;
        for key in [
            "theme",
            "socks_port",
            "tun",
            "ipv6",
            "mtu",
            "tray",
            "mark",
            "hwid",
        ] {
            if !object.contains_key(key)
                && let Some(value) = old.get(key)
            {
                object.insert(key.to_owned(), value.clone());
            }
        }
        // A subscription may already be saved as the pre-unification bare
        // string or as the current object: both mean "the new file has one".
        let has_subscription =
            object
                .get("subscription")
                .is_some_and(|subscription| match subscription {
                    serde_json::Value::String(url) => !url.trim().is_empty(),
                    other => other
                        .get("url")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|url| !url.trim().is_empty()),
                });
        if !has_subscription
            && let Some(url) = old
                .get("subscription")
                .and_then(serde_json::Value::as_str)
                .filter(|url| !url.trim().is_empty())
        {
            let saved_at = std::fs::metadata(legacy)
                .and_then(|metadata| metadata.modified())
                .ok()
                .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
                .map(|duration| duration.as_secs());
            object.insert(
                "subscription".to_owned(),
                serde_json::json!({"url": url, "saved_at": saved_at}),
            );
        }
        if !object.contains_key("tunnel")
            && let Some(apps) = old.get("apps").and_then(serde_json::Value::as_array)
        {
            let apps: Vec<serde_json::Value> = apps
                .iter()
                .filter(|app| app.as_str().is_some_and(|name| !name.trim().is_empty()))
                .cloned()
                .collect();
            object.insert(
                "tunnel".to_owned(),
                serde_json::json!({
                    "apps_mode": if apps.is_empty() { "all" } else { "selected" },
                    "apps": apps,
                }),
            );
        }
        Ok(())
    }

    /// Reads fields one by one: a missing or invalid field keeps its default.
    pub fn from_document(document: &serde_json::Value) -> Self {
        let default = Self::default();
        let mut settings = default.clone();
        if let Some(hwid) = document.get("hwid") {
            if let Some(mode) = hwid.get("mode").and_then(serde_json::Value::as_str) {
                settings.hwid_mode = HwidChoice::parse(mode).unwrap_or(default.hwid_mode);
            }
            if let Some(value) = hwid.get("value").and_then(serde_json::Value::as_str) {
                settings.hwid_value = value.to_owned();
            }
            if let Some(value) = hwid.get("preset").and_then(serde_json::Value::as_str) {
                settings.preset_value = value.to_owned();
            }
        }
        if settings.hwid_mode == HwidChoice::Custom && !is_valid_hwid(&settings.hwid_value) {
            log::warn!(
                "settings: custom HWID is a placeholder ({} chars); switching to auto",
                settings.hwid_value.trim().chars().count()
            );
            settings.hwid_mode = HwidChoice::Auto;
        }
        if let Some(subscription) = document.get("subscription") {
            if let Some(url) = subscription.get("url").and_then(serde_json::Value::as_str) {
                let url = url.trim();
                if !url.is_empty() {
                    settings.subscription_url = Some(url.to_owned());
                }
            }
            settings.subscription_saved_at = subscription
                .get("saved_at")
                .and_then(serde_json::Value::as_u64);
            if let Some(agent) = subscription
                .get("user_agent")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|agent| !agent.is_empty())
            {
                settings.subscription_user_agent = Some(agent.to_owned());
            }
            settings.subscription_update_interval_hours = subscription
                .get("update_interval_hours")
                .and_then(serde_json::Value::as_u64)
                .and_then(|hours| u32::try_from(hours).ok());
            settings.subscription_last_fetched_at = subscription
                .get("last_fetched_at")
                .and_then(serde_json::Value::as_u64);
            settings.subscription_next_refresh_at = subscription
                .get("next_refresh_at")
                .and_then(serde_json::Value::as_u64);
            settings.subscription_refresh_failures = subscription
                .get("refresh_failures")
                .and_then(serde_json::Value::as_u64)
                .and_then(|failures| u32::try_from(failures).ok())
                .unwrap_or_default();
            if let Some(agents) = subscription
                .get("user_agents")
                .and_then(serde_json::Value::as_object)
            {
                for (host, agent) in agents {
                    let host = host.trim().to_ascii_lowercase();
                    let agent = agent.as_str().map(str::trim).unwrap_or_default();
                    if !host.is_empty() && !agent.is_empty() {
                        settings
                            .subscription_user_agents
                            .insert(host, agent.to_owned());
                    }
                }
            }
        }
        if let Some(tunnel) = document.get("tunnel") {
            if let Some(mode) = tunnel.get("apps_mode").and_then(serde_json::Value::as_str) {
                settings.apps_mode = AppsMode::parse(mode).unwrap_or(default.apps_mode);
            }
            if let Some(apps) = tunnel.get("apps").and_then(serde_json::Value::as_array) {
                let names = apps
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(str::to_owned);
                settings.set_selected_apps(names);
            }
        }
        // The pre-unification GUI format kept these at the top level.
        if settings.subscription_url.is_none()
            && let Some(url) = document
                .get("subscription")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|url| !url.is_empty())
        {
            settings.subscription_url = Some(url.to_owned());
        }
        if document.get("tunnel").is_none()
            && let Some(apps) = document.get("apps").and_then(serde_json::Value::as_array)
        {
            let names: Vec<String> = apps
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned)
                .collect();
            if !names.is_empty() {
                settings.set_selected_apps(names);
                settings.apps_mode = AppsMode::Selected;
            }
        }
        if let Some(theme) = document
            .get("theme")
            .and_then(serde_json::Value::as_str)
            .and_then(Theme::parse)
        {
            settings.theme = theme;
        }
        if let Some(port) = document
            .get("socks_port")
            .and_then(serde_json::Value::as_u64)
            .and_then(|port| u16::try_from(port).ok())
            .filter(|port| *port != 0)
        {
            settings.socks_port = port;
        }
        if let Some(mtu) = document
            .get("mtu")
            .and_then(serde_json::Value::as_u64)
            .and_then(|mtu| usize::try_from(mtu).ok())
            .filter(|mtu| (MIN_MTU..=MAX_MTU).contains(mtu))
        {
            settings.mtu = mtu;
        }
        if let Some(mark) = document
            .get("mark")
            .and_then(serde_json::Value::as_u64)
            .and_then(|mark| u32::try_from(mark).ok())
        {
            settings.mark = mark;
        }
        for (key, target) in [
            ("tun_mark", &mut settings.tun_mark),
            ("tun_table", &mut settings.tun_table),
        ] {
            if let Some(value) = document
                .get(key)
                .and_then(serde_json::Value::as_u64)
                .and_then(|value| u32::try_from(value).ok())
                .filter(|value| *value != 0)
            {
                *target = Some(value);
            }
        }
        let flag = |key: &str, fallback: bool| {
            document
                .get(key)
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(fallback)
        };
        settings.tun = flag("tun", default.tun);
        settings.ipv6 = flag("ipv6", default.ipv6);
        settings.tray = flag("tray", default.tray);
        if let Some(mode) = document
            .get("preconnect")
            .and_then(serde_json::Value::as_str)
            .and_then(PreconnectMode::parse)
        {
            settings.preconnect = mode;
        }
        if let Some(regimes) = document
            .get("regimes")
            .and_then(serde_json::Value::as_object)
        {
            for (key, value) in regimes {
                if let Some(value) = value.as_str().filter(|value| !value.is_empty()) {
                    settings.regimes.insert(key.clone(), value.to_owned());
                }
            }
        }
        settings
    }

    /// Saves the settings to [`Self::config_path`].
    ///
    /// # Errors
    ///
    /// [`SettingsError::Io`] when the directory or the file cannot be written.
    pub fn save(&self) -> Result<(), SettingsError> {
        let path = Self::config_path().ok_or_else(|| SettingsError::Io {
            path: SETTINGS_FILE.to_owned(),
            source: io::Error::new(io::ErrorKind::NotFound, "no config directory"),
        })?;
        self.save_to(&path)
    }

    /// Saves the settings to `path` atomically, preserving unknown fields.
    ///
    /// # Errors
    ///
    /// [`SettingsError::Io`] on any filesystem error.
    pub fn save_to(&self, path: &Path) -> Result<(), SettingsError> {
        let mut document = read_regular_file(path)
            .ok()
            .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
            .filter(serde_json::Value::is_object)
            .unwrap_or_else(|| serde_json::Value::Object(serde_json::Map::new()));
        let object = document
            .as_object_mut()
            .ok_or_else(|| SettingsError::Invalid("expected a JSON object".to_owned()))?;
        object.insert(
            "hwid".to_owned(),
            serde_json::json!({
                "mode": self.hwid_mode.as_str(),
                "value": self.hwid_value,
                "preset": self.preset_value,
            }),
        );
        object.insert(
            "subscription".to_owned(),
            serde_json::json!({
                "url": self.subscription_url,
                "saved_at": self.subscription_saved_at,
                "user_agent": self.subscription_user_agent,
                "user_agents": self.subscription_user_agents,
                "update_interval_hours": self.subscription_update_interval_hours,
                "last_fetched_at": self.subscription_last_fetched_at,
                "next_refresh_at": self.subscription_next_refresh_at,
                "refresh_failures": self.subscription_refresh_failures,
            }),
        );
        object.insert(
            "tunnel".to_owned(),
            serde_json::json!({
                "apps_mode": self.apps_mode.as_str(),
                "apps": self.selected_apps,
            }),
        );
        // GUI window and network preferences, kept in the same document.
        object.insert(
            "theme".to_owned(),
            serde_json::Value::String(self.theme.as_str().to_owned()),
        );
        object.insert("socks_port".to_owned(), serde_json::json!(self.socks_port));
        object.insert("tun".to_owned(), serde_json::json!(self.tun));
        object.insert("ipv6".to_owned(), serde_json::json!(self.ipv6));
        object.insert("mtu".to_owned(), serde_json::json!(self.mtu));
        object.insert("tray".to_owned(), serde_json::json!(self.tray));
        object.insert("mark".to_owned(), serde_json::json!(self.mark));
        object.insert("tun_mark".to_owned(), serde_json::json!(self.tun_mark));
        object.insert("tun_table".to_owned(), serde_json::json!(self.tun_table));
        object.insert(
            "preconnect".to_owned(),
            serde_json::json!(self.preconnect.as_str()),
        );
        object.insert("regimes".to_owned(), serde_json::json!(self.regimes));
        // Pre-unification key: the canonical copy lives under `tunnel`.
        object.remove("apps");
        Self::write_document(path, &document)
    }

    /// Saves one network's regime without loading or rewriting the rest of
    /// the settings from memory: the document is re-read, the `regimes`
    /// object is replaced, everything else is preserved.
    ///
    /// # Errors
    ///
    /// [`SettingsError::Io`] on any filesystem error.
    pub fn save_regime_cache(path: &Path, cache: &RegimeCache) -> Result<(), SettingsError> {
        let mut document = Self::read_document(path);
        let object = document
            .as_object_mut()
            .ok_or_else(|| SettingsError::Invalid("expected a JSON object".to_owned()))?;
        let regimes = serde_json::to_value(cache.to_settings())
            .map_err(|error| SettingsError::Invalid(error.to_string()))?;
        object.insert("regimes".to_owned(), regimes);
        Self::write_document(path, &document)
    }

    /// Serialises `document` and writes it to `path` atomically with owner-only
    /// permissions.
    fn write_document(path: &Path, document: &serde_json::Value) -> Result<(), SettingsError> {
        let text = serde_json::to_string_pretty(document)
            .map_err(|error| SettingsError::Invalid(error.to_string()))?;
        if let Some(parent) = path.parent() {
            create_private_dir(parent).map_err(|error| SettingsError::Io {
                path: parent.display().to_string(),
                source: error,
            })?;
        }
        let (temporary, written) = {
            // The temporary name is predictable (pid + counter): create it
            // exclusively so a file pre-created there by someone else - a
            // symlink or hardlink in a shared directory - is never followed
            // or reused, and retry with a fresh name on collision.
            let mut attempts = 0u32;
            loop {
                let candidate = temporary_sibling(path);
                match write_private(&candidate, &text) {
                    Ok(file) => break (candidate, file),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists && attempts < 8 => {
                        attempts += 1;
                    }
                    Err(error) => {
                        return Err(SettingsError::Io {
                            path: candidate.display().to_string(),
                            source: error,
                        });
                    }
                }
            }
        };
        // The identity is taken from the descriptor this process wrote
        // through, not from the path: the handoff may only chown this inode.
        // `fstat` of an open descriptor does not fail in practice; if it
        // ever did, the handoff falls back to its type and link checks.
        #[cfg(unix)]
        let identity = {
            use std::os::unix::fs::MetadataExt as _;
            written
                .metadata()
                .ok()
                .map(|metadata| (metadata.dev(), metadata.ino()))
        };
        #[cfg(not(unix))]
        let identity = {
            let _ = &written;
            None
        };
        drop(written);
        if let Err(error) = std::fs::rename(&temporary, path) {
            let _ = std::fs::remove_file(&temporary);
            return Err(SettingsError::Io {
                path: path.display().to_string(),
                source: error,
            });
        }
        sync_parent(path);
        hand_to_invoking_user(path, identity);
        Ok(())
    }

    /// SOCKS5 listen address.
    pub fn socks_addr(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.socks_port)
    }

    /// Subscription source as the GUI shows it (empty when none is saved).
    pub fn subscription_text(&self) -> &str {
        self.subscription_url.as_deref().unwrap_or_default()
    }

    /// Checks the ranges the engine can actually use.
    ///
    /// # Errors
    ///
    /// A human-readable message naming the first invalid field.
    pub fn validate(&self) -> Result<(), String> {
        if self.socks_port == 0 {
            return Err("порт SOCKS5 должен быть в диапазоне 1..=65535".to_owned());
        }
        if !(MIN_MTU..=MAX_MTU).contains(&self.mtu) {
            return Err(format!("MTU должен быть в диапазоне {MIN_MTU}..={MAX_MTU}"));
        }
        Ok(())
    }

    /// Restores the GUI defaults in place, keeping the identity, the saved
    /// subscription and the application selection.
    pub fn reset(&mut self) {
        let default = Self::default();
        self.theme = default.theme;
        self.socks_port = default.socks_port;
        self.tun = default.tun;
        self.ipv6 = default.ipv6;
        self.mtu = default.mtu;
        self.tray = default.tray;
        self.mark = default.mark;
        self.tun_mark = default.tun_mark;
        self.tun_table = default.tun_table;
    }

    /// Parses an exported settings file strictly: the GUI fields must be
    /// present and valid, and unknown fields are rejected.
    ///
    /// # Errors
    ///
    /// A human-readable message for invalid JSON, a missing or unknown field,
    /// a wrong value type or an out-of-range value.
    pub fn from_json(text: &str) -> Result<Self, String> {
        const KEYS: [&str; 15] = [
            "theme",
            "socks_port",
            "tun",
            "ipv6",
            "mtu",
            "tray",
            "subscription",
            "apps",
            "hwid",
            "tunnel",
            "mark",
            "tun_mark",
            "tun_table",
            "preconnect",
            "regimes",
        ];
        const REQUIRED: [&str; 6] = ["theme", "socks_port", "tun", "ipv6", "mtu", "tray"];
        let document: serde_json::Value =
            serde_json::from_str(text).map_err(|error| format!("некорректный JSON: {error}"))?;
        let object = document
            .as_object()
            .ok_or_else(|| "ожидается JSON-объект настроек".to_owned())?;
        if let Some(key) = object.keys().find(|key| !KEYS.contains(&key.as_str())) {
            return Err(format!("неизвестное поле: {key}"));
        }
        if let Some(key) = REQUIRED.iter().find(|key| !object.contains_key(**key)) {
            return Err(format!("отсутствует поле: {key}"));
        }
        if object["theme"].as_str().and_then(Theme::parse).is_none() {
            return Err("theme: ожидается dark, light или system".to_owned());
        }
        if object["socks_port"]
            .as_u64()
            .and_then(|port| u16::try_from(port).ok())
            .filter(|port| *port != 0)
            .is_none()
        {
            return Err("socks_port: целое число 1..=65535".to_owned());
        }
        match object["mtu"].as_u64() {
            Some(mtu) if (MIN_MTU as u64..=MAX_MTU as u64).contains(&mtu) => {}
            Some(_) => {
                return Err(format!("mtu: целое число {MIN_MTU}..={MAX_MTU}"));
            }
            None => return Err("mtu: целое число".to_owned()),
        }
        for key in ["tun", "ipv6", "tray"] {
            if object[key].as_bool().is_none() {
                return Err(format!("{key}: ожидается true или false"));
            }
        }
        if let Some(subscription) = object.get("subscription")
            && !subscription.is_string()
            && !subscription.is_object()
        {
            return Err("subscription: ожидается строка или объект".to_owned());
        }
        if let Some(apps) = object.get("apps")
            && apps
                .as_array()
                .is_none_or(|items| items.iter().any(|item| !item.is_string()))
        {
            return Err("apps: ожидаются строки".to_owned());
        }
        if let Some(mark) = object.get("mark")
            && mark.as_u64().is_none()
        {
            return Err("mark: ожидается целое число".to_owned());
        }
        // These two are written by the GUI's own export (`save_to`), so the
        // strict import must accept them with the same shapes the loader
        // understands: one regime name per transport and a preconnect mode.
        if let Some(preconnect) = object.get("preconnect")
            && preconnect
                .as_str()
                .and_then(PreconnectMode::parse)
                .is_none()
        {
            return Err("preconnect: ожидается auto, on или off".to_owned());
        }
        if let Some(regimes) = object.get("regimes")
            && regimes
                .as_object()
                .is_none_or(|entries| entries.values().any(|value| !value.is_string()))
        {
            return Err("regimes: ожидается объект строк".to_owned());
        }
        for key in ["tun_mark", "tun_table"] {
            // The export writes `null` for the unset option; that is "absent",
            // not an out-of-range value.
            if let Some(value) = object.get(key)
                && !value.is_null()
                && value
                    .as_u64()
                    .is_none_or(|value| value == 0 || value > u64::from(u32::MAX))
            {
                return Err(format!("{key}: целое число 1..={}", u32::MAX));
            }
        }
        for key in ["hwid", "tunnel"] {
            if let Some(value) = object.get(key)
                && !value.is_object()
            {
                return Err(format!("{key}: ожидается объект"));
            }
        }
        if let Some(hwid) = object.get("hwid")
            && let Some(mode) = hwid.get("mode")
        {
            let Some(mode) = mode.as_str().and_then(HwidChoice::parse) else {
                return Err("hwid.mode: ожидается auto, custom или preset".to_owned());
            };
            match mode {
                HwidChoice::Auto => {}
                HwidChoice::Custom => {
                    let value = hwid
                        .get("value")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default();
                    if !is_valid_hwid(value) {
                        return Err(format!(
                            "hwid.value: ожидается {HWID_MIN_LEN}..={HWID_MAX_LEN} hex-символов"
                        ));
                    }
                }
                HwidChoice::Preset => {
                    let preset = hwid
                        .get("preset")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default();
                    if preset.trim().is_empty() {
                        return Err("hwid.preset: пустое значение".to_owned());
                    }
                }
            }
        }
        let settings = Self::from_document(&document);
        settings.validate()?;
        Ok(settings)
    }

    /// Reads and strictly validates settings from `path`.
    ///
    /// # Errors
    ///
    /// An I/O error, or any error from [`Self::from_json`].
    pub fn import_from(path: &Path) -> Result<Self, String> {
        // An explicitly supplied path may be a symlink, but it must still be a
        // regular file checked on the open descriptor: read_to_string on a
        // FIFO or a device blocks forever, and an unbounded regular file is
        // read whole (same limit as the settings path).
        let text = read_regular_file_following(path)
            .map_err(|error| format!("не удалось прочитать {}: {error}", path.display()))?;
        Self::from_json(&text)
    }

    /// Identity configuration for the current HWID mode.
    pub fn hwid_identity(&self) -> IdentityConfig {
        IdentityConfig {
            mode: self.hwid_mode.identity_mode(),
            custom_value: Some(self.hwid_value.clone()),
            preset_value: Some(self.preset_value.clone()),
        }
    }

    /// Resolves the HWID using the machine id of this host.
    ///
    /// # Errors
    ///
    /// [`SettingsError`] when the selected value is missing or empty.
    pub fn resolve_hwid(&self) -> Result<Hwid, SettingsError> {
        self.resolve_hwid_with(config::machine_id().as_deref())
    }

    /// Resolves the HWID with an explicit machine id (tests, embeddings).
    ///
    /// In [`HwidChoice::Auto`] mode a missing machine id is reported as
    /// [`SettingsError::MissingMachineId`] instead of the Android-oriented
    /// identity error.
    ///
    /// # Errors
    ///
    /// See [`Self::resolve_hwid`].
    pub fn resolve_hwid_with(&self, machine_id: Option<&str>) -> Result<Hwid, SettingsError> {
        if self.hwid_mode == HwidChoice::Auto {
            let Some(machine_id) = machine_id.filter(|value| !value.trim().is_empty()) else {
                return Err(SettingsError::MissingMachineId);
            };
            let identity = IdentityConfig {
                mode: HwidMode::Custom,
                custom_value: Some(auto_hwid(machine_id)),
                preset_value: None,
            };
            return Ok(svwin_identity::resolve(&identity, None)?);
        }
        Ok(svwin_identity::resolve(&self.hwid_identity(), None)?)
    }

    /// Current HWID with the middle masked, or `None` when it cannot be
    /// resolved. Intended for the GUI.
    pub fn masked_hwid(&self) -> Option<String> {
        self.resolve_hwid()
            .ok()
            .map(|hwid| mask_hwid(hwid.as_str()))
    }

    /// The HWID that will actually be sent, unmasked. The GUI must mask it
    /// before showing it.
    pub fn effective_hwid(&self) -> Result<String, SettingsError> {
        self.resolve_hwid().map(|hwid| hwid.as_str().to_owned())
    }

    /// Switches to [`HwidChoice::Auto`] ("reset to auto" button).
    pub fn reset_hwid_to_auto(&mut self) {
        self.hwid_mode = HwidChoice::Auto;
    }

    /// Fills the HWID of [`config::LoadOptions`] when no explicit value is
    /// given.
    ///
    /// The GUI calls this before [`config::load`] / [`config::load_saved`], so
    /// the saved HWID reaches the subscription request without the GUI knowing
    /// about identity modes.
    ///
    /// # Errors
    ///
    /// [`SettingsError`] when the saved HWID cannot be resolved.
    pub fn with_hwid(
        &self,
        mut options: config::LoadOptions,
    ) -> Result<config::LoadOptions, SettingsError> {
        if options.hwid.is_none() && options.hwid_file.is_none() {
            options.hwid = Some(self.effective_hwid()?);
        }
        Ok(options)
    }

    /// [`Self::with_hwid`] with the default load options plus the saved
    /// subscription `User-Agent` preference and per-host agent cache.
    ///
    /// # Errors
    ///
    /// See [`Self::with_hwid`].
    pub fn load_options(&self) -> Result<config::LoadOptions, SettingsError> {
        let mut options = self.with_hwid(config::LoadOptions::default())?;
        options.user_agent = self.subscription_user_agent.clone();
        options.user_agents = self.subscription_user_agents.clone();
        Ok(options)
    }

    /// Host part of a subscription URL, lowercased.
    pub fn url_host(url: &str) -> Option<String> {
        url::Url::parse(url.trim())
            .ok()
            .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
    }

    /// `User-Agent` remembered for the host of `url`.
    pub fn subscription_agent_for(&self, url: &str) -> Option<&str> {
        let host = Self::url_host(url)?;
        self.subscription_user_agents.get(&host).map(String::as_str)
    }

    /// Remembers the agent a provider accepted for the host of `url`.
    ///
    /// Returns `true` when the stored value changed, so callers save the file
    /// only when needed.
    pub fn remember_subscription_agent(&mut self, url: &str, agent: &str) -> bool {
        let Some(host) = Self::url_host(url) else {
            return false;
        };
        let agent = agent.trim();
        if agent.is_empty() {
            return false;
        }
        let previous = self.subscription_user_agents.insert(host, agent.to_owned());
        previous.as_deref() != Some(agent)
    }

    /// Sets the custom value and selects [`HwidChoice::Custom`].
    ///
    /// # Errors
    ///
    /// [`SettingsError::InvalidHwid`] when the value is a placeholder: empty,
    /// shorter than [`HWID_MIN_LEN`], longer than [`HWID_MAX_LEN`] or not hex.
    /// The error message masks the value.
    pub fn set_custom_hwid(&mut self, value: impl Into<String>) -> Result<(), SettingsError> {
        let value = value.into();
        let trimmed = value.trim();
        if !is_valid_hwid(trimmed) {
            return Err(SettingsError::InvalidHwid(format!(
                "нужен идентификатор из {HWID_MIN_LEN}..={HWID_MAX_LEN} hex-символов, получено «{}»",
                mask_hwid(trimmed)
            )));
        }
        self.hwid_value = trimmed.to_owned();
        self.hwid_mode = HwidChoice::Custom;
        Ok(())
    }

    /// Sets the preset value and selects [`HwidChoice::Preset`].
    pub fn set_preset_hwid(&mut self, value: impl Into<String>) {
        self.preset_value = value.into();
        self.hwid_mode = HwidChoice::Preset;
    }

    /// Remembers a subscription source.
    ///
    /// Returns `true` when the source was stored: only `http(s)` URLs and
    /// share links are remembered, so an inline JSON document never
    /// overwrites the subscription.
    pub fn remember_subscription(&mut self, source: &str) -> bool {
        let source = source.trim();
        if source.is_empty()
            || (!config::is_subscription_url(source) && !config::is_share_link(source))
        {
            return false;
        }
        self.subscription_url = Some(source.to_owned());
        // A different source invalidates the previous source's refresh
        // schedule; the next successful fetch records a fresh one.
        self.subscription_update_interval_hours = None;
        self.subscription_last_fetched_at = None;
        self.subscription_next_refresh_at = None;
        self.subscription_refresh_failures = 0;
        self.subscription_saved_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|duration| duration.as_secs());
        true
    }

    /// Saved subscription source.
    ///
    /// # Errors
    ///
    /// [`SettingsError::NoSavedSubscription`] when none was stored.
    pub fn subscription(&self) -> Result<&str, SettingsError> {
        self.subscription_url
            .as_deref()
            .filter(|url| !url.trim().is_empty())
            .ok_or(SettingsError::NoSavedSubscription)
    }

    /// Application names the TUN interface must carry.
    ///
    /// [`AppsMode::All`] gives an empty list (the caller then builds a full
    /// tunnel); [`AppsMode::Selected`] gives the saved names and fails when the
    /// list is empty, so a misconfigured split tunnel never silently turns into
    /// a full one.
    ///
    /// # Errors
    ///
    /// [`SettingsError::EmptyAppSelection`] for an empty selection.
    pub fn tunnel_apps(&self) -> Result<Vec<String>, SettingsError> {
        match self.apps_mode {
            AppsMode::All => Ok(Vec::new()),
            AppsMode::Selected => {
                if self.selected_apps.is_empty() {
                    Err(SettingsError::EmptyAppSelection)
                } else {
                    Ok(self.selected_apps.clone())
                }
            }
        }
    }

    /// Replaces the saved application list: trimmed, deduplicated, sorted.
    pub fn set_selected_apps<I, S>(&mut self, apps: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut names: Vec<String> = apps
            .into_iter()
            .map(|app| app.as_ref().trim().to_owned())
            .filter(|app| !app.is_empty())
            .collect();
        names.sort();
        names.dedup();
        names.truncate(MAX_SELECTED_APPS);
        self.selected_apps = names;
    }

    /// Whether `comm` is selected.
    pub fn is_app_selected(&self, comm: &str) -> bool {
        self.selected_apps.iter().any(|app| app == comm)
    }
}

/// Opens `path` for reading and keeps it only when the open descriptor is a
/// regular file.
///
/// The type is decided on the descriptor that is read, not with a separate
/// `metadata` call: between a `metadata` check and `open` the path can be
/// swapped for a FIFO and the open would block forever. `O_NOFOLLOW` refuses
/// a symlink at the path itself (a symlink in a parent directory is still
/// followed); `O_NONBLOCK` makes an open of a FIFO return so it can be
/// rejected instead of waiting for a writer.
fn open_regular(path: &Path) -> io::Result<std::fs::File> {
    open_regular_with(path, true)
}

/// Like [`open_regular`], but a symlink at the path itself is followed.
///
/// Explicitly user-supplied paths (`--config`) are exempt from `O_NOFOLLOW`:
/// a symlink is a normal way to name a configuration file. The descriptor is
/// still checked and read, so a path swapped for a FIFO cannot block the open.
pub(crate) fn open_regular_following(path: &Path) -> io::Result<std::fs::File> {
    open_regular_with(path, false)
}

fn open_regular_with(path: &Path, no_follow: bool) -> io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let follow_flag = if no_follow { libc::O_NOFOLLOW } else { 0 };
        options.custom_flags(libc::O_NONBLOCK | follow_flag);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(file)
}

/// Reads `path` as UTF-8 text through [`open_regular`]: the file that was
/// checked is the file that is read, with no path lookup in between.
pub(crate) fn read_regular_file(path: &Path) -> io::Result<String> {
    use std::io::Read as _;
    let mut text = String::new();
    open_regular(path)?.read_to_string(&mut text)?;
    Ok(text)
}

/// [`read_regular_file`] for an explicitly supplied path: a symlink at the
/// path is followed, the file type is still checked on the descriptor.
pub(crate) fn read_regular_file_following(path: &Path) -> io::Result<String> {
    use std::io::Read as _;
    let mut text = String::new();
    open_regular_following(path)?.read_to_string(&mut text)?;
    Ok(text)
}

/// Creates `dir` and its missing ancestors, owner-only (`0700`) when the
/// platform has Unix modes.
///
/// Only the directories this call creates get the mode: an existing directory
/// is left as it is. The path comes from the caller (`--settings
/// /some/dir/settings.json`), so a save must never change the mode of a
/// directory it did not create - as root, `chmod` through a symlinked parent
/// would tighten an unrelated directory of the system. The settings file
/// itself is always `0600`, so secrets stay protected in a shared directory.
pub(crate) fn create_private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

/// Next value of the process-wide temporary-file counter.
fn next_temp_id() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// Unique sibling path for the temporary file of an atomic write to `path`.
///
/// The pid separates processes and the counter separates threads of one
/// process: the GUI, the engine and the subscription refresher all save the
/// settings, and a shared name let one thread rename the file another was
/// still writing (torn document or a spurious rename error).
pub(crate) fn temporary_sibling(path: &Path) -> std::path::PathBuf {
    let name = path
        .file_name()
        .map_or_else(|| SETTINGS_FILE.into(), |name| name.to_string_lossy());
    path.with_file_name(format!(
        ".{name}.tmp.{}.{}",
        std::process::id(),
        next_temp_id()
    ))
}

/// Flushes the directory entry of a freshly renamed file, so the rename
/// itself survives a crash (the file contents are synced by the writer).
fn sync_parent(path: &Path) {
    let Some(parent) = path.parent() else {
        return;
    };
    match std::fs::File::open(parent) {
        Ok(dir) => {
            if let Err(error) = dir.sync_all() {
                log::debug!("cannot sync {}: {error}", parent.display());
            }
        }
        Err(error) => log::debug!("cannot open {} for sync: {error}", parent.display()),
    }
}

/// Writes a settings file readable only by its owner: it carries the HWID and
/// the subscription URL with its token. Returns the open descriptor so the
/// caller knows which inode it wrote.
fn write_private(path: &Path, text: &str) -> io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        // `create_new`: the temporary name is predictable, so an existing
        // file at it (an attacker's symlink or hardlink in a shared
        // directory) must make the open fail, never be followed or reused.
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(text.as_bytes())?;
        // The rename that follows is atomic for a reader only when the bytes
        // are already on disk; without this a crash can leave an empty or
        // partial document under the final name.
        file.sync_all()?;
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        file.write_all(text.as_bytes())?;
        Ok(file)
    }
}

/// Hands a file written by the privileged TUN helper (`sudo`) back to the user
/// that invoked it, so the GUI can keep saving it.
///
/// The settings directory belongs to the invoking user: between the `rename`
/// that installs the file and this call they can replace the path with a
/// symlink (or a hardlink to a file they must not own). A path-based `chown`
/// follows the symlink and would hand over an arbitrary file. The path is
/// therefore opened once - the parent directory is pinned first, the final
/// component is opened relative to it without following a symlink - and the
/// descriptor is checked to be the single-link regular file this process
/// wrote; the ownership change is `fchown` on that descriptor.
///
/// `expected` is the `(device, inode)` of the written file, when known.
fn hand_to_invoking_user(path: &Path, expected: Option<(u64, u64)>) {
    #[cfg(target_os = "linux")]
    {
        let Some((uid, gid)) = invoking_user() else {
            return;
        };
        hand_to_invoking_user_as(path, uid, gid, expected);
    }
}

/// The user that invoked the privileged helper through `sudo`, if any.
#[cfg(target_os = "linux")]
fn invoking_user() -> Option<(libc::uid_t, libc::gid_t)> {
    let uid = std::env::var("SUDO_UID")
        .ok()
        .and_then(|value| value.parse::<libc::uid_t>().ok());
    let gid = std::env::var("SUDO_GID")
        .ok()
        .and_then(|value| value.parse::<libc::gid_t>().ok());
    match (uid, gid) {
        (Some(uid), Some(gid)) => Some((uid, gid)),
        _ => None,
    }
}

/// [`hand_to_invoking_user`] with an explicit owner: changes the ownership of
/// the file at `path` only when it is a regular single-link file (and, when
/// `expected` is given, the very inode named by it).
#[cfg(target_os = "linux")]
fn hand_to_invoking_user_as(
    path: &Path,
    uid: libc::uid_t,
    gid: libc::gid_t,
    expected: Option<(u64, u64)>,
) {
    use std::os::unix::fs::MetadataExt as _;
    use std::os::unix::io::AsRawFd as _;
    let file = match open_without_following(path) {
        Ok(file) => file,
        Err(error) => {
            log::debug!("cannot open {} for chown: {error}", path.display());
            return;
        }
    };
    let Ok(metadata) = file.metadata() else {
        return;
    };
    if !metadata.is_file() || metadata.nlink() != 1 {
        log::debug!(
            "refusing to chown {}: not a single-link regular file",
            path.display()
        );
        return;
    }
    if let Some(expected) = expected
        && (metadata.dev(), metadata.ino()) != expected
    {
        log::debug!(
            "refusing to chown {}: it is not the file that was written",
            path.display()
        );
        return;
    }
    // SAFETY: `file` owns a valid descriptor for the whole call; `fchown`
    // only reads it and does not retain anything.
    let result = unsafe { libc::fchown(file.as_raw_fd(), uid, gid) };
    if result != 0 {
        log::debug!(
            "cannot chown {}: {}",
            path.display(),
            io::Error::last_os_error()
        );
    } else if let Err(error) = file.sync_all() {
        // Ownership is metadata of the same inode: flush it so a crash after
        // the rename cannot leave the file owned by root.
        log::debug!("cannot sync {} after chown: {error}", path.display());
    }
}

/// Opens `path` for reading without following a symlink at the final
/// component.
///
/// The parent directory is opened once and the name is resolved with `openat`
/// relative to that descriptor: a parent path swapped for a symlink after the
/// open cannot redirect the lookup. A symlinked parent is still followed (a
/// config directory under a symlink is legitimate).
#[cfg(target_os = "linux")]
fn open_without_following(path: &Path) -> io::Result<std::fs::File> {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::os::unix::io::{AsRawFd as _, FromRawFd as _};
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the path has no file name"))?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let directory = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(parent)?;
    let name = std::ffi::CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in the file name"))?;
    // SAFETY: `directory` owns a valid descriptor and `name` is a valid
    // NUL-terminated string for the whole call; `openat` retains neither.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by `openat` and has no other owner.
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

/// Masks the middle of a HWID for display.
///
/// At most the first two and the last two characters stay visible; short
/// values keep a single character on each side, so the mask never reveals the
/// whole value.
pub fn mask_hwid(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    let length = chars.len();
    if length == 0 {
        return String::new();
    }
    if length <= 2 {
        return "•".repeat(length);
    }
    if length <= 8 {
        let mut masked = String::new();
        masked.push(chars[0]);
        masked.push_str(&"•".repeat(length - 2));
        masked.push(chars[length - 1]);
        return masked;
    }
    let head: String = chars[..2].iter().collect();
    let tail: String = chars[length - 2..].iter().collect();
    format!("{head}••••••{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "svwin-desktop-settings-{}-{name}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        dir.join(SETTINGS_FILE)
    }

    const TEST_HWID: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn regime_cache_round_trips_and_merges_into_settings() {
        use svwin_transport::regime::{
            CachedRegime, DeviceClass, LossClass, Regime, RegimeCache, RttClass,
        };

        let path = temp_path("regimes");
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        let mut settings = Settings::default();
        settings.regimes.insert(
            "wifi:home".to_owned(),
            "desktop-high-lossy;rtt=210;loss=32;at=1000".to_owned(),
        );
        settings.save_to(&path).expect("save");
        assert_eq!(Settings::load_from(&path).regimes, settings.regimes);

        // A cache-only save replaces the regimes object and keeps the rest.
        let mut cache = RegimeCache::new();
        cache.insert(
            "cell:op",
            CachedRegime {
                regime: Regime::new(DeviceClass::Phone, RttClass::High, LossClass::Lossy),
                rtt_ms: 220,
                loss_permille: 30,
                updated_unix: 2000,
            },
        );
        Settings::save_regime_cache(&path, &cache).expect("save cache");
        let document: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
        assert_eq!(
            document["regimes"]["cell:op"],
            "phone-high-lossy;rtt=220;loss=30;at=2000"
        );
        assert!(document["hwid"].is_object(), "other fields survive");
        let reloaded = Settings::load_from(&path);
        assert_eq!(reloaded.regimes.len(), 1);
        assert_eq!(
            reloaded.regimes.get("cell:op").map(String::as_str),
            Some("phone-high-lossy;rtt=220;loss=30;at=2000")
        );
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn defaults_are_auto_with_a_valid_machine_hwid() {
        let settings = Settings::default();
        assert_eq!(settings.hwid_mode, HwidChoice::Auto);
        assert!(settings.hwid_value.is_empty());
        assert!(settings.preset_value.is_empty());
        assert_eq!(settings.apps_mode, AppsMode::All);
        let hwid = settings
            .resolve_hwid_with(Some("0123456789abcdef0123456789abcdef"))
            .expect("auto");
        assert_eq!(hwid.as_str(), "0123456789abcdef0123456789abcdef");
    }

    #[test]
    fn auto_is_stable_and_valid_for_hex_machine_ids() {
        let settings = Settings::default();
        let first = settings
            .resolve_hwid_with(Some("/etc/machine-id like"))
            .expect("auto")
            .as_str()
            .to_owned();
        let second = settings
            .resolve_hwid_with(Some("/etc/machine-id like"))
            .expect("auto")
            .as_str()
            .to_owned();
        assert_eq!(first, second);
        assert_eq!(first.len(), 32);
        assert!(is_valid_hwid(&first));

        // A real machine id is a device id already and is passed through.
        let hex = "15879a36a8874158a115fc02dbd180e8";
        assert_eq!(
            settings
                .resolve_hwid_with(Some(hex))
                .expect("auto")
                .as_str(),
            hex
        );
    }

    #[test]
    fn placeholder_custom_hwid_migrates_to_auto_on_load() {
        let path = temp_path("placeholder-migration");
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        std::fs::write(&path, r#"{"hwid":{"mode":"custom","value":"1"}}"#).expect("write");
        let settings = Settings::load_from(&path);
        assert_eq!(settings.hwid_mode, HwidChoice::Auto);
        // The migration is written back, so the next load sees `auto`.
        let document: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
        assert_eq!(document["hwid"]["mode"], "auto");
        assert_eq!(Settings::load_from(&path), settings);
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn valid_custom_hwid_is_not_migrated() {
        let path = temp_path("valid-custom");
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        std::fs::write(
            &path,
            format!(r#"{{"hwid":{{"mode":"custom","value":"{TEST_HWID}"}}}}"#),
        )
        .expect("write");
        let settings = Settings::load_from(&path);
        assert_eq!(settings.hwid_mode, HwidChoice::Custom);
        assert_eq!(settings.hwid_value, TEST_HWID);
        assert_eq!(settings.resolve_hwid().expect("custom").as_str(), TEST_HWID);
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn set_custom_hwid_rejects_placeholders() {
        let mut settings = Settings::default();
        for value in ["", "   ", "1", "abc", "zzzzzzzzzzzzzzzz", "0123456789abcde"] {
            assert!(
                settings.set_custom_hwid(value).is_err(),
                "accepted placeholder {value:?}"
            );
            // A rejected value never replaces the previous one.
            assert_eq!(settings.hwid_mode, HwidChoice::Auto);
        }
        settings
            .set_custom_hwid(format!("  {TEST_HWID}  "))
            .expect("valid");
        assert_eq!(settings.hwid_mode, HwidChoice::Custom);
        assert_eq!(settings.hwid_value, TEST_HWID);
    }

    #[test]
    fn strict_import_rejects_placeholder_custom_hwid() {
        let base =
            r#""theme":"dark","socks_port":1080,"tun":true,"ipv6":true,"mtu":1500,"tray":true"#;
        let bad = Settings::from_json(&format!(
            r#"{{{base},"hwid":{{"mode":"custom","value":"1"}}}}"#
        ))
        .expect_err("placeholder");
        assert!(bad.contains("hwid.value"), "{bad}");
        let unknown = Settings::from_json(&format!(
            r#"{{{base},"hwid":{{"mode":"magic","value":"{TEST_HWID}"}}}}"#
        ))
        .expect_err("mode");
        assert!(unknown.contains("hwid.mode"), "{unknown}");
        let valid = Settings::from_json(&format!(
            r#"{{{base},"hwid":{{"mode":"custom","value":"{TEST_HWID}"}}}}"#
        ))
        .expect("valid");
        assert_eq!(valid.hwid_mode, HwidChoice::Custom);
        assert_eq!(valid.hwid_value, TEST_HWID);
    }

    #[test]
    fn hwid_modes_map_to_identity_modes() {
        let mut settings = Settings::default();
        settings.set_custom_hwid(TEST_HWID).expect("custom");
        assert_eq!(settings.hwid_identity().mode, HwidMode::Custom);
        assert_eq!(
            settings.resolve_hwid_with(None).expect("custom").as_str(),
            TEST_HWID
        );

        settings.set_preset_hwid("preset-7");
        assert_eq!(settings.hwid_identity().mode, HwidMode::Preset);
        assert_eq!(
            settings.resolve_hwid_with(None).expect("preset").as_str(),
            "preset-7"
        );

        settings.reset_hwid_to_auto();
        assert_eq!(settings.hwid_identity().mode, HwidMode::Auto);
        assert_eq!(
            settings
                .resolve_hwid_with(Some("machine-1"))
                .expect("auto")
                .as_str()
                .len(),
            32
        );
        assert!(matches!(
            settings.resolve_hwid_with(None),
            Err(SettingsError::MissingMachineId)
        ));
    }

    #[test]
    fn empty_custom_value_is_rejected() {
        let mut settings = Settings::default();
        assert!(settings.set_custom_hwid("   ").is_err());
        assert!(matches!(
            settings.resolve_hwid_with(None),
            Err(SettingsError::MissingMachineId)
        ));
    }

    #[test]
    fn mask_keeps_the_value_secret() {
        assert_eq!(mask_hwid(""), "");
        assert_eq!(mask_hwid("a"), "•");
        assert_eq!(mask_hwid("ab"), "••");
        assert_eq!(mask_hwid("abcdef"), "a••••f");
        assert_eq!(mask_hwid("abcdefghijklmnop"), "ab••••••op");
        for value in ["1", "abc", "AbC-123=xyz", "устройство-₽"] {
            let masked = mask_hwid(value);
            assert_ne!(masked, value);
            assert!(!masked.contains(value));
            assert!(masked.contains('•'));
        }
    }

    #[test]
    fn concurrent_saves_install_complete_documents() {
        // Two components of the client (the GUI thread and the engine /
        // subscription refresher) save the same file. Each save must install
        // its own complete document: a shared temporary file lets one writer
        // rename a file another is still writing, which has two observable
        // failures - a save error (the temporary is already renamed) and a
        // torn JSON document.
        let path = temp_path("concurrent");
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        let payload = "ab".repeat(128 * 1024);
        let writers: Vec<std::thread::JoinHandle<usize>> = (0..4)
            .map(|index| {
                let path = path.clone();
                let payload = payload.clone();
                std::thread::spawn(move || {
                    let settings = Settings {
                        hwid_value: format!("{index}-{payload}"),
                        ..Settings::default()
                    };
                    let mut errors = 0;
                    for _ in 0..25 {
                        if settings.save_to(&path).is_err() {
                            errors += 1;
                        }
                    }
                    errors
                })
            })
            .collect();
        let errors: usize = writers
            .into_iter()
            .map(|writer| writer.join().expect("join"))
            .sum();
        assert_eq!(errors, 0, "every concurrent save must install its document");
        let text = std::fs::read_to_string(&path).expect("read");
        let document: serde_json::Value =
            serde_json::from_str(&text).expect("the installed document is complete JSON");
        assert!(
            document["hwid"]["value"]
                .as_str()
                .is_some_and(|value| value.ends_with(&payload)),
            "torn value: {:?}",
            document["hwid"]["value"]
        );
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn settings_round_trip() {
        let path = temp_path("round-trip");
        let mut settings = Settings {
            hwid_mode: HwidChoice::Preset,
            hwid_value: "custom".to_owned(),
            preset_value: "preset".to_owned(),
            ..Settings::default()
        };
        settings.set_selected_apps(["firefox", " firefox ", "telegram", ""]);
        assert_eq!(settings.selected_apps, vec!["firefox", "telegram"]);
        assert!(settings.remember_subscription("https://example.com/sub"));
        settings.apps_mode = AppsMode::Selected;
        settings.save_to(&path).expect("save");
        assert_eq!(Settings::load_from(&path), settings);
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[cfg(unix)]
    #[test]
    fn settings_file_is_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let path = temp_path("mode");
        Settings::default().save_to(&path).expect("save");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[cfg(unix)]
    #[test]
    fn a_non_regular_settings_path_is_ignored_instead_of_blocking() {
        // A FIFO (or a device) at the settings path is not a settings file:
        // `read_to_string` would block forever opening it for reading, so the
        // loader must decide on the file type first and fall back to defaults.
        let root = temp_dir("fifo");
        std::fs::create_dir_all(&root).expect("dir");
        let fifo = root.join(SETTINGS_FILE);
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo runs");
        assert!(status.success());
        let started = std::time::Instant::now();
        assert_eq!(Settings::load_from(&fifo), Settings::default());
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "the loader blocked on a FIFO"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_settings_path_is_not_followed() {
        // The loader opens the path itself with O_NOFOLLOW: a symlink is not
        // the file whose type was checked, so it is refused instead of
        // reading whatever it points at.
        use std::os::unix::fs::symlink;
        let root = temp_dir("symlink");
        std::fs::create_dir_all(&root).expect("dir");
        let target = root.join("real.json");
        std::fs::write(&target, r#"{"socks_port":2080}"#).expect("write");
        let link = root.join(SETTINGS_FILE);
        symlink(&target, &link).expect("symlink");
        let started = std::time::Instant::now();
        assert_eq!(
            Settings::load_from(&link),
            Settings::default(),
            "a symlinked settings path must not be followed"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(
            std::fs::read_to_string(&target).expect("target"),
            r#"{"socks_port":2080}"#
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_settings_path_is_ignored() {
        let root = temp_dir("directory");
        let path = root.join(SETTINGS_FILE);
        std::fs::create_dir_all(&path).expect("dir");
        let started = std::time::Instant::now();
        assert_eq!(Settings::load_from(&path), Settings::default());
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "the loader blocked on a directory"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn a_settings_path_swapped_under_the_loader_never_blocks() {
        // Race oracle for the old metadata->open window: the swapper
        // alternates a regular file and a FIFO at the path. Check-then-open
        // blocks forever whenever the swap lands between the two calls;
        // open-then-check on the descriptor always returns (the FIFO is
        // opened non-blocking and rejected by fstat).
        use std::sync::atomic::{AtomicBool, Ordering};
        let root = temp_dir("swap");
        std::fs::create_dir_all(&root).expect("dir");
        let path = root.join(SETTINGS_FILE);
        let regular = root.join("regular.json");
        let fifo = root.join("fifo");
        std::fs::write(&regular, r#"{"socks_port":2080}"#).expect("write");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo runs");
        assert!(status.success());

        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let swapper = {
            let stop = std::sync::Arc::clone(&stop);
            let path = path.clone();
            let regular = regular.clone();
            let fifo = fifo.clone();
            std::thread::spawn(move || {
                let mut flip = false;
                while !stop.load(Ordering::Relaxed) {
                    let source = if flip { &fifo } else { &regular };
                    flip = !flip;
                    let _ = std::fs::remove_file(&path);
                    let _ = std::fs::hard_link(source, &path);
                }
            })
        };
        let (done, finished) = std::sync::mpsc::channel();
        let worker_path = path.clone();
        let worker = std::thread::spawn(move || {
            for _ in 0..200 {
                let _ = Settings::load_from(&worker_path);
            }
            let _ = done.send(());
        });
        let completed = finished
            .recv_timeout(std::time::Duration::from_secs(10))
            .is_ok();
        stop.store(true, Ordering::Relaxed);
        let _ = swapper.join();
        let _ = std::fs::remove_dir_all(&root);
        assert!(completed, "the loader blocked on a path swapped to a FIFO");
        let _ = worker.join();
    }

    #[cfg(unix)]
    #[test]
    fn saving_over_a_fifo_does_not_block() {
        // save_to re-reads the existing document before merging; a FIFO there
        // must not block the save forever (the atomic rename replaces it).
        let root = temp_dir("save-fifo");
        std::fs::create_dir_all(&root).expect("dir");
        let path = root.join(SETTINGS_FILE);
        let status = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .expect("mkfifo runs");
        assert!(status.success());
        let (done, finished) = std::sync::mpsc::channel();
        let worker_path = path.clone();
        let worker = std::thread::spawn(move || {
            let result = Settings::default().save_to(&worker_path);
            let _ = done.send(result.is_ok());
        });
        let completed = finished
            .recv_timeout(std::time::Duration::from_secs(5))
            .ok();
        assert_eq!(completed, Some(true), "the save blocked on a FIFO");
        let _ = worker.join();
        assert!(
            std::fs::metadata(&path).expect("metadata").is_file(),
            "the FIFO must be replaced by the saved document"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn saving_over_a_world_readable_file_makes_it_private() {
        // A file written by an old build or by hand may be 0644; the save
        // replaces it through a 0600 temporary, so the token never stays
        // readable by others.
        use std::os::unix::fs::PermissionsExt as _;
        let path = temp_path("mode-existing");
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        std::fs::write(&path, "{}").expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        Settings::default().save_to(&path).expect("save");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn missing_and_corrupt_files_give_defaults() {
        let path = temp_path("corrupt");
        assert_eq!(Settings::load_from(&path), Settings::default());
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        std::fs::write(&path, "{not json").expect("write");
        assert_eq!(Settings::load_from(&path), Settings::default());
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn unknown_fields_survive_a_save() {
        let path = temp_path("merge");
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        std::fs::write(&path, r#"{"foreign":{"keep":true}}"#).expect("write");
        Settings::default().save_to(&path).expect("save");
        let document: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
        assert_eq!(document["foreign"]["keep"], true);
        assert_eq!(document["hwid"]["mode"], "auto");
        assert_eq!(document["tunnel"]["apps_mode"], "all");
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn only_sources_are_remembered_as_subscription() {
        let mut settings = Settings::default();
        assert!(settings.remember_subscription("https://example.com/sub"));
        assert_eq!(
            settings.subscription().expect("saved"),
            "https://example.com/sub"
        );
        assert!(!settings.remember_subscription("{\"api_version\":1}"));
        assert_eq!(
            settings.subscription().expect("kept"),
            "https://example.com/sub"
        );
        assert!(settings.remember_subscription("vless://id@host:443#node"));
        assert!(!settings.remember_subscription("   "));
    }

    #[test]
    fn subscription_agent_cache_round_trips() {
        let path = temp_path("subscription-agents");
        let mut settings = Settings::default();
        assert!(
            settings.remember_subscription_agent("https://SubRw.Example.COM/token/sub", "Happ/2.9")
        );
        assert!(
            !settings
                .remember_subscription_agent("https://subrw.example.com/other?token=1", "Happ/2.9")
        );
        assert_eq!(
            settings.subscription_agent_for("https://subrw.example.com/token/sub"),
            Some("Happ/2.9")
        );
        assert_eq!(settings.subscription_agent_for("not a url"), None);
        assert_eq!(
            settings.subscription_agent_for("https://other.example/sub"),
            None
        );
        settings.subscription_user_agent = Some("Streisand/2.0".to_owned());

        settings.save_to(&path).expect("save");
        let loaded = Settings::load_from(&path);

        assert_eq!(
            loaded.subscription_user_agent.as_deref(),
            Some("Streisand/2.0")
        );
        assert_eq!(
            loaded.subscription_agent_for("https://subrw.example.com/x"),
            Some("Happ/2.9")
        );
        let document: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
        let agents = document["subscription"]["user_agents"]
            .as_object()
            .expect("agent cache");
        assert_eq!(agents.len(), 1);
        assert_eq!(agents["subrw.example.com"], "Happ/2.9");
        let rendered = serde_json::Value::Object(agents.clone()).to_string();
        assert!(
            !rendered.contains("token"),
            "the cache keeps hosts only, never the URL with its token: {rendered}"
        );
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn load_options_carry_the_subscription_agents() {
        let mut settings = Settings::default();
        settings.set_custom_hwid(TEST_HWID).expect("custom");
        assert!(settings.remember_subscription_agent("https://provider.example/sub", "Happ/2.9"));
        settings.subscription_user_agent = Some("v2rayTun/5.25.81".to_owned());

        let options = settings.load_options().expect("options");

        assert_eq!(options.hwid.as_deref(), Some(TEST_HWID));
        assert_eq!(options.user_agent.as_deref(), Some("v2rayTun/5.25.81"));
        assert_eq!(
            options
                .user_agents
                .get("provider.example")
                .map(String::as_str),
            Some("Happ/2.9")
        );
    }

    #[test]
    fn load_options_carry_the_saved_hwid() {
        let mut settings = Settings::default();
        settings.set_custom_hwid(TEST_HWID).expect("custom");
        let options = settings.load_options().expect("options");
        assert_eq!(options.hwid.as_deref(), Some(TEST_HWID));
        let explicit = config::LoadOptions {
            hwid: Some("explicit".to_owned()),
            ..config::LoadOptions::default()
        };
        assert_eq!(
            settings
                .with_hwid(explicit)
                .expect("options")
                .hwid
                .as_deref(),
            Some("explicit")
        );
    }

    #[test]
    fn hwid_mode_change_updates_load_options() {
        let mut settings = Settings::default();
        settings.set_custom_hwid(TEST_HWID).expect("custom");
        assert_eq!(
            settings.load_options().expect("custom").hwid.as_deref(),
            Some(TEST_HWID)
        );
        settings.set_preset_hwid("preset-1");
        assert_eq!(
            settings.load_options().expect("preset").hwid.as_deref(),
            Some("preset-1")
        );
        settings.reset_hwid_to_auto();
        assert_eq!(settings.hwid_mode, HwidChoice::Auto);
        // Auto resolves the machine id; without one the options are an error,
        // never a stale custom value.
        if let Ok(options) = settings.load_options() {
            assert_ne!(options.hwid.as_deref(), Some("preset-1"));
        } else {
            assert!(matches!(
                settings.resolve_hwid_with(None),
                Err(SettingsError::MissingMachineId)
            ));
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "svwin-desktop-settings-{}-{name}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ))
    }

    #[test]
    fn preconnect_mode_defaults_to_auto_and_round_trips() {
        use svwin_proto::config::PreconnectMode;

        assert_eq!(
            Settings::default().preconnect,
            PreconnectMode::Auto,
            "absent setting means auto"
        );
        for (text, expected) in [
            ("auto", PreconnectMode::Auto),
            ("on", PreconnectMode::On),
            ("off", PreconnectMode::Off),
        ] {
            let document = serde_json::json!({"preconnect": text});
            assert_eq!(Settings::from_document(&document).preconnect, expected);
        }
        // Unknown spellings keep the default instead of failing the load.
        let document = serde_json::json!({"preconnect": "sometimes"});
        assert_eq!(
            Settings::from_document(&document).preconnect,
            PreconnectMode::Auto
        );

        // Saving writes the canonical spelling back.
        let root = temp_dir("preconnect");
        let path = root.join(SETTINGS_FILE);
        let settings = Settings {
            preconnect: PreconnectMode::Off,
            ..Settings::default()
        };
        settings.save_to(&path).expect("save");
        let loaded = Settings::load_from(&path);
        assert_eq!(loaded.preconnect, PreconnectMode::Off);
    }

    #[test]
    fn migrates_the_old_gui_file_and_renames_it() {
        let root = temp_dir("migrate");
        let path = root.join("svwin-desktop").join(SETTINGS_FILE);
        let legacy = root.join("svwin").join(LEGACY_SETTINGS_FILE);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        std::fs::create_dir_all(legacy.parent().expect("parent")).expect("dir");
        std::fs::write(
            &path,
            format!(r#"{{"hwid":{{"mode":"custom","value":"{TEST_HWID}"}}}}"#),
        )
        .expect("write");
        std::fs::write(
            &legacy,
            r#"{"theme":"light","socks_port":2080,"tun":false,"ipv6":false,
                "mtu":1300,"tray":false,"subscription":"https://example.com/sub?token=x",
                "apps":["firefox","telegram"]}"#,
        )
        .expect("write");

        let settings = Settings::load_with_migration(&path, Some(&legacy));

        assert_eq!(
            settings.subscription_text(),
            "https://example.com/sub?token=x"
        );
        assert_eq!(settings.socks_port, 2080);
        assert!(!settings.tun);
        assert!(!settings.ipv6);
        assert_eq!(settings.mtu, 1300);
        assert!(!settings.tray);
        assert_eq!(settings.theme, Theme::Light);
        assert_eq!(settings.selected_apps, ["firefox", "telegram"]);
        assert_eq!(settings.apps_mode, AppsMode::Selected);
        // Fields already present in the new file win over the old ones.
        assert_eq!(settings.hwid_mode, HwidChoice::Custom);
        assert_eq!(settings.hwid_value, TEST_HWID);
        // The old file is gone, its backup is there, the new file holds all.
        assert!(!legacy.exists());
        assert!(
            legacy
                .with_file_name(format!("{LEGACY_SETTINGS_FILE}.bak"))
                .exists()
        );
        let saved = Settings::load_from(&path);
        assert_eq!(saved, settings);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn migration_never_overwrites_a_newer_subscription() {
        let root = temp_dir("migrate-newer");
        let path = root.join("svwin-desktop").join(SETTINGS_FILE);
        let legacy = root.join("svwin").join(LEGACY_SETTINGS_FILE);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        std::fs::create_dir_all(legacy.parent().expect("parent")).expect("dir");
        let mut current = Settings::default();
        assert!(current.remember_subscription("https://new.example/sub"));
        current.save_to(&path).expect("save");
        std::fs::write(&legacy, r#"{"subscription":"https://old.example/sub"}"#).expect("write");

        let settings = Settings::load_with_migration(&path, Some(&legacy));

        assert_eq!(settings.subscription_text(), "https://new.example/sub");
        assert!(!legacy.exists());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn migration_keeps_a_string_subscription_of_the_new_file() {
        // The pre-unification format kept the subscription as a bare string.
        // A legacy GUI file must not replace it: only a *missing* subscription
        // is filled from the old file.
        let root = temp_dir("migrate-string");
        let path = root.join("svwin-desktop").join(SETTINGS_FILE);
        let legacy = root.join("svwin").join(LEGACY_SETTINGS_FILE);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        std::fs::create_dir_all(legacy.parent().expect("parent")).expect("dir");
        std::fs::write(&path, r#"{"subscription":"https://new.example/sub"}"#).expect("write");
        std::fs::write(&legacy, r#"{"subscription":"https://old.example/sub"}"#).expect("write");

        let settings = Settings::load_with_migration(&path, Some(&legacy));

        assert_eq!(
            settings.subscription_text(),
            "https://new.example/sub",
            "the string subscription of the new file is newer than the legacy one"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn corrupt_legacy_file_is_kept_for_inspection() {
        let root = temp_dir("migrate-corrupt");
        let path = root.join("svwin-desktop").join(SETTINGS_FILE);
        let legacy = root.join("svwin").join(LEGACY_SETTINGS_FILE);
        std::fs::create_dir_all(legacy.parent().expect("parent")).expect("dir");
        std::fs::write(&legacy, "{ not json").expect("write");

        let settings = Settings::load_with_migration(&path, Some(&legacy));

        assert_eq!(settings, Settings::default());
        assert!(legacy.exists(), "a corrupt file must not be renamed");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn tun_mark_and_table_overrides_round_trip() {
        let path = temp_path("tun-ids");
        let settings = Settings {
            tun_mark: Some(0x5307),
            tun_table: Some(1007),
            ..Settings::default()
        };
        settings.save_to(&path).expect("save");
        assert_eq!(Settings::load_from(&path), settings);

        let base =
            r#""theme":"dark","socks_port":1080,"tun":true,"ipv6":true,"mtu":1500,"tray":true"#;
        let imported =
            Settings::from_json(&format!(r#"{{{base},"tun_mark":21255,"tun_table":1007}}"#))
                .expect("valid");
        assert_eq!(imported.tun_mark, Some(21255));
        assert_eq!(imported.tun_table, Some(1007));
        for bad in [r#""tun_mark":0"#, r#""tun_table":-1"#, r#""tun_mark":"1""#] {
            let error = Settings::from_json(&format!(r#"{{{base},{bad}}}"#)).expect_err(bad);
            assert!(error.contains("tun_"), "{error}");
        }
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn gui_fields_survive_a_save() {
        let path = temp_path("gui-fields");
        let settings = Settings {
            theme: Theme::System,
            socks_port: 2080,
            tun: false,
            ipv6: false,
            mtu: 1300,
            tray: false,
            mark: 7,
            ..Settings::default()
        };
        settings.save_to(&path).expect("save");
        assert_eq!(Settings::load_from(&path), settings);
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn reset_keeps_identity_and_subscription() {
        let mut settings = Settings::default();
        assert!(settings.remember_subscription("https://example.com/sub"));
        settings.set_custom_hwid(TEST_HWID).expect("custom");
        settings.theme = Theme::Light;
        settings.socks_port = 2080;
        settings.reset();
        assert_eq!(settings.theme, Theme::Dark);
        assert_eq!(settings.socks_port, DEFAULT_SOCKS_PORT);
        assert_eq!(settings.hwid_value, TEST_HWID);
        assert_eq!(settings.subscription_text(), "https://example.com/sub");
    }

    #[test]
    fn tunnel_apps_never_silently_fall_back_to_all() {
        let mut settings = Settings::default();
        assert!(settings.tunnel_apps().expect("all").is_empty());
        settings.apps_mode = AppsMode::Selected;
        assert!(matches!(
            settings.tunnel_apps(),
            Err(SettingsError::EmptyAppSelection)
        ));
        settings.set_selected_apps(["firefox"]);
        assert_eq!(settings.tunnel_apps().expect("selected"), vec!["firefox"]);
        assert!(settings.is_app_selected("firefox"));
        assert!(!settings.is_app_selected("chrome"));
    }

    // -- T555: hostile files and concurrent access -------------------------

    #[cfg(unix)]
    #[test]
    fn a_device_settings_path_is_ignored() {
        // fstat on the open descriptor rejects a character device: no read
        // of the stream, no block, defaults.
        let started = std::time::Instant::now();
        assert_eq!(
            Settings::load_from(std::path::Path::new("/dev/null")),
            Settings::default()
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "the loader blocked on a device"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_socket_settings_path_is_ignored() {
        let root = temp_dir("socket");
        std::fs::create_dir_all(&root).expect("dir");
        let path = root.join(SETTINGS_FILE);
        let _listener = std::os::unix::net::UnixListener::bind(&path).expect("socket");
        let started = std::time::Instant::now();
        assert_eq!(Settings::load_from(&path), Settings::default());
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "the loader blocked on a socket"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn truncated_and_oversized_settings_files_fall_back_to_defaults() {
        let path = temp_path("hostile-sizes");
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        std::fs::write(&path, r#"{"hwid":{"mode":"cus"#).expect("truncated");
        assert_eq!(Settings::load_from(&path), Settings::default());
        std::fs::write(&path, "x".repeat(8 * 1024 * 1024)).expect("oversized");
        let started = std::time::Instant::now();
        assert_eq!(Settings::load_from(&path), Settings::default());
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "a large garbage file must not hang the loader"
        );
        // The path is not poisoned: a save replaces the garbage.
        Settings {
            socks_port: 2080,
            ..Settings::default()
        }
        .save_to(&path)
        .expect("save");
        assert_eq!(Settings::load_from(&path).socks_port, 2080);
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_settings_file_gives_defaults_and_can_be_replaced() {
        use std::os::unix::fs::PermissionsExt as _;
        // root ignores file permissions; the test is meaningful as a user.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let path = temp_path("unreadable");
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        std::fs::write(&path, r#"{"socks_port":2080}"#).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).expect("chmod");
        assert_eq!(Settings::load_from(&path), Settings::default());
        // rename needs only the directory: the save still installs a
        // private document over the unreadable file.
        Settings::default().save_to(&path).expect("save");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn a_save_with_a_file_as_parent_fails_cleanly() {
        let root = temp_dir("parent-file");
        std::fs::create_dir_all(&root).expect("dir");
        let parent = root.join("not-a-dir");
        std::fs::write(&parent, "x").expect("write");
        let error = Settings::default()
            .save_to(&parent.join(SETTINGS_FILE))
            .expect_err("a file cannot be a directory");
        assert!(matches!(error, SettingsError::Io { .. }), "{error:?}");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_save_over_a_directory_fails_and_leaves_no_temporary() {
        let root = temp_dir("save-directory");
        let path = root.join(SETTINGS_FILE);
        std::fs::create_dir_all(&path).expect("dir");
        let error = Settings::default()
            .save_to(&path)
            .expect_err("a directory is not a settings file");
        assert!(matches!(error, SettingsError::Io { .. }), "{error:?}");
        let entries: Vec<_> = std::fs::read_dir(&root).expect("read").collect();
        assert_eq!(entries.len(), 1, "the temporary file must be removed");
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn saving_over_a_symlink_replaces_the_link_not_its_target() {
        use std::os::unix::fs::symlink;
        let root = temp_dir("save-symlink");
        std::fs::create_dir_all(&root).expect("dir");
        let target = root.join("victim.json");
        std::fs::write(&target, "do not touch").expect("write");
        let path = root.join(SETTINGS_FILE);
        symlink(&target, &path).expect("symlink");
        Settings {
            socks_port: 2080,
            ..Settings::default()
        }
        .save_to(&path)
        .expect("save");
        assert_eq!(
            std::fs::read_to_string(&target).expect("target"),
            "do not touch",
            "the save must not write through the symlink"
        );
        assert!(
            !std::fs::symlink_metadata(&path)
                .expect("metadata")
                .file_type()
                .is_symlink()
        );
        assert_eq!(Settings::load_from(&path).socks_port, 2080);
        let _ = std::fs::remove_dir_all(root);
    }

    /// A group this process belongs to, other than its effective group.
    ///
    /// The handoff tests chown a file of their own: a non-root process may
    /// change the group only to one it is a member of, and only a different
    /// group makes the change observable.
    #[cfg(unix)]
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

    /// `(uid, gid)` a handoff test may change a file to, so that the change is
    /// observable: a real owner change when the process is privileged (root,
    /// or root of a user namespace with a second mapped id), else the current
    /// user with a second supplementary group.
    #[cfg(unix)]
    fn handoff_target() -> Option<(libc::uid_t, libc::gid_t)> {
        #[cfg(target_os = "linux")]
        if let Some(target) = chown_target() {
            return Some(target);
        }
        if unsafe { libc::geteuid() } == 0 {
            // Root of a user namespace without a second mapped id: the
            // supplementary-group fallback cannot work (those groups are not
            // mapped there), so there is nothing observable to change to.
            return None;
        }
        let uid = unsafe { libc::geteuid() };
        Some((uid, another_group()?))
    }

    #[cfg(unix)]
    #[test]
    fn the_handoff_gives_a_regular_file_to_the_invoking_user() {
        use std::os::unix::fs::MetadataExt as _;
        let Some((uid, gid)) = handoff_target() else {
            return;
        };
        let root = temp_dir("handoff-regular");
        std::fs::create_dir_all(&root).expect("dir");
        let path = root.join(SETTINGS_FILE);
        std::fs::write(&path, "{}").expect("write");
        hand_to_invoking_user_as(&path, uid, gid, None);
        let metadata = std::fs::metadata(&path).expect("metadata");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            (metadata.uid(), metadata.gid()),
            (uid, gid),
            "the file was not handed to the invoking user"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_handoff_never_follows_a_symlink_at_the_settings_path() {
        use std::os::unix::fs::{MetadataExt as _, symlink};
        let Some((uid, gid)) = handoff_target() else {
            return;
        };
        let root = temp_dir("handoff-symlink");
        std::fs::create_dir_all(&root).expect("dir");
        let victim = root.join("victim");
        std::fs::write(&victim, "do not touch").expect("write");
        let path = root.join(SETTINGS_FILE);
        symlink(&victim, &path).expect("symlink");
        hand_to_invoking_user_as(&path, uid, gid, None);
        let metadata = std::fs::metadata(&victim).expect("metadata");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            (metadata.uid(), metadata.gid()),
            (unsafe { libc::geteuid() }, unsafe { libc::getegid() }),
            "chown followed the symlink to the victim"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_handoff_refuses_a_hardlink_at_the_settings_path() {
        use std::os::unix::fs::MetadataExt as _;
        let Some((uid, gid)) = handoff_target() else {
            return;
        };
        let root = temp_dir("handoff-hardlink");
        std::fs::create_dir_all(&root).expect("dir");
        let victim = root.join("victim");
        std::fs::write(&victim, "do not touch").expect("write");
        let path = root.join(SETTINGS_FILE);
        std::fs::hard_link(&victim, &path).expect("hardlink");
        hand_to_invoking_user_as(&path, uid, gid, None);
        let metadata = std::fs::metadata(&victim).expect("metadata");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            (metadata.uid(), metadata.gid()),
            (unsafe { libc::geteuid() }, unsafe { libc::getegid() }),
            "chown went through the hardlink"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_handoff_accepts_the_inode_that_was_written() {
        use std::os::unix::fs::MetadataExt as _;
        let Some((uid, gid)) = handoff_target() else {
            return;
        };
        let root = temp_dir("handoff-accepted-identity");
        std::fs::create_dir_all(&root).expect("dir");
        let path = root.join(SETTINGS_FILE);
        std::fs::write(&path, "{}").expect("write");
        let metadata = std::fs::metadata(&path).expect("metadata");
        let identity = (metadata.dev(), metadata.ino());
        hand_to_invoking_user_as(&path, uid, gid, Some(identity));
        let metadata = std::fs::metadata(&path).expect("metadata");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            (metadata.uid(), metadata.gid()),
            (uid, gid),
            "the written inode was not handed off"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_handoff_skips_a_file_that_is_not_the_one_written() {
        use std::os::unix::fs::MetadataExt as _;
        let Some((uid, gid)) = handoff_target() else {
            return;
        };
        let root = temp_dir("handoff-identity");
        std::fs::create_dir_all(&root).expect("dir");
        let path = root.join(SETTINGS_FILE);
        std::fs::write(&path, "{}").expect("write");
        let metadata = std::fs::metadata(&path).expect("metadata");
        let impostor = (metadata.dev(), metadata.ino() + 1);
        hand_to_invoking_user_as(&path, uid, gid, Some(impostor));
        let metadata = std::fs::metadata(&path).expect("metadata");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            (metadata.uid(), metadata.gid()),
            (unsafe { libc::geteuid() }, unsafe { libc::getegid() }),
            "chown touched an unexpected inode"
        );
    }

    /// Whether `id` is mapped in the current namespace (`uid_map`/`gid_map`):
    /// only mapped ids can be the target of a successful `chown`.
    #[cfg(target_os = "linux")]
    fn mapped_id(map: &str, id: u64) -> bool {
        std::fs::read_to_string(map).is_ok_and(|text| {
            text.lines().any(|line| {
                let mut fields = line.split_whitespace();
                let inside = fields.next().and_then(|field| field.parse::<u64>().ok());
                let _outside = fields.next();
                let count = fields.next().and_then(|field| field.parse::<u64>().ok());
                match (inside, count) {
                    (Some(inside), Some(count)) => (inside..inside + count).contains(&id),
                    _ => false,
                }
            })
        })
    }

    /// A `(uid, gid)` pair this process may hand a file to with `CAP_CHOWN`.
    ///
    /// Outside a user namespace that is only possible as root. Inside
    /// `unshare -U` the process is root of its own namespace and may chown to
    /// any *mapped* id: mapping the current user to 0 and a spare subuid to 1
    /// emulates the real "root helper hands the file to the invoking user"
    /// without being root on the host. The T592 report documents the exact
    /// `unshare` invocation.
    #[cfg(target_os = "linux")]
    fn chown_target() -> Option<(libc::uid_t, libc::gid_t)> {
        if unsafe { libc::geteuid() } != 0 {
            return None;
        }
        // A second id, distinct from the effective one, so a change is visible.
        let target: u64 = 1;
        if mapped_id("/proc/self/uid_map", target) && mapped_id("/proc/self/gid_map", target) {
            Some((target as libc::uid_t, target as libc::gid_t))
        } else {
            None
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn handoff_privileged_changes_the_owner_and_keeps_the_mode() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let Some((uid, gid)) = chown_target() else {
            return;
        };
        let root = temp_dir("handoff-privileged-owner");
        std::fs::create_dir_all(&root).expect("dir");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).expect("mode");
        let path = root.join(SETTINGS_FILE);
        std::fs::write(&path, "{}").expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("mode");

        hand_to_invoking_user_as(&path, uid, gid, None);

        let metadata = std::fs::metadata(&path).expect("metadata");
        assert!(metadata.is_file(), "the handed file must stay regular");
        assert_eq!(metadata.nlink(), 1, "the handed file must have one link");
        assert_eq!(
            (metadata.uid(), metadata.gid()),
            (uid, gid),
            "the file was not handed to the invoking user"
        );
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

        // A second call with the identity of the file now on disk is
        // idempotent, and the process may still chown it back: the descriptor,
        // not the path, decides the inode.
        hand_to_invoking_user_as(&path, 0, 0, Some((metadata.dev(), metadata.ino())));
        let metadata = std::fs::metadata(&path).expect("metadata");
        assert_eq!((metadata.uid(), metadata.gid()), (0, 0));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn handoff_privileged_never_follows_a_symlink() {
        use std::os::unix::fs::{MetadataExt as _, symlink};
        let Some((uid, gid)) = chown_target() else {
            return;
        };
        let root = temp_dir("handoff-privileged-symlink");
        std::fs::create_dir_all(&root).expect("dir");
        let victim = root.join("victim");
        std::fs::write(&victim, "do not touch").expect("write");
        let path = root.join(SETTINGS_FILE);
        symlink(&victim, &path).expect("symlink");

        hand_to_invoking_user_as(&path, uid, gid, None);

        let metadata = std::fs::metadata(&victim).expect("metadata");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            (metadata.uid(), metadata.gid()),
            (0, 0),
            "the privileged chown followed the symlink"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn handoff_privileged_refuses_a_hardlink() {
        use std::os::unix::fs::MetadataExt as _;
        let Some((uid, gid)) = chown_target() else {
            return;
        };
        let root = temp_dir("handoff-privileged-hardlink");
        std::fs::create_dir_all(&root).expect("dir");
        let victim = root.join("victim");
        std::fs::write(&victim, "do not touch").expect("write");
        let path = root.join(SETTINGS_FILE);
        std::fs::hard_link(&victim, &path).expect("hardlink");

        hand_to_invoking_user_as(&path, uid, gid, None);

        let metadata = std::fs::metadata(&victim).expect("metadata");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            (metadata.uid(), metadata.gid()),
            (0, 0),
            "the privileged chown went through the hardlink"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn handoff_privileged_refuses_a_directory() {
        use std::os::unix::fs::MetadataExt as _;
        let Some((uid, gid)) = chown_target() else {
            return;
        };
        let root = temp_dir("handoff-privileged-directory");
        let path = root.join(SETTINGS_FILE);
        std::fs::create_dir_all(&path).expect("dir");

        hand_to_invoking_user_as(&path, uid, gid, None);

        let metadata = std::fs::metadata(&path).expect("metadata");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            (metadata.uid(), metadata.gid()),
            (0, 0),
            "the privileged chown touched the directory"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn handoff_privileged_refuses_a_fifo_without_blocking() {
        use std::os::unix::fs::MetadataExt as _;
        let Some((uid, gid)) = chown_target() else {
            return;
        };
        let root = temp_dir("handoff-privileged-fifo");
        std::fs::create_dir_all(&root).expect("dir");
        let path = root.join(SETTINGS_FILE);
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&path)
                .status()
                .expect("mkfifo runs")
                .success()
        );
        let (done, finished) = std::sync::mpsc::channel();
        let worker_path = path.clone();
        let worker = std::thread::spawn(move || {
            hand_to_invoking_user_as(&worker_path, uid, gid, None);
            let _ = done.send(());
        });
        let result = finished.recv_timeout(std::time::Duration::from_secs(10));
        worker.join().expect("worker");
        let metadata = std::fs::metadata(&path).expect("metadata");
        let _ = std::fs::remove_dir_all(&root);
        result.expect("the privileged handoff blocked on a FIFO");
        assert_eq!(
            (metadata.uid(), metadata.gid()),
            (0, 0),
            "the privileged chown touched the FIFO"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn handoff_privileged_skips_a_swapped_file() {
        use std::os::unix::fs::MetadataExt as _;
        let Some((uid, gid)) = chown_target() else {
            return;
        };
        let root = temp_dir("handoff-privileged-swap");
        std::fs::create_dir_all(&root).expect("dir");
        let path = root.join(SETTINGS_FILE);
        std::fs::write(&path, "{}").expect("write");
        let written = std::fs::metadata(&path).expect("metadata");
        let identity = (written.dev(), written.ino());
        let impostor = root.join("impostor");
        std::fs::write(&impostor, "{}").expect("write");
        std::fs::rename(&impostor, &path).expect("swap");

        hand_to_invoking_user_as(&path, uid, gid, Some(identity));

        let metadata = std::fs::metadata(&path).expect("metadata");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            (metadata.uid(), metadata.gid()),
            (0, 0),
            "a replacement file was handed over"
        );
    }

    /// Flips the `current` symlink between two directories while the handoff
    /// resolves `current/settings.json` with the identity of the file in
    /// `real`: the impostor directory must never be handed over.
    #[cfg(target_os = "linux")]
    #[test]
    fn handoff_privileged_never_chowns_through_a_swapped_parent() {
        use std::os::unix::fs::{MetadataExt as _, symlink};
        use std::sync::atomic::{AtomicBool, Ordering};
        let Some((uid, gid)) = chown_target() else {
            return;
        };
        let root = temp_dir("handoff-privileged-parent");
        let real = root.join("real");
        let impostor = root.join("impostor");
        std::fs::create_dir_all(&real).expect("dir");
        std::fs::create_dir_all(&impostor).expect("dir");
        std::fs::write(real.join(SETTINGS_FILE), "{}").expect("write");
        std::fs::write(impostor.join(SETTINGS_FILE), "{}").expect("write");
        let metadata = std::fs::metadata(real.join(SETTINGS_FILE)).expect("metadata");
        let identity = (metadata.dev(), metadata.ino());
        let current = root.join("current");
        symlink(&real, &current).expect("symlink");
        let path = current.join(SETTINGS_FILE);

        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let swapper = {
            let stop = std::sync::Arc::clone(&stop);
            let current = current.clone();
            let real = real.clone();
            let impostor = impostor.clone();
            std::thread::spawn(move || {
                let mut flip = false;
                while !stop.load(Ordering::Relaxed) {
                    flip = !flip;
                    let target = if flip { &real } else { &impostor };
                    let next = current.with_file_name("current.next");
                    let _ = std::fs::remove_file(&next);
                    if symlink(target, &next).is_ok() {
                        let _ = std::fs::rename(&next, &current);
                    }
                }
            })
        };
        for _ in 0..200 {
            hand_to_invoking_user_as(&path, uid, gid, Some(identity));
        }
        stop.store(true, Ordering::Relaxed);
        let _ = swapper.join();
        let impostor_metadata = std::fs::metadata(impostor.join(SETTINGS_FILE)).expect("metadata");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            (impostor_metadata.uid(), impostor_metadata.gid()),
            (0, 0),
            "the impostor directory was handed over"
        );
    }

    /// Full path through [`Settings::save_to`] and the `SUDO_UID`/`SUDO_GID`
    /// lookup: only the T592 harness runs the test binary with these variables
    /// pointing at a mapped id (and with missing, partial or unparsable values
    /// in further runs).
    #[cfg(target_os = "linux")]
    #[test]
    fn handoff_privileged_save_follows_the_sudo_environment() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if chown_target().is_none() {
            return;
        }
        let sudo_uid = std::env::var("SUDO_UID")
            .ok()
            .and_then(|value| value.parse::<libc::uid_t>().ok());
        let sudo_gid = std::env::var("SUDO_GID")
            .ok()
            .and_then(|value| value.parse::<libc::gid_t>().ok());
        // Both parse and are mapped: the handoff attempts them (and succeeds
        // for the namespace root). Otherwise the invoking user is unknown or
        // unusable, `chown` fails or is not attempted, and the writer keeps
        // the file.
        let expected = match (sudo_uid, sudo_gid) {
            (Some(uid), Some(gid))
                if mapped_id("/proc/self/uid_map", u64::from(uid))
                    && mapped_id("/proc/self/gid_map", u64::from(gid)) =>
            {
                (uid, gid)
            }
            _ => (0, 0),
        };
        let root = temp_dir("handoff-privileged-save");
        std::fs::create_dir_all(&root).expect("dir");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).expect("mode");
        let path = root.join(SETTINGS_FILE);

        Settings::default().save_to(&path).expect("save");

        let metadata = std::fs::metadata(&path).expect("metadata");
        assert_eq!(
            (metadata.uid(), metadata.gid()),
            expected,
            "save_to did not follow the sudo environment"
        );
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert_eq!(Settings::load_from(&path), Settings::default());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Paths of the descriptors of this process that point below `root`:
    /// anything there after the caller deleted `root` is a leak.
    #[cfg(target_os = "linux")]
    fn descriptors_below(root: &std::path::Path) -> Vec<std::path::PathBuf> {
        std::fs::read_dir("/proc/self/fd")
            .expect("fds")
            .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
            .filter(|target| target.starts_with(root))
            .collect()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn handoff_does_not_leak_descriptors() {
        let root = temp_dir("handoff-fd");
        std::fs::create_dir_all(&root).expect("dir");
        let path = root.join(SETTINGS_FILE);
        std::fs::write(&path, "{}").expect("write");
        let victim = root.join("victim");
        std::fs::write(&victim, "{}").expect("write");
        let link = root.join("link");
        std::os::unix::fs::symlink(&victim, &link).expect("symlink");
        let directory = root.join("directory");
        std::fs::create_dir(&directory).expect("dir");
        let fifo = root.join("fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .expect("mkfifo runs")
                .success()
        );
        let missing = root.join("missing");
        for _ in 0..50 {
            hand_to_invoking_user_as(&path, 1, 1, None);
            hand_to_invoking_user_as(&link, 1, 1, None);
            hand_to_invoking_user_as(&directory, 1, 1, None);
            hand_to_invoking_user_as(&fifo, 1, 1, None);
            hand_to_invoking_user_as(&missing, 1, 1, None);
        }
        let leaked = descriptors_below(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(leaked.is_empty(), "leaked descriptors: {leaked:?}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn handoff_without_cap_chown_leaves_the_file_alone() {
        use std::os::unix::fs::MetadataExt as _;
        if unsafe { libc::geteuid() } == 0 {
            return; // root can chown: the privileged oracle covers that.
        }
        let root = temp_dir("handoff-unprivileged");
        std::fs::create_dir_all(&root).expect("dir");
        let path = root.join(SETTINGS_FILE);
        std::fs::write(&path, "{}").expect("write");
        let before = std::fs::metadata(&path).expect("metadata");
        // Nobody's id: an unprivileged fchown cannot reach it.
        let unreachable = libc::uid_t::MAX - 1;
        hand_to_invoking_user_as(
            &path,
            unreachable,
            unreachable,
            Some((before.dev(), before.ino())),
        );
        let after = std::fs::metadata(&path).expect("metadata");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            (after.uid(), after.gid()),
            (before.uid(), before.gid()),
            "an unprivileged chown changed the owner"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_swapped_under_the_loader_is_never_followed() {
        // O_NOFOLLOW: whatever the link points at, the path itself is
        // refused. A followed regular target would leak `2080`; a followed
        // FIFO would block.
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicBool, Ordering};

        let root = temp_dir("symlink-swap");
        std::fs::create_dir_all(&root).expect("dir");
        let target = root.join("regular.json");
        std::fs::write(&target, r#"{"socks_port":2080}"#).expect("write");
        let fifo = root.join("fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .expect("mkfifo runs")
                .success()
        );
        let path = root.join(SETTINGS_FILE);
        symlink(&target, &path).expect("symlink");

        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let swapper = {
            let stop = std::sync::Arc::clone(&stop);
            let path = path.clone();
            let target = target.clone();
            let fifo = fifo.clone();
            std::thread::spawn(move || {
                let mut flip = false;
                while !stop.load(Ordering::Relaxed) {
                    let destination = if flip { &fifo } else { &target };
                    flip = !flip;
                    let _ = std::fs::remove_file(&path);
                    let _ = symlink(destination, &path);
                }
            })
        };
        let (done, finished) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let mut never_followed = true;
            for _ in 0..300 {
                never_followed &= Settings::load_from(&path) == Settings::default();
            }
            let _ = done.send(never_followed);
        });
        let result = finished.recv_timeout(std::time::Duration::from_secs(10));
        stop.store(true, Ordering::Relaxed);
        let _ = swapper.join();
        let _ = std::fs::remove_dir_all(&root);
        match result {
            Ok(never_followed) => assert!(never_followed, "a symlink was followed"),
            Err(_) => panic!("the loader blocked on a swapped symlink"),
        }
        let _ = worker.join();
    }

    #[cfg(unix)]
    #[test]
    fn the_settings_directory_is_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let path = temp_path("directory-mode");
        Settings::default().save_to(&path).expect("save");
        let mode = std::fs::metadata(path.parent().expect("parent"))
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[cfg(unix)]
    #[test]
    fn a_temporary_name_cannot_be_hijacked_with_a_symlink() {
        // The temporary name is predictable (pid + counter): a symlink
        // pre-created there must make the open fail instead of redirecting
        // the write into its target.
        use std::os::unix::fs::symlink;
        let root = temp_dir("temporary-symlink");
        std::fs::create_dir_all(&root).expect("dir");
        let victim = root.join("victim");
        std::fs::write(&victim, "do not touch").expect("write");
        let temporary = temporary_sibling(&root.join(SETTINGS_FILE));
        symlink(&victim, &temporary).expect("symlink");
        let error = write_private(&temporary, "secret").expect_err("a symlink is not a temporary");
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(
            std::fs::read_to_string(&victim).expect("victim"),
            "do not touch"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn a_save_never_reuses_a_hijacked_temporary_name() {
        // Fill the next counter values with foreign files: the save must
        // retry with a fresh name, leaving all of them untouched.
        let root = temp_dir("temporary-hijack");
        std::fs::create_dir_all(&root).expect("dir");
        let path = root.join(SETTINGS_FILE);
        let first = temporary_sibling(&path);
        let counter: u64 = first
            .file_name()
            .expect("name")
            .to_string_lossy()
            .rsplit('.')
            .next()
            .expect("counter")
            .parse()
            .expect("numeric counter");
        let name = path.file_name().expect("name").to_string_lossy();
        let hijacked: Vec<std::path::PathBuf> = (1..=3)
            .map(|offset| {
                path.with_file_name(format!(
                    ".{name}.tmp.{}.{}",
                    std::process::id(),
                    counter + offset
                ))
            })
            .collect();
        for (offset, hijacked) in hijacked.iter().enumerate() {
            std::fs::write(hijacked, format!("hijacked-{offset}")).expect("write");
        }

        Settings::default().save_to(&path).expect("save");

        for (offset, hijacked) in hijacked.iter().enumerate() {
            assert_eq!(
                std::fs::read_to_string(hijacked).expect("still there"),
                format!("hijacked-{offset}"),
                "a foreign file at a temporary name was reused"
            );
        }
        assert!(Settings::load_from(&path).subscription_url.is_none());
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn importing_from_a_fifo_is_an_error_instead_of_a_hang() {
        // `import_from` opens an explicitly supplied path: a FIFO there used
        // to block the caller forever in read_to_string. The worker runs in a
        // thread so a regression fails by deadline instead of hanging the
        // suite; on the old code the thread stays blocked and dies with the
        // test process.
        let root = temp_dir("import-fifo");
        std::fs::create_dir_all(&root).expect("dir");
        let fifo = root.join("export.json");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .expect("mkfifo runs")
                .success()
        );
        let (done, finished) = std::sync::mpsc::channel();
        let path = fifo.clone();
        let worker = std::thread::spawn(move || {
            let _ = done.send(Settings::import_from(&path).is_err());
        });
        let result = finished.recv_timeout(std::time::Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&root);
        if result.is_ok() {
            let _ = worker.join();
        }
        assert_eq!(result, Ok(true), "import_from blocked on a FIFO");
    }

    #[cfg(unix)]
    #[test]
    fn importing_follows_a_symlink_to_a_regular_file() {
        // An explicit import path is a normal file reference: dotfiles are
        // symlinks, and only the file type is enforced, on the descriptor.
        use std::os::unix::fs::symlink;
        let root = temp_dir("import-link");
        std::fs::create_dir_all(&root).expect("dir");
        let base =
            r#""theme":"dark","socks_port":1080,"tun":true,"ipv6":true,"mtu":1500,"tray":true"#;
        let target = root.join("real.json");
        std::fs::write(&target, format!("{{{base}}}")).expect("write");
        let path = root.join("export.json");
        symlink(&target, &path).expect("symlink");
        let imported = Settings::import_from(&path).expect("import through the link");
        assert_eq!(imported.socks_port, 1080);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn saving_does_not_change_the_mode_of_an_existing_directory() {
        // The settings path may be anywhere (`--settings`): a save creates
        // its directory 0700 but must not chmod an existing one - as root
        // that would tighten an unrelated directory of the system.
        use std::os::unix::fs::PermissionsExt as _;
        let root = temp_dir("parent-existing");
        let shared = root.join("shared");
        std::fs::create_dir_all(&shared).expect("dir");
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).expect("mode");
        Settings::default()
            .save_to(&shared.join(SETTINGS_FILE))
            .expect("save");
        let mode = std::fs::metadata(&shared)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            mode, 0o755,
            "the save chmod'ed a directory it did not create"
        );
    }

    #[cfg(unix)]
    #[test]
    fn saving_never_chmods_through_a_symlinked_parent() {
        // chmod follows a symlink: a save into `link/settings.json` used to
        // change the mode of `link`'s target (as root: any directory).
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let root = temp_dir("parent-symlink");
        let target = root.join("target");
        std::fs::create_dir_all(&target).expect("dir");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).expect("mode");
        let link = root.join("link");
        symlink(&target, &link).expect("symlink");
        Settings::default()
            .save_to(&link.join(SETTINGS_FILE))
            .expect("save");
        let mode = std::fs::metadata(&target)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(mode, 0o755, "the save chmod'ed the symlink target");
    }
}
