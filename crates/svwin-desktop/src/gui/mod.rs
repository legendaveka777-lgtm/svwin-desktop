//! Desktop GUI (egui/eframe): connect screen, servers, applications, log.
//!
//! The UI thread never touches the network: the tunnel engine runs in its own
//! tokio runtime ([`engine`]) and the GUI only sends commands and reads a
//! shared state snapshot. The whole-PC mode starts the privileged daemon
//! through `sudo -n` and never blocks the UI thread.

mod apps;
pub mod engine;
mod flags;
mod logs;
mod servers;
mod split;
mod theme;
mod traffic;
#[cfg(target_os = "linux")]
mod tray;

use std::collections::BTreeSet;
use std::io::BufWriter;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, Layout, Margin, Rect, Sense, Stroke, StrokeKind,
    Ui, vec2,
};

use engine::{
    Command, EngineHandle, EngineOptions, EngineState, HwidChoice, Phase, Settings, Theme,
};
use theme::{BadgeTone, Icon, Palette};

/// Opens the main window.
///
/// `screenshot` is the `--screenshot` check mode: the window renders, saves one
/// PNG frame and exits. Production runs pass `None`.
///
/// # Errors
///
/// [`eframe::Error`] when the window or the graphics context cannot be created.
pub fn run(mut options: EngineOptions, screenshot: Option<PathBuf>) -> eframe::Result {
    let started = Instant::now();
    // Saved settings are the defaults; explicit CLI values win over them.
    let defaults = Settings::default();
    let cli = options.settings;
    let mut settings = Settings::load();
    if cli.socks_port != defaults.socks_port {
        settings.socks_port = cli.socks_port;
    }
    if cli.tun {
        settings.tun = true;
    }
    if cli.subscription_text().is_empty()
        && let Some(source) = options.subscription.clone()
    {
        settings.subscription_url = Some(source);
    }
    options.settings = settings.clone();
    if options.subscription.is_none() && !settings.subscription_text().is_empty() {
        options.subscription = Some(settings.subscription_text().to_owned());
    }
    let icon = app_icon();
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([990.0, 740.0])
        .with_min_inner_size([900.0, 600.0])
        .with_title("SvWin");
    if let Some(icon) = &icon {
        viewport = viewport.with_icon(Arc::new(icon.clone()));
    }
    let native_options = eframe::NativeOptions {
        viewport,
        // A screenshot must show the designed size, not the last user resize.
        persist_window: screenshot.is_none(),
        ..Default::default()
    };
    eframe::run_native(
        "SvWin",
        native_options,
        Box::new(move |cc| {
            Ok(Box::new(GuiApp::new(
                cc, options, started, icon, screenshot,
            )))
        }),
    )
}

/// Result of a settings file operation finished on a background thread
/// (T291): the UI thread never does file I/O, it only polls for the answer.
enum SettingsOpResult {
    /// `apply_settings` saved and forwarded these settings.
    Applied(Settings),
    /// Import read, saved and forwarded these settings.
    Imported(Settings),
    /// Reset saved and forwarded these (default) settings.
    Reset(Settings),
    /// Export wrote the file; nothing else changes.
    Exported,
}

/// Application state that lives on the UI thread.
struct GuiApp {
    engine: EngineHandle,
    started: Instant,
    first_frame_ms: Option<u128>,
    applied_theme: Option<Theme>,
    /// Resolved theme the egui style was last applied for (T291).
    styled_for: Option<egui::Theme>,
    pig: Option<egui::TextureHandle>,
    subscription: String,
    last_traffic: Option<(u64, u64, Instant)>,
    up_speed: f64,
    down_speed: f64,
    traffic: traffic::TrafficSampler,
    tab: Tab,
    settings_port: String,
    settings_mtu: String,
    settings_export_path: String,
    settings_reset_armed: bool,
    settings_synced: Option<Settings>,
    settings_pending: Option<Settings>,
    settings_search: SettingsSearch,
    settings_error: Option<String>,
    settings_saved_at: Option<Instant>,
    processes: Vec<apps::AppEntry>,
    processes_at: Instant,
    /// Background `apps::scan` in flight (T291): the UI only polls this.
    processes_rx: Option<std::sync::mpsc::Receiver<Vec<apps::AppEntry>>>,
    /// Background `split::apply` in flight (T291).
    split_apply_rx: Option<std::sync::mpsc::Receiver<Result<usize, String>>>,
    /// Cached `split::available` answer and when it was taken (T291).
    split_available: Option<bool>,
    split_checked_at: Instant,
    split_probe_rx: Option<std::sync::mpsc::Receiver<bool>>,
    /// Background settings file operation in flight (T291).
    settings_op_rx: Option<std::sync::mpsc::Receiver<Result<SettingsOpResult, String>>>,
    /// Cached server grouping for `groups_snapshot` (T291).
    groups_snapshot: Option<Arc<EngineState>>,
    groups: Vec<servers::CountryGroup>,
    apps_query: String,
    apps_selection: BTreeSet<String>,
    apps_note: Option<String>,
    flags: flags::FlagTextures,
    screenshot: Option<PathBuf>,
    screenshot_requested_at: Option<Instant>,
    screenshot_saved: Arc<AtomicBool>,
    /// `SVWIN_GUI_PROBE=1` in a screenshot run: calibrate once after loading.
    auto_probe: bool,
    auto_probe_sent: bool,
}

impl GuiApp {
    fn new(
        cc: &eframe::CreationContext<'_>,
        options: EngineOptions,
        started: Instant,
        icon: Option<egui::IconData>,
        screenshot: Option<PathBuf>,
    ) -> Self {
        let fonts_at = Instant::now();
        install_fonts(&cc.egui_ctx);
        log::info!("gui: fonts loaded in {} ms", fonts_at.elapsed().as_millis());
        let subscription = options.subscription.clone().unwrap_or_default();
        let selection = options.settings.selected_apps.iter().cloned().collect();
        let tray_enabled = options.settings.tray;
        let engine_at = Instant::now();
        let engine = EngineHandle::spawn(options.clone());
        log::info!(
            "gui: engine started in {} ms",
            engine_at.elapsed().as_millis()
        );
        if !subscription.trim().is_empty() {
            engine.send(Command::SetSubscription(subscription.clone()));
            // Startup (T228): cached servers appear immediately, the
            // provider refresh lands in the background.
            engine.send(Command::LoadCached);
        }
        if tray_enabled {
            #[cfg(target_os = "linux")]
            tray::spawn(engine.clone());
        }
        // The engine wakes this context on every state change, so the UI
        // does not poll at 10 fps while idle (T291).
        {
            let ctx = cc.egui_ctx.clone();
            engine.set_repaint_callback(Some(Arc::new(move || ctx.request_repaint())));
        }
        let pig = icon.map(|icon| {
            cc.egui_ctx.load_texture(
                "svwin-pig",
                egui::ColorImage::from_rgba_unmultiplied(
                    [icon.width as usize, icon.height as usize],
                    &icon.rgba,
                ),
                egui::TextureOptions::LINEAR,
            )
        });
        log::info!(
            "gui: window created after {} ms",
            started.elapsed().as_millis()
        );
        // Visual checks may open another tab; production always starts on "Обзор".
        let tab = match std::env::var("SVWIN_GUI_TAB").as_deref() {
            Ok("apps") if screenshot.is_some() => Tab::Apps,
            Ok("log") if screenshot.is_some() => Tab::Log,
            Ok("settings") if screenshot.is_some() => Tab::Settings,
            _ => Tab::Overview,
        };
        Self {
            engine,
            started,
            first_frame_ms: None,
            applied_theme: None,
            styled_for: None,
            pig,
            subscription,
            last_traffic: None,
            up_speed: 0.0,
            down_speed: 0.0,
            traffic: traffic::TrafficSampler::new(),
            tab,
            settings_port: String::new(),
            settings_mtu: String::new(),
            settings_export_path: Settings::export_path().map_or_else(
                || "settings-export.json".to_owned(),
                |path| path.display().to_string(),
            ),
            settings_reset_armed: false,
            settings_synced: None,
            settings_pending: None,
            settings_search: SettingsSearch::new(),
            settings_error: None,
            settings_saved_at: None,
            processes: Vec::new(),
            processes_at: Instant::now()
                .checked_sub(Duration::from_secs(3))
                .unwrap_or_else(Instant::now),
            processes_rx: None,
            split_apply_rx: None,
            split_available: None,
            split_checked_at: Instant::now()
                .checked_sub(Duration::from_secs(60))
                .unwrap_or_else(Instant::now),
            split_probe_rx: None,
            settings_op_rx: None,
            groups_snapshot: None,
            groups: Vec::new(),
            apps_query: String::new(),
            apps_selection: selection,
            apps_note: None,
            flags: flags::FlagTextures::default(),
            auto_probe: screenshot.is_some()
                && std::env::var_os("SVWIN_GUI_PROBE").is_some_and(|value| value != "0"),
            auto_probe_sent: false,
            screenshot,
            screenshot_requested_at: None,
            screenshot_saved: Arc::new(AtomicBool::new(false)),
        }
    }

    fn update_speeds(&mut self, state: &EngineState) {
        let now = Instant::now();
        match self.last_traffic {
            Some((up, down, at)) => {
                let current = (state.stats.up_bytes, state.stats.down_bytes);
                let elapsed = now.duration_since(at);
                // The TUN counters arrive once per second: keep the baseline
                // until they move, so the speed is the delta over the real
                // interval instead of a spike over one 200 ms frame.
                if current != (up, down) && elapsed >= Duration::from_millis(200) {
                    let (up_speed, down_speed) = traffic::rates((up, down), current, elapsed);
                    self.up_speed = up_speed;
                    self.down_speed = down_speed;
                    self.last_traffic = Some((current.0, current.1, now));
                } else if elapsed >= Duration::from_secs(2) {
                    self.up_speed = 0.0;
                    self.down_speed = 0.0;
                }
            }
            None => {
                self.last_traffic = Some((state.stats.up_bytes, state.stats.down_bytes, now));
            }
        }
        if state.phase == Phase::Connected {
            // A missing answer keeps the last graph instead of feeding zeros.
            if state.stats.available {
                self.traffic.sample(now, self.down_speed, self.up_speed);
            }
        } else {
            self.last_traffic = None;
            self.up_speed = 0.0;
            self.down_speed = 0.0;
            self.traffic.reset();
        }
    }

    /// Collects a finished background app scan, if any (T291).
    fn poll_processes(&mut self) {
        let Some(rx) = &self.processes_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(list) => {
                self.processes = list;
                self.processes_at = Instant::now();
                self.processes_rx = None;
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.processes_rx = None;
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
        }
    }

    /// Starts a background `/proc` scan when the cached list is stale: the
    /// scan reads every process's cmdline/environ and must not run on the
    /// UI thread (T291).
    fn refresh_processes(&mut self) {
        self.poll_processes();
        if self.processes_rx.is_none() && self.processes_at.elapsed() >= Duration::from_secs(2) {
            let (tx, rx) = std::sync::mpsc::channel();
            self.processes_rx = Some(rx);
            let engine = self.engine.clone();
            std::thread::spawn(move || {
                let _ = tx.send(apps::scan());
                engine.wake_repaint();
            });
        }
    }

    /// Collects a finished background split-tunnel apply, if any (T291).
    fn poll_split_apply(&mut self) {
        let Some(rx) = &self.split_apply_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(Ok(count)) => {
                self.apps_note = Some(format!("Сплит-туннель: {count} приложений"));
                self.split_apply_rx = None;
            }
            Ok(Err(error)) => {
                self.apps_note = Some(format!(
                    "{error}; выбор сохранён и применится при подключении"
                ));
                self.split_apply_rx = None;
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.split_apply_rx = None;
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
        }
    }

    /// Cached `split::available` (T291): one background probe at most every
    /// 5 s instead of a Unix-socket connect on every frame.
    fn split_available_cached(&mut self) -> Option<bool> {
        if let Some(rx) = &self.split_probe_rx {
            match rx.try_recv() {
                Ok(available) => {
                    self.split_available = Some(available);
                    self.split_checked_at = Instant::now();
                    self.split_probe_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.split_probe_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        if self.split_probe_rx.is_none()
            && self.split_checked_at.elapsed() >= Duration::from_secs(5)
        {
            let (tx, rx) = std::sync::mpsc::channel();
            self.split_probe_rx = Some(rx);
            let engine = self.engine.clone();
            std::thread::spawn(move || {
                let _ = tx.send(split::available());
                engine.wake_repaint();
            });
        }
        self.split_available
    }

    fn commit_apps(&mut self, tun_mode: bool) {
        let selected = apps::sorted_selection(&self.apps_selection);
        self.engine.send(Command::SetApps(selected.clone()));
        if tun_mode && self.split_apply_rx.is_none() {
            // `split::apply` blocks on the daemon socket (up to ~800 ms of
            // timeouts): it runs on a background thread now (T291).
            let (tx, rx) = std::sync::mpsc::channel();
            self.split_apply_rx = Some(rx);
            self.apps_note = Some("Применяю сплит-туннель…".to_owned());
            let engine = self.engine.clone();
            std::thread::spawn(move || {
                let result = split::apply(&selected).map(|()| selected.len());
                let _ = tx.send(result);
                engine.wake_repaint();
            });
        }
    }

    fn header(&mut self, ui: &mut Ui, state: &EngineState, pal: &Palette) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            if let Some(pig) = &self.pig {
                ui.add(
                    egui::Image::new(pig)
                        .fit_to_exact_size(vec2(24.0, 24.0))
                        .corner_radius(4),
                );
            }
            ui.label(theme::heading("SvWin", pal));
            theme::status_badge(ui, pal, phase_label(state.phase), badge_tone(state.phase));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    egui::RichText::new(concat!("v", env!("CARGO_PKG_VERSION")))
                        .font(theme::mono(11.0))
                        .color(pal.muted),
                );
                if state.settings.tun {
                    ui.label(theme::caption("режим: весь ПК", pal));
                } else {
                    ui.label(theme::caption("режим: SOCKS5", pal));
                }
            });
        });
        let rect = ui.max_rect();
        ui.painter().hline(
            rect.x_range(),
            rect.bottom() + 4.0,
            Stroke::new(1.0, pal.border),
        );
    }

    fn servers_column(&mut self, ui: &mut Ui, state: &Arc<EngineState>, pal: &Palette) {
        ui.label(theme::heading("Подписка", pal));
        ui.add_space(8.0);
        let edit = ui.add(
            egui::TextEdit::singleline(&mut self.subscription)
                .hint_text("https://… или vless://…")
                .font(theme::body(13.0))
                .desired_width(f32::INFINITY),
        );
        let submitted = edit.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let load = theme::small_button(ui, pal, None, "Загрузить/Обновить");
            if load.clicked() || submitted {
                self.engine
                    .send(Command::SetSubscription(self.subscription.clone()));
                self.engine.send(Command::Load);
            }
            if let Some(hwid) = &state.hwid {
                ui.label(
                    egui::RichText::new(format!("HWID {}", short(hwid)))
                        .font(theme::mono(11.0))
                        .color(pal.muted),
                );
            }
        });
        if let Some(source) = &state.source {
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(shorten(source, 38))
                    .font(theme::body(11.0))
                    .color(pal.muted),
            );
        }
        ui.add_space(16.0);
        ui.horizontal(|ui| {
            ui.label(theme::heading(
                &format!("Серверы · {}", state.servers.len()),
                pal,
            ));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if theme::small_button(ui, pal, Some(Icon::Pulse), "Пинг").clicked() {
                    self.engine.send(Command::Probe);
                }
                ui.label(
                    egui::RichText::new("мс")
                        .font(theme::body(11.0))
                        .color(pal.muted),
                );
            });
        });
        let best = state.best.as_deref().and_then(|tag| {
            state
                .servers
                .iter()
                .find(|server| server.tag == tag)
                .and_then(|server| server.ping_ms.map(|ms| (tag, ms)))
        });
        if let Some((best, ms)) = best {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!("Лучший: {best} · {ms} мс"))
                        .font(theme::body(11.0))
                        .color(pal.success),
                );
                if state.selected.as_deref() != Some(best)
                    && theme::small_button(ui, pal, None, "Выбрать лучший").clicked()
                {
                    self.engine.send(Command::SelectServer(best.to_owned()));
                }
            });
        }
        if let Some(note) = &state.ping_note {
            ui.label(egui::RichText::new(note).font(theme::body(11.0)).color(
                if note.contains("недоступен") {
                    pal.warning
                } else {
                    pal.muted
                },
            ));
        }

        // Grouping depends only on the (immutable) snapshot's tags: rebuild
        // it only when the snapshot itself changed (T291).
        if !self
            .groups_snapshot
            .as_ref()
            .is_some_and(|snapshot| Arc::ptr_eq(snapshot, state))
        {
            self.groups = servers::group_servers(&state.servers);
            self.groups_snapshot = Some(Arc::clone(state));
        }
        let height = (ui.available_height() - 8.0).max(80.0);
        egui::ScrollArea::vertical()
            .id_salt("server_list")
            .auto_shrink([false, false])
            .max_height(height)
            .show(ui, |ui| {
                if let Some(tag) =
                    servers::server_list(ui, state, pal, &mut self.flags, &self.groups)
                {
                    self.engine.send(Command::SelectServer(tag));
                }
            });
    }

    fn tabs(&mut self, ui: &mut Ui, pal: &Palette) {
        let width = ui.available_width();
        let (rect, _) = ui.allocate_exact_size(vec2(width, theme::TAB_HEIGHT), Sense::hover());
        ui.painter().hline(
            rect.x_range(),
            rect.bottom() - 0.5,
            Stroke::new(1.0, pal.border),
        );
        let mut x = rect.left();
        for tab in Tab::ALL {
            let font = theme::body(13.0);
            let galley =
                ui.painter()
                    .layout_no_wrap(tab.label().to_owned(), font.clone(), pal.text);
            let tab_width = galley.size().x + 24.0;
            let tab_rect =
                Rect::from_min_size(egui::pos2(x, rect.top()), vec2(tab_width, rect.height()));
            let response = ui.interact(tab_rect, ui.scope_id().with(("tab", tab)), Sense::click());
            let active = self.tab == tab;
            if response.hovered() && !active {
                ui.painter()
                    .rect_filled(tab_rect.shrink(2.0), CornerRadius::same(4), pal.hover);
            }
            let color = if active { pal.text } else { pal.secondary };
            ui.painter().text(
                egui::pos2(x + 12.0, rect.center().y),
                Align2::LEFT_CENTER,
                tab.label(),
                if active { theme::semibold(13.0) } else { font },
                color,
            );
            if active {
                ui.painter().rect_filled(
                    Rect::from_min_size(
                        egui::pos2(x + 12.0, rect.bottom() - 2.0),
                        vec2(tab_width - 24.0, 2.0),
                    ),
                    0,
                    pal.accent,
                );
            }
            if response.clicked() {
                self.tab = tab;
            }
            x += tab_width;
        }
    }

    fn overview_tab(&mut self, ui: &mut Ui, state: &EngineState, pal: &Palette) {
        self.mode_card(ui, state, pal);
        ui.add_space(12.0);
        self.connection_card(ui, state, pal);
        ui.add_space(12.0);
        theme::card_frame(pal).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            traffic::details_panel(
                ui,
                pal,
                state,
                self.down_speed,
                self.up_speed,
                &self.traffic,
            );
        });
    }

    fn mode_card(&mut self, ui: &mut Ui, state: &EngineState, pal: &Palette) {
        theme::card_frame(pal).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(theme::heading("Режим подключения", pal));
            ui.add_space(8.0);
            let enabled = !state.phase.is_on();
            if let Some(tun) = segmented(ui, pal, enabled, state.settings.tun) {
                self.engine.send(Command::SetMode(tun));
            }
            ui.add_space(8.0);
            ui.label(
                egui::RichText::new(if state.settings.tun {
                    "Весь трафик ПК идёт через туннель. Запускается демон через sudo -n."
                } else {
                    "Прокси для приложений, которые сами настроены на SOCKS5."
                })
                .font(theme::body(11.0))
                .color(pal.secondary),
            );
            if !state.settings.tun {
                ui.label(
                    egui::RichText::new(format!(
                        "Приложения через VPN: укажите SOCKS5 127.0.0.1:{} в их настройках.",
                        state.settings.socks_port
                    ))
                    .font(theme::body(11.0))
                    .color(pal.secondary),
                );
            }
        });
    }

    fn connection_card(&mut self, ui: &mut Ui, state: &EngineState, pal: &Palette) {
        theme::card_frame(pal).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(theme::heading("Подключение", pal));
            ui.add_space(8.0);
            let on = state.phase.is_on();
            let (label, detail) = match state.phase {
                Phase::Connected => (
                    "Туннель работает",
                    if state.settings.tun {
                        "TUN · весь ПК".to_owned()
                    } else {
                        "локальный прокси".to_owned()
                    },
                ),
                Phase::Connecting => ("Поднимаем туннель…", String::new()),
                Phase::Loading => ("Загружаем подписку из кэша…", String::new()),
                Phase::Checking => ("Проверяем…", String::new()),
                Phase::Error => ("Ошибка", String::new()),
                Phase::Disconnected => ("Туннель выключен", String::new()),
            };
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(egui::RichText::new(label).font(theme::body(13.0)).color(
                        if state.phase == Phase::Error {
                            pal.error
                        } else {
                            pal.text
                        },
                    ));
                    if !detail.is_empty() {
                        ui.label(
                            egui::RichText::new(detail)
                                .font(theme::mono(11.0))
                                .color(pal.secondary),
                        );
                    }
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let fill = if on { pal.destructive } else { pal.accent };
                    let text = if on {
                        "Отключить"
                    } else {
                        "Подключить"
                    };
                    if theme::action_button(ui, pal, text, fill).clicked() {
                        self.engine.send(Command::ToggleConnect);
                    }
                    ui.add_space(16.0);
                    ui.label(
                        egui::RichText::new(format!(
                            "SOCKS5 127.0.0.1:{}",
                            state.settings.socks_port
                        ))
                        .font(theme::mono(11.0))
                        .color(pal.secondary),
                    );
                });
            });
            // While the tunnel runs, the failover may have moved the active
            // server away from the manual selection: show what actually
            // carries the traffic.
            let shown = state
                .servers
                .iter()
                .find(|server| server.active)
                .or_else(|| {
                    state
                        .selected
                        .as_deref()
                        .and_then(|tag| state.servers.iter().find(|entry| entry.tag == tag))
                });
            if let Some(server) = shown {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label(theme::caption("Сервер", pal));
                    if let Some(code) = servers::server_code(&server.tag)
                        && !self.flags.inline(ui, &code)
                    {
                        let (rect, _) = ui.allocate_exact_size(flags::SIZE, Sense::hover());
                        servers::iso_badge(ui, rect, &code);
                    }
                    ui.label(
                        egui::RichText::new(servers::display_name(&server.tag))
                            .font(theme::body(13.0))
                            .color(pal.text),
                    );
                    ui.label(
                        egui::RichText::new(server.protocol)
                            .font(theme::mono(11.0))
                            .color(pal.muted),
                    );
                });
            }
            if state.phase == Phase::Error
                && let Some(error) = &state.error
            {
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new(error)
                        .font(theme::body(11.0))
                        .color(pal.error),
                );
                if state.settings.tun {
                    ui.add_space(4.0);
                    if theme::small_button(ui, pal, None, "Переключиться на SOCKS5").clicked()
                    {
                        self.engine.send(Command::SetMode(false));
                    }
                }
            }
        });
    }

    fn apps_tab(&mut self, ui: &mut Ui, state: &EngineState, pal: &Palette) {
        if state.settings.tun {
            let note = match self.split_available_cached() {
                Some(true) => format!(
                    "Сплит-туннель по приложениям: выбрано {}. Изменения применяются к работающему TUN.",
                    self.apps_selection.len()
                ),
                Some(false) => {
                    "Демон TUN не отвечает: выбор сохранится и применится при подключении."
                        .to_owned()
                }
                None => "Проверяю демон TUN…".to_owned(),
            };
            ui.label(
                egui::RichText::new(note)
                    .font(theme::body(11.0))
                    .color(pal.secondary),
            );
        } else {
            ui.label(
                egui::RichText::new(format!(
                    "Режим SOCKS5: приложения должны сами использовать прокси 127.0.0.1:{}. \
                     Выбор ниже действует в режиме «Весь ПК».",
                    state.settings.socks_port
                ))
                .font(theme::body(11.0))
                .color(pal.secondary),
            );
        }
        if let Some(note) = &self.apps_note {
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(note)
                    .font(theme::body(11.0))
                    .color(pal.muted),
            );
        }
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            let width = (ui.available_width() - 220.0).max(120.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.apps_query)
                    .hint_text("Поиск приложения или PID")
                    .font(theme::body(13.0))
                    .desired_width(width),
            );
            if theme::small_button(ui, pal, None, "Выбрать все").clicked() {
                for app in apps::filter(&self.processes, &self.apps_query) {
                    self.apps_selection.insert(app.name.clone());
                }
                let tun = state.settings.tun;
                self.commit_apps(tun);
            }
            if theme::small_button(ui, pal, None, "Снять").clicked() {
                for app in apps::filter(&self.processes, &self.apps_query) {
                    self.apps_selection.remove(&app.name);
                }
                let tun = state.settings.tun;
                self.commit_apps(tun);
            }
        });
        ui.add_space(8.0);
        let filtered: Vec<apps::AppEntry> = apps::filter(&self.processes, &self.apps_query)
            .into_iter()
            .cloned()
            .collect();
        ui.label(
            egui::RichText::new(format!(
                "Запущено приложений: {} · выбрано {}",
                filtered.len(),
                self.apps_selection.len()
            ))
            .font(theme::body(11.0))
            .color(pal.muted),
        );
        ui.add_space(4.0);
        let mut toggled = Vec::new();
        egui::ScrollArea::vertical()
            .id_salt("apps_list")
            .auto_shrink([false, false])
            .max_height((ui.available_height() - 8.0).max(80.0))
            .show(ui, |ui| {
                let width = ui.available_width();
                for app in &filtered {
                    let selected = self.apps_selection.contains(app.key());
                    if app_row(ui, pal, width, app, selected) {
                        toggled.push(app.name.clone());
                    }
                }
                if filtered.is_empty() {
                    ui.add_space(16.0);
                    ui.label(
                        egui::RichText::new("Ничего не найдено")
                            .font(theme::body(13.0))
                            .color(pal.secondary),
                    );
                }
            });
        if !toggled.is_empty() {
            for name in toggled {
                if !self.apps_selection.remove(&name) {
                    self.apps_selection.insert(name);
                }
            }
            let tun = state.settings.tun;
            self.commit_apps(tun);
        }
    }

    fn log_tab(&mut self, ui: &mut Ui, state: &EngineState, pal: &Palette) {
        ui.horizontal(|ui| {
            ui.label(theme::heading("Журнал", pal));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if theme::small_button(ui, pal, Some(Icon::Clear), "Очистить").clicked() {
                    self.engine.send(Command::ClearLog);
                }
                if theme::small_button(ui, pal, Some(Icon::Copy), "Скопировать").clicked()
                {
                    let text = state
                        .log
                        .iter()
                        .map(|line| line.text.as_str())
                        .collect::<Vec<_>>()
                        .join("\n");
                    ui.ctx().copy_text(text);
                }
            });
        });
        ui.add_space(4.0);
        let counters = if state.stats.available {
            format!(
                "принято {} · отдано {} · соединения {}",
                engine::format_bytes(state.stats.down_bytes),
                engine::format_bytes(state.stats.up_bytes),
                logs::format_connections(
                    state.stats.active_connections,
                    state.stats.total_connections
                )
            )
        } else {
            "принято — · отдано — · соединения —".to_owned()
        };
        ui.label(
            egui::RichText::new(counters)
                .font(theme::mono(11.0))
                .color(pal.muted),
        );
        ui.add_space(12.0);
        let width = ui.available_width().min(720.0);
        egui::ScrollArea::vertical()
            .id_salt("log_list")
            .stick_to_bottom(true)
            .auto_shrink([false, false])
            .max_height(ui.available_height())
            .show(ui, |ui| {
                ui.set_max_width(width);
                if state.log.is_empty() {
                    ui.label(
                        egui::RichText::new("Журнал пуст")
                            .font(theme::body(11.0))
                            .color(pal.muted),
                    );
                }
                for line in state.log.iter() {
                    let color = match line.level {
                        logs::LogLevel::Info => pal.log,
                        logs::LogLevel::Warn => pal.warning,
                        logs::LogLevel::Error => pal.error,
                    };
                    let mut job = egui::text::LayoutJob::default();
                    job.append(
                        &line.text,
                        0.0,
                        egui::TextFormat {
                            font_id: theme::mono(12.0),
                            line_height: Some(18.0),
                            color,
                            ..Default::default()
                        },
                    );
                    ui.add(
                        egui::Label::new(job)
                            .wrap_mode(egui::TextWrapMode::Wrap)
                            .selectable(true),
                    );
                }
            });
    }

    fn settings_tab(&mut self, ui: &mut Ui, state: &EngineState, pal: &Palette) {
        if self.settings_synced.as_ref() != Some(&state.settings) {
            self.settings_synced = Some(state.settings.clone());
            self.settings_pending = Some(state.settings.clone());
            self.settings_port = state.settings.socks_port.to_string();
            self.settings_mtu = state.settings.mtu.to_string();
        }
        let Some(mut next) = self.settings_pending.clone() else {
            return;
        };
        if ui.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Tab)) {
            self.settings_search.select_next();
        }
        if ui.input_mut(|input| input.consume_key(egui::Modifiers::SHIFT, egui::Key::Tab)) {
            self.settings_search.select_prev();
        }
        let enter =
            ui.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Enter));
        if ui.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Escape)) {
            let had_query = !self.settings_search.query.is_empty();
            self.settings_search.escape();
            if !had_query && let Some(synced) = self.settings_synced.clone() {
                next = synced.clone();
                self.settings_port = synced.socks_port.to_string();
                self.settings_mtu = synced.mtu.to_string();
            }
        }
        ui.label(theme::heading("Настройки", pal));
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let mut query = self.settings_search.query.clone();
            let response = ui.add(
                egui::TextEdit::singleline(&mut query)
                    .hint_text("Поиск настроек…")
                    .font(theme::body(13.0))
                    .desired_width((ui.available_width() - 96.0).max(120.0)),
            );
            if response.changed() {
                self.settings_search.set_query(query);
            }
            if theme::small_button(ui, pal, None, "Сброс").clicked() {
                self.settings_search.escape();
            }
        });
        ui.add_space(12.0);
        egui::Grid::new("settings")
            .num_columns(2)
            .spacing([16.0, 12.0])
            .min_col_width(140.0)
            .show(ui, |ui| {
                for field in self.settings_search.matched.clone() {
                    // The value editors only apply to their own mode.
                    if (field == SettingsField::HwidValue && next.hwid_mode != HwidChoice::Custom)
                        || (field == SettingsField::HwidPreset
                            && next.hwid_mode != HwidChoice::Preset)
                    {
                        continue;
                    }
                    let selected = self.settings_search.selected == Some(field);
                    let label =
                        highlighted_label(ui, field.label(), &self.settings_search.query, selected);
                    ui.label(label);
                    match field {
                        SettingsField::Theme => {
                            egui::ComboBox::from_id_salt("theme")
                                .selected_text(next.theme.label())
                                .width(160.0)
                                .show_ui(ui, |ui| {
                                    for theme in Theme::ALL {
                                        ui.selectable_value(&mut next.theme, theme, theme.label());
                                    }
                                });
                        }
                        SettingsField::SocksPort => {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.settings_port)
                                    .font(theme::mono(12.0))
                                    .desired_width(90.0),
                            );
                        }
                        SettingsField::Tun => {
                            ui.checkbox(&mut next.tun, "");
                        }
                        SettingsField::Ipv6 => {
                            ui.checkbox(&mut next.ipv6, "");
                        }
                        SettingsField::Mtu => {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.settings_mtu)
                                    .font(theme::mono(12.0))
                                    .desired_width(90.0),
                            );
                        }
                        SettingsField::Tray => {
                            ui.checkbox(&mut next.tray, "");
                        }
                        SettingsField::Hwid => {
                            egui::ComboBox::from_id_salt("hwid_mode")
                                .selected_text(next.hwid_mode.label())
                                .width(160.0)
                                .show_ui(ui, |ui| {
                                    for choice in HwidChoice::ALL {
                                        ui.selectable_value(
                                            &mut next.hwid_mode,
                                            choice,
                                            choice.label(),
                                        );
                                    }
                                });
                        }
                        SettingsField::HwidValue => {
                            ui.add(
                                egui::TextEdit::singleline(&mut next.hwid_value)
                                    .font(theme::mono(12.0))
                                    .desired_width(220.0),
                            );
                        }
                        SettingsField::HwidPreset => {
                            ui.add(
                                egui::TextEdit::singleline(&mut next.preset_value)
                                    .font(theme::mono(12.0))
                                    .desired_width(220.0),
                            );
                        }
                        SettingsField::HwidCurrent => {
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new(masked_hwid_label(&next))
                                        .font(theme::mono(12.0)),
                                );
                                if theme::small_button(ui, pal, None, "Сбросить на авто").clicked()
                                {
                                    next.reset_hwid_to_auto();
                                }
                            });
                        }
                        SettingsField::ExportPath => {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.settings_export_path)
                                    .font(theme::body(12.0))
                                    .desired_width(220.0),
                            );
                        }
                        SettingsField::Check => {
                            if theme::small_button(ui, pal, Some(Icon::Pulse), "Проверить")
                                .clicked()
                            {
                                self.engine.send(Command::Check);
                            }
                        }
                    }
                    ui.end_row();
                }
            });
        if self.settings_search.matched.is_empty() {
            ui.label(
                egui::RichText::new("Ничего не найдено")
                    .font(theme::body(11.0))
                    .color(pal.secondary),
            );
        }
        self.settings_pending = Some(next.clone());
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if theme::small_button(ui, pal, None, "Применить").clicked() || enter {
                self.apply_settings();
            }
            if theme::small_button(ui, pal, None, "Экспорт").clicked() {
                let path = self.settings_export_path.trim();
                if path.is_empty() {
                    self.settings_error = Some("экспорт: укажите путь".to_owned());
                } else {
                    // File I/O runs on a background thread (T291).
                    let target = PathBuf::from(path);
                    let settings = state.settings.clone();
                    self.spawn_settings_op(move || {
                        settings
                            .save_to(&target)
                            .map_err(|error| format!("не удалось экспортировать: {error}"))?;
                        Ok(SettingsOpResult::Exported)
                    });
                }
            }
            if theme::small_button(ui, pal, None, "Импорт").clicked() {
                let path = self.settings_export_path.trim();
                if path.is_empty() {
                    self.settings_error = Some("импорт: укажите путь".to_owned());
                } else {
                    let source = PathBuf::from(path);
                    let engine = self.engine.clone();
                    self.spawn_settings_op(move || {
                        let imported = Settings::import_from(&source)
                            .map_err(|error| format!("импорт: {error}"))?;
                        imported
                            .save()
                            .map_err(|error| format!("не удалось сохранить: {error}"))?;
                        engine.send(Command::UpdateSettings(Box::new(imported.clone())));
                        Ok(SettingsOpResult::Imported(imported))
                    });
                }
            }
        });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if self.settings_reset_armed {
                if theme::small_button(ui, pal, None, "Подтвердить сброс").clicked()
                {
                    let defaults = Settings::default();
                    let engine = self.engine.clone();
                    self.spawn_settings_op(move || {
                        defaults
                            .save()
                            .map_err(|error| format!("не удалось сохранить: {error}"))?;
                        engine.send(Command::UpdateSettings(Box::new(defaults.clone())));
                        Ok(SettingsOpResult::Reset(defaults))
                    });
                }
                if theme::small_button(ui, pal, None, "Отмена").clicked() {
                    self.settings_reset_armed = false;
                }
            } else if theme::small_button(ui, pal, None, "Сбросить настройки").clicked()
            {
                self.settings_reset_armed = true;
            }
        });
        if let Some(error) = &self.settings_error {
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(error)
                    .font(theme::body(11.0))
                    .color(pal.error),
            );
        } else if self
            .settings_saved_at
            .is_some_and(|at| at.elapsed() < Duration::from_secs(2))
        {
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new("Сохранено")
                    .font(theme::body(11.0))
                    .color(pal.success),
            );
        }
        if let Some(result) = &state.check_result {
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(result)
                    .font(theme::body(11.0))
                    .color(pal.secondary),
            );
        }
    }

    /// Runs one settings file operation on a background thread (T291); a
    /// second operation is dropped while one is in flight.
    fn spawn_settings_op(
        &mut self,
        work: impl FnOnce() -> Result<SettingsOpResult, String> + Send + 'static,
    ) {
        if self.settings_op_rx.is_some() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        self.settings_op_rx = Some(rx);
        let engine = self.engine.clone();
        std::thread::spawn(move || {
            let _ = tx.send(work());
            engine.wake_repaint();
        });
    }

    /// Collects a finished settings operation, if any (T291).
    fn poll_settings_op(&mut self) {
        let Some(rx) = &self.settings_op_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(Ok(
                SettingsOpResult::Applied(settings)
                | SettingsOpResult::Imported(settings)
                | SettingsOpResult::Reset(settings),
            )) => {
                self.settings_port = settings.socks_port.to_string();
                self.settings_mtu = settings.mtu.to_string();
                self.settings_synced = Some(settings.clone());
                self.settings_pending = Some(settings);
                self.settings_reset_armed = false;
                self.settings_error = None;
                self.settings_saved_at = Some(Instant::now());
                self.settings_op_rx = None;
            }
            Ok(Ok(SettingsOpResult::Exported)) => {
                self.settings_error = None;
                self.settings_saved_at = Some(Instant::now());
                self.settings_op_rx = None;
            }
            Ok(Err(error)) => {
                self.settings_error = Some(error);
                self.settings_op_rx = None;
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.settings_op_rx = None;
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
        }
    }

    /// Validates the pending settings, persists them and forwards them to the engine.
    fn apply_settings(&mut self) {
        let Some(mut next) = self.settings_pending.clone() else {
            return;
        };
        if let Err(error) = validate_hwid(&next) {
            self.settings_error = Some(error);
            return;
        }
        match (
            self.settings_port.trim().parse::<u16>(),
            self.settings_mtu.trim().parse::<usize>(),
        ) {
            (Ok(port), Ok(mtu)) => {
                next.socks_port = port;
                next.mtu = mtu;
                match next.validate() {
                    Ok(()) => {
                        let engine = self.engine.clone();
                        self.spawn_settings_op(move || {
                            next.save()
                                .map_err(|error| format!("не удалось сохранить: {error}"))?;
                            engine.send(Command::UpdateSettings(Box::new(next.clone())));
                            Ok(SettingsOpResult::Applied(next))
                        });
                    }
                    Err(error) => self.settings_error = Some(error),
                }
            }
            (Err(_), _) => {
                self.settings_error = Some("порт SOCKS5: целое число 1..=65535".to_owned());
            }
            (_, Err(_)) => {
                self.settings_error = Some(format!(
                    "MTU: целое число {}..={}",
                    crate::settings::MIN_MTU,
                    crate::settings::MAX_MTU
                ));
            }
        }
    }

    fn handle_screenshot(&mut self, ctx: &egui::Context, state: &EngineState) {
        let Some(path) = self.screenshot.clone() else {
            return;
        };
        match self.screenshot_requested_at {
            None => {
                // A probe screenshot waits for the calibration to finish.
                let (ready, timeout) = if self.auto_probe {
                    (
                        state.ping_note.is_some() || state.phase == Phase::Error,
                        Duration::from_secs(30),
                    )
                } else {
                    (
                        !state.servers.is_empty() || state.phase == Phase::Error,
                        Duration::from_secs(4),
                    )
                };
                if ready || self.started.elapsed() > timeout {
                    let saved = Arc::clone(&self.screenshot_saved);
                    let repaint = ctx.clone();
                    ctx.request_screenshot(move |image| {
                        match save_png(&path, &image) {
                            Ok(()) => {
                                log::info!("gui: screenshot saved to {}", path.display());
                                saved.store(true, Ordering::Relaxed);
                            }
                            Err(error) => {
                                log::error!(
                                    "gui: cannot save screenshot {}: {error}",
                                    path.display()
                                );
                                saved.store(true, Ordering::Relaxed);
                            }
                        }
                        repaint.request_repaint();
                    });
                    self.screenshot_requested_at = Some(Instant::now());
                }
                ctx.request_repaint_after(Duration::from_millis(100));
            }
            Some(at) => {
                if self.screenshot_saved.load(Ordering::Relaxed)
                    || at.elapsed() > Duration::from_secs(8)
                {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                ctx.request_repaint_after(Duration::from_millis(100));
            }
        }
    }
}

impl eframe::App for GuiApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let elapsed = self.started.elapsed().as_millis();
        if self.first_frame_ms.is_none() {
            self.first_frame_ms = Some(elapsed);
            log::info!(
                "gui: first frame after {elapsed} ms, screen {:?}, ppp {}",
                ctx.viewport_rect().size(),
                ctx.pixels_per_point()
            );
        }
        let state = self.engine.snapshot();
        self.poll_settings_op();
        self.poll_split_apply();
        if state.quit {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if state.focus_requested {
            self.engine.clear_focus();
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }
        if self.applied_theme != Some(state.settings.theme) {
            ctx.set_theme(match state.settings.theme {
                Theme::Dark => egui::ThemePreference::Dark,
                Theme::Light => egui::ThemePreference::Light,
                Theme::System => egui::ThemePreference::System,
            });
            self.applied_theme = Some(state.settings.theme);
        }
        let resolved = match state.settings.theme {
            Theme::Dark => egui::Theme::Dark,
            Theme::Light => egui::Theme::Light,
            Theme::System => ctx.theme(),
        };
        let pal = Palette::of(resolved);
        // The full style rebuild runs only when the resolved theme changes,
        // not on every frame (T291).
        if self.styled_for != Some(resolved) {
            theme::apply_style(&ctx, &pal, resolved);
            self.styled_for = Some(resolved);
        }

        if ctx.input_mut(|input| {
            input.consume_key(egui::Modifiers::CTRL | egui::Modifiers::SHIFT, egui::Key::V)
        }) {
            self.engine.send(Command::ToggleConnect);
        }
        if self.auto_probe
            && !self.auto_probe_sent
            && !state.servers.is_empty()
            && !state.calibrating
            && state.ping_note.is_none()
        {
            self.engine.send(Command::Probe);
            self.auto_probe_sent = true;
        }
        self.update_speeds(&state);
        if self.tab == Tab::Apps {
            self.refresh_processes();
        }
        self.handle_screenshot(&ctx, &state);

        egui::Panel::top("header")
            .frame(egui::Frame::NONE.fill(pal.window).inner_margin(Margin {
                left: 16,
                right: 16,
                top: 12,
                bottom: 8,
            }))
            .show(ui, |ui| self.header(ui, &state, &pal));

        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(pal.window)
                    .inner_margin(Margin::same(16)),
            )
            .show(ui, |ui| {
                let height = ui.available_height();
                ui.horizontal_top(|ui| {
                    ui.allocate_ui_with_layout(
                        vec2(theme::SERVERS_WIDTH, height),
                        Layout::top_down(Align::Min),
                        |ui| {
                            theme::panel_frame(&pal).show(ui, |ui| {
                                ui.set_min_size(vec2(theme::SERVERS_WIDTH - 34.0, height - 34.0));
                                self.servers_column(ui, &state, &pal);
                            });
                        },
                    );
                    ui.add_space(theme::COLUMN_GAP);
                    let width = ui.available_width();
                    ui.allocate_ui_with_layout(
                        vec2(width, height),
                        Layout::top_down(Align::Min),
                        |ui| {
                            theme::panel_frame(&pal).show(ui, |ui| {
                                ui.set_min_size(vec2(width - 34.0, height - 34.0));
                                self.tabs(ui, &pal);
                                ui.add_space(8.0);
                                match self.tab {
                                    Tab::Overview => {
                                        egui::ScrollArea::vertical()
                                            .id_salt("overview_tab")
                                            .auto_shrink([false, false])
                                            .show(ui, |ui| self.overview_tab(ui, &state, &pal));
                                    }
                                    Tab::Apps => self.apps_tab(ui, &state, &pal),
                                    Tab::Log => self.log_tab(ui, &state, &pal),
                                    Tab::Settings => {
                                        egui::ScrollArea::vertical()
                                            .id_salt("settings_tab")
                                            .auto_shrink([false, false])
                                            .show(ui, |ui| self.settings_tab(ui, &state, &pal));
                                    }
                                }
                            });
                        },
                    );
                });
            });
        // No unconditional 10 fps polling (T291): the engine wakes this
        // context on every state change, egui repaints on input by itself,
        // and only transient phases / a live tunnel need a timed fallback
        // (speed decay to zero, uptime text) — at most once a second.
        if self.screenshot.is_none() {
            if state.calibrating
                || matches!(
                    state.phase,
                    Phase::Loading | Phase::Connecting | Phase::Checking
                )
            {
                ctx.request_repaint_after(Duration::from_millis(250));
            } else if state.phase == Phase::Connected {
                ctx.request_repaint_after(Duration::from_secs(1));
            } else if self
                .settings_saved_at
                .is_some_and(|at| at.elapsed() < Duration::from_secs(2))
            {
                ctx.request_repaint_after(Duration::from_secs(2));
            }
        }
    }

    /// Stops the engine - and with it the privileged TUN daemon - before the
    /// process exits.
    ///
    /// Closing the window only drops the engine handle eventually; the process
    /// can exit before the engine thread reacts. This bounded handshake makes
    /// the cleanup deterministic: the daemon runs as root and an orphan would
    /// keep the TUN interface, routes and DNS settings of the machine.
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.engine.send(Command::Quit);
        let deadline = Instant::now() + Duration::from_secs(3);
        while !self.engine.snapshot().quit && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Tab {
    Overview,
    Apps,
    Log,
    Settings,
}

impl Tab {
    const ALL: [Self; 4] = [Self::Overview, Self::Apps, Self::Log, Self::Settings];

    fn label(self) -> &'static str {
        match self {
            Self::Overview => "Обзор",
            Self::Apps => "Приложения",
            Self::Log => "Журнал",
            Self::Settings => "Настройки",
        }
    }
}

fn phase_label(phase: Phase) -> &'static str {
    match phase {
        Phase::Disconnected => "Отключено",
        Phase::Loading => "Загрузка",
        Phase::Connecting => "Подключение",
        Phase::Checking => "Проверка",
        Phase::Connected => "Подключено",
        Phase::Error => "Ошибка",
    }
}

fn badge_tone(phase: Phase) -> BadgeTone {
    match phase {
        Phase::Connected => BadgeTone::Online,
        Phase::Connecting | Phase::Checking | Phase::Loading => BadgeTone::Pending,
        Phase::Error => BadgeTone::Error,
        Phase::Disconnected => BadgeTone::Idle,
    }
}

/// Segmented switch between the whole-PC and the SOCKS5 modes.
fn segmented(ui: &mut Ui, pal: &Palette, enabled: bool, tun: bool) -> Option<bool> {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(vec2(width, 32.0), Sense::hover());
    let gap = 4.0;
    let half = (rect.width() - gap) / 2.0;
    let options = [
        ("Весь ПК (TUN)", true),
        ("Только приложения (SOCKS5)", false),
    ];
    let mut changed = None;
    for (index, (label, value)) in options.iter().enumerate() {
        let segment = Rect::from_min_size(
            egui::pos2(rect.left() + index as f32 * (half + gap), rect.top()),
            vec2(half, rect.height()),
        );
        let active = *value == tun;
        let response = if enabled {
            ui.interact(segment, ui.scope_id().with(("mode", index)), Sense::click())
        } else {
            ui.interact(segment, ui.scope_id().with(("mode", index)), Sense::hover())
        };
        let fill = if active {
            pal.accent
        } else if response.hovered() && enabled {
            pal.hover
        } else {
            pal.card
        };
        ui.painter().rect(
            segment,
            CornerRadius::same(6),
            fill,
            Stroke::new(1.0, if active { pal.accent } else { pal.border }),
            StrokeKind::Inside,
        );
        ui.painter().text(
            segment.center(),
            Align2::CENTER_CENTER,
            *label,
            if active {
                theme::semibold(13.0)
            } else {
                theme::body(13.0)
            },
            if active {
                Color32::WHITE
            } else if enabled {
                pal.text
            } else {
                pal.muted
            },
        );
        if enabled && response.clicked() && !active {
            changed = Some(*value);
        }
    }
    changed
}

/// One row of the applications list.
fn app_row(ui: &mut Ui, pal: &Palette, width: f32, app: &apps::AppEntry, selected: bool) -> bool {
    let (rect, response) = ui.allocate_exact_size(vec2(width, 32.0), Sense::click());
    if selected {
        ui.painter()
            .rect_filled(rect.shrink(1.0), CornerRadius::same(4), pal.selected);
    } else if response.hovered() {
        ui.painter()
            .rect_filled(rect.shrink(1.0), CornerRadius::same(4), pal.hover);
    }
    // Checkbox.
    let box_rect = Rect::from_center_size(
        egui::pos2(rect.left() + 8.0 + 8.0, rect.center().y),
        vec2(16.0, 16.0),
    );
    ui.painter().rect(
        box_rect,
        CornerRadius::same(4),
        if selected { pal.accent } else { pal.card },
        Stroke::new(1.0, if selected { pal.accent } else { pal.border }),
        StrokeKind::Inside,
    );
    if selected {
        let stroke = Stroke::new(1.5, Color32::WHITE);
        ui.painter().line_segment(
            [
                egui::pos2(box_rect.left() + 4.0, box_rect.center().y),
                egui::pos2(box_rect.center().x - 1.0, box_rect.bottom() - 4.5),
            ],
            stroke,
        );
        ui.painter().line_segment(
            [
                egui::pos2(box_rect.center().x - 1.0, box_rect.bottom() - 4.5),
                egui::pos2(box_rect.right() - 3.5, box_rect.top() + 4.5),
            ],
            stroke,
        );
    }
    // App tile with the first letter.
    let tile = Rect::from_center_size(
        egui::pos2(rect.left() + 40.0 + 10.0, rect.center().y),
        vec2(20.0, 20.0),
    );
    let fill = theme::code_color(&app.name);
    ui.painter().rect_filled(tile, CornerRadius::same(4), fill);
    let letter = app
        .name
        .chars()
        .next()
        .map(|ch| ch.to_uppercase().to_string())
        .unwrap_or_default();
    ui.painter().text(
        tile.center(),
        Align2::CENTER_CENTER,
        letter,
        theme::semibold(11.0),
        Color32::WHITE,
    );
    let name_left = tile.right() + 10.0;
    let pid_width = 48.0;
    let name_right = rect.right() - 12.0 - pid_width;
    let font = if selected {
        theme::semibold(13.0)
    } else {
        theme::body(13.0)
    };
    ui.painter().text(
        egui::pos2(name_left, rect.center().y - 7.0),
        Align2::LEFT_CENTER,
        &app.name,
        font,
        pal.text,
    );
    ui.painter().text(
        egui::pos2(name_left, rect.center().y + 7.0),
        Align2::LEFT_CENTER,
        shorten(&app.detail, 48),
        theme::body(11.0),
        pal.muted,
    );
    ui.painter().text(
        egui::pos2(rect.right() - 12.0, rect.center().y),
        Align2::RIGHT_CENTER,
        app.pid.to_string(),
        theme::mono(11.0),
        pal.muted,
    );
    let _ = name_right;
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
}

/// One row of the settings panel, in display order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SettingsField {
    Theme,
    SocksPort,
    Tun,
    Ipv6,
    Mtu,
    Tray,
    Hwid,
    HwidValue,
    HwidPreset,
    HwidCurrent,
    ExportPath,
    Check,
}

impl SettingsField {
    const ALL: [Self; 12] = [
        Self::Theme,
        Self::SocksPort,
        Self::Tun,
        Self::Ipv6,
        Self::Mtu,
        Self::Tray,
        Self::Hwid,
        Self::HwidValue,
        Self::HwidPreset,
        Self::HwidCurrent,
        Self::ExportPath,
        Self::Check,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::Theme => "Тема",
            Self::SocksPort => "SOCKS5 порт",
            Self::Tun => "Режим TUN",
            Self::Ipv6 => "IPv6",
            Self::Mtu => "MTU",
            Self::Tray => "Трей",
            Self::Hwid => "HWID",
            Self::HwidValue => "HWID значение",
            Self::HwidPreset => "HWID пресет",
            Self::HwidCurrent => "Текущий HWID",
            Self::ExportPath => "Экспорт/импорт",
            Self::Check => "Проверка связи",
        }
    }

    /// Extra search terms (English aliases) besides the visible label.
    fn keywords(self) -> &'static str {
        match self {
            Self::Theme => "theme оформление",
            Self::SocksPort => "socks port",
            Self::Tun => "tun туннель весь пк",
            Self::Ipv6 => "ipv6",
            Self::Mtu => "mtu размер пакета",
            Self::Tray => "tray трей",
            Self::Hwid => "hwid идентификатор device id android_id",
            Self::HwidValue => "hwid value значение свой custom",
            Self::HwidPreset => "hwid preset пресет",
            Self::HwidCurrent => "hwid current текущий сброс авто reset auto",
            Self::ExportPath => "export import экспорт импорт путь",
            Self::Check => "check ping проверка связи",
        }
    }

    fn matches(self, query: &str) -> bool {
        let query = query.trim().to_lowercase();
        query.is_empty()
            || self.label().to_lowercase().contains(&query)
            || self.keywords().to_lowercase().contains(&query)
    }
}

/// Fields matching `query`; an empty query matches everything.
fn filter_settings_fields(query: &str) -> Vec<SettingsField> {
    SettingsField::ALL
        .into_iter()
        .filter(|field| field.matches(query))
        .collect()
}

/// Masked HWID shown in the settings tab, prefixed with the active mode.
fn masked_hwid_label(settings: &Settings) -> String {
    let value = settings
        .masked_hwid()
        .unwrap_or_else(|| "не разрешён".to_owned());
    format!("{}: {value}", settings.hwid_mode.label())
}

/// Rejects an empty or placeholder value of the selected non-auto HWID mode.
fn validate_hwid(settings: &Settings) -> Result<(), String> {
    if settings.hwid_mode == HwidChoice::Auto {
        return Ok(());
    }
    let value = match settings.hwid_mode {
        HwidChoice::Custom => &settings.hwid_value,
        HwidChoice::Preset => &settings.preset_value,
        HwidChoice::Auto => unreachable!("auto returned above"),
    };
    if value.trim().is_empty() {
        Err("HWID не может быть пустым".to_owned())
    } else if settings.hwid_mode == HwidChoice::Custom
        && !crate::settings::is_valid_hwid(&settings.hwid_value)
    {
        Err(format!(
            "HWID: ожидается {}..={} hex-символов",
            crate::settings::HWID_MIN_LEN,
            crate::settings::HWID_MAX_LEN
        ))
    } else {
        Ok(())
    }
}

/// Search state: the query, the matching fields and the keyboard selection.
#[derive(Debug, Default)]
struct SettingsSearch {
    query: String,
    matched: Vec<SettingsField>,
    selected: Option<SettingsField>,
}

impl SettingsSearch {
    fn new() -> Self {
        Self {
            query: String::new(),
            matched: SettingsField::ALL.to_vec(),
            selected: None,
        }
    }

    fn set_query(&mut self, query: impl Into<String>) {
        self.query = query.into();
        self.matched = filter_settings_fields(&self.query);
        // Keep the selected field while it is still visible, otherwise move to the first match.
        if self
            .selected
            .is_none_or(|field| !self.matched.contains(&field))
        {
            self.selected = self.matched.first().copied();
        }
    }

    fn escape(&mut self) {
        if self.query.is_empty() {
            self.selected = None;
        } else {
            self.set_query("");
        }
    }

    fn select_next(&mut self) {
        self.select_offset(1);
    }

    fn select_prev(&mut self) {
        self.select_offset(-1);
    }

    fn select_offset(&mut self, offset: isize) {
        if self.matched.is_empty() {
            self.selected = None;
            return;
        }
        let len = self.matched.len() as isize;
        let index = match self
            .selected
            .and_then(|field| self.matched.iter().position(|&f| f == field))
        {
            Some(index) => (index as isize + offset).rem_euclid(len) as usize,
            None if offset >= 0 => 0,
            None => self.matched.len() - 1,
        };
        self.selected = Some(self.matched[index]);
    }
}

/// Byte range of the first case-insensitive occurrence of `query` in `text`.
fn match_range(text: &str, query: &str) -> Option<Range<usize>> {
    let needle: Vec<char> = query.trim().chars().flat_map(char::to_lowercase).collect();
    if needle.is_empty() {
        return None;
    }
    let flat: Vec<(usize, char)> = text
        .char_indices()
        .flat_map(|(index, ch)| ch.to_lowercase().map(move |lower| (index, lower)))
        .collect();
    (0..flat.len()).find_map(|start| {
        let end = start.checked_add(needle.len())?;
        if end > flat.len()
            || !flat[start..end]
                .iter()
                .map(|(_, ch)| *ch)
                .eq(needle.iter().copied())
        {
            return None;
        }
        let begin = flat[start].0;
        let last = flat[end - 1].0;
        let last_len = text[last..].chars().next().map_or(0, char::len_utf8);
        Some(begin..last + last_len)
    })
}

/// Label with the matching part of the query highlighted.
fn highlighted_label(
    ui: &egui::Ui,
    text: &str,
    query: &str,
    selected: bool,
) -> egui::text::LayoutJob {
    let font = theme::body(13.0);
    let color = if selected {
        ui.visuals().strong_text_color()
    } else {
        ui.visuals().text_color()
    };
    let base = egui::TextFormat {
        font_id: font.clone(),
        color,
        ..Default::default()
    };
    let highlight = egui::TextFormat {
        font_id: font,
        color: egui::Color32::BLACK,
        background: egui::Color32::from_rgb(235, 205, 90),
        ..Default::default()
    };
    let mut job = egui::text::LayoutJob::default();
    match match_range(text, query) {
        Some(range) => {
            job.append(&text[..range.start], 0.0, base.clone());
            job.append(&text[range.clone()], 0.0, highlight);
            job.append(&text[range.end..], 0.0, base);
        }
        None => job.append(text, 0.0, base),
    }
    job
}

fn short(text: &str) -> String {
    if text.chars().count() <= 10 {
        return text.to_owned();
    }
    let head: String = text.chars().take(6).collect();
    format!("{head}…")
}

fn shorten(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let head: String = text.chars().take(max.saturating_sub(1)).collect();
    format!("{head}…")
}

/// Two-letter country code from a flag emoji or a `US-` style prefix.
pub fn flag_code(tag: &str) -> Option<String> {
    let chars: Vec<char> = tag.chars().collect();
    for pair in chars.windows(2) {
        let (a, b) = (pair[0] as u32, pair[1] as u32);
        if (0x1F1E6..=0x1F1FF).contains(&a) && (0x1F1E6..=0x1F1FF).contains(&b) {
            let first = char::from_u32('A' as u32 + a - 0x1F1E6)?;
            let second = char::from_u32('A' as u32 + b - 0x1F1E6)?;
            return Some(format!("{first}{second}"));
        }
    }
    let trimmed = tag.trim_start_matches(|c: char| !c.is_ascii_alphabetic());
    let code: String = trimmed
        .chars()
        .take(2)
        .collect::<String>()
        .to_ascii_uppercase();
    let boundary = trimmed
        .chars()
        .nth(2)
        .is_none_or(|c| matches!(c, '-' | '_' | ' ' | '|' | ']' | ':'));
    (code.len() == 2 && code.chars().all(|c| c.is_ascii_uppercase()) && boundary).then_some(code)
}

/// Adds a Cyrillic-capable system font and a semibold family to egui.
fn install_fonts(ctx: &egui::Context) {
    const CANDIDATES: [&str; 5] = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
    ];
    const SEMIBOLD: [&str; 5] = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
        "/usr/share/fonts/noto/NotoSans-SemiBold.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-SemiBold.ttf",
    ];
    let mut fonts = egui::FontDefinitions::default();
    let regular = CANDIDATES.iter().find_map(|path| std::fs::read(path).ok());
    if let Some(bytes) = regular {
        fonts.font_data.insert(
            "system-cyrillic".to_owned(),
            Arc::new(egui::FontData::from_owned(bytes)),
        );
        for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
            fonts
                .families
                .entry(family)
                .or_default()
                .push("system-cyrillic".to_owned());
        }
    } else {
        log::warn!("gui: no Cyrillic font found, labels may show boxes");
    }
    let bold = SEMIBOLD.iter().find_map(|path| std::fs::read(path).ok());
    let semibold_family = match bold {
        Some(bytes) => {
            fonts.font_data.insert(
                "system-semibold".to_owned(),
                Arc::new(egui::FontData::from_owned(bytes)),
            );
            vec!["system-semibold".to_owned(), "system-cyrillic".to_owned()]
        }
        None => fonts
            .families
            .get(&egui::FontFamily::Proportional)
            .cloned()
            .unwrap_or_default(),
    };
    fonts
        .families
        .insert(egui::FontFamily::Name("semibold".into()), semibold_family);
    ctx.set_fonts(fonts);
}

/// Decodes the bundled pig icon; also used as the window icon and header logo.
fn app_icon() -> Option<egui::IconData> {
    let bytes = include_bytes!("../../assets/icon-256.png");
    let decoder = png::Decoder::new(std::io::Cursor::new(bytes));
    let mut reader = decoder.read_info().ok()?;
    let mut buffer = vec![0; reader.output_buffer_size()?];
    let info = reader.next_frame(&mut buffer).ok()?;
    if info.color_type != png::ColorType::Rgba || info.bit_depth != png::BitDepth::Eight {
        return None;
    }
    buffer.truncate(info.buffer_size());
    Some(egui::IconData {
        rgba: buffer,
        width: info.width,
        height: info.height,
    })
}

/// Saves an egui screenshot as an RGBA PNG.
fn save_png(path: &Path, image: &egui::ColorImage) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let file = std::fs::File::create(path)?;
    let mut encoder = png::Encoder::new(
        BufWriter::new(file),
        image.width() as u32,
        image.height() as u32,
    );
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder
        .write_header()
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    writer
        .write_image_data(image.as_raw())
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_flag_emoji_and_prefix() {
        assert_eq!(flag_code("🇺🇸 USA-1").as_deref(), Some("US"));
        assert_eq!(flag_code("🇩🇪 Berlin").as_deref(), Some("DE"));
        assert_eq!(flag_code("NL-ams").as_deref(), Some("NL"));
        assert_eq!(flag_code("[JP] Tokyo").as_deref(), Some("JP"));
        assert_eq!(flag_code("Server A"), None);
        assert_eq!(flag_code("Japan"), None);
    }

    #[test]
    fn shortens_long_hwid() {
        assert_eq!(short("abc"), "abc");
        assert_eq!(short("0123456789abcdef"), "012345…");
        assert_eq!(shorten("abcdefgh", 5), "abcd…");
    }

    #[test]
    fn filters_settings_fields_by_substring() {
        assert_eq!(filter_settings_fields("").len(), SettingsField::ALL.len());
        assert_eq!(
            filter_settings_fields("socks"),
            vec![SettingsField::SocksPort]
        );
        assert_eq!(filter_settings_fields("MTU"), vec![SettingsField::Mtu]);
        assert!(filter_settings_fields("нет такого").is_empty());
    }

    #[test]
    fn filters_cyrillic_case_insensitive() {
        assert_eq!(filter_settings_fields("ТЕМА"), vec![SettingsField::Theme]);
        assert_eq!(filter_settings_fields("тРеЙ"), vec![SettingsField::Tray]);
    }

    #[test]
    fn filters_hwid_settings_fields() {
        assert_eq!(
            filter_settings_fields("hwid"),
            vec![
                SettingsField::Hwid,
                SettingsField::HwidValue,
                SettingsField::HwidPreset,
                SettingsField::HwidCurrent,
            ]
        );
        assert_eq!(
            filter_settings_fields("android_id"),
            vec![SettingsField::Hwid]
        );
    }

    #[test]
    fn hwid_rows_validate_and_mask() {
        let hex = "0123456789abcdef0123456789abcdef";
        let mut settings = Settings::default();
        settings.set_custom_hwid(hex).expect("valid custom");
        assert!(validate_hwid(&settings).is_ok());
        let masked = masked_hwid_label(&settings);
        assert!(masked.contains(settings.hwid_mode.label()), "{masked}");
        assert_ne!(masked, hex);
        assert!(!masked.contains(hex));
        assert!(masked.contains('•'));

        settings.hwid_mode = HwidChoice::Custom;
        settings.hwid_value = "1".to_owned();
        assert_eq!(
            validate_hwid(&settings).expect_err("placeholder custom"),
            "HWID: ожидается 16..=64 hex-символов"
        );
        settings.hwid_value = "   ".to_owned();
        assert_eq!(
            validate_hwid(&settings).expect_err("empty custom"),
            "HWID не может быть пустым"
        );
        settings.set_preset_hwid("");
        assert_eq!(
            validate_hwid(&settings).expect_err("empty preset"),
            "HWID не может быть пустым"
        );
        settings.set_preset_hwid("preset-1");
        assert!(validate_hwid(&settings).is_ok());
        settings.reset_hwid_to_auto();
        assert!(validate_hwid(&settings).is_ok());
        assert!(masked_hwid_label(&settings).starts_with(HwidChoice::Auto.label()));
    }

    #[test]
    fn keeps_selected_field_after_filter() {
        let mut search = SettingsSearch::new();
        search.set_query("mtu");
        assert_eq!(search.selected, Some(SettingsField::Mtu));
        search.set_query("m");
        assert_eq!(search.selected, Some(SettingsField::Mtu));
        search.set_query("порт");
        assert_eq!(search.selected, Some(SettingsField::SocksPort));
    }

    #[test]
    fn tab_cycles_matched_fields_and_escape_clears_query() {
        let mut search = SettingsSearch::new();
        search.select_next();
        assert_eq!(search.selected, Some(SettingsField::Theme));
        search.select_next();
        assert_eq!(search.selected, Some(SettingsField::SocksPort));
        search.select_prev();
        assert_eq!(search.selected, Some(SettingsField::Theme));
        search.set_query("mtu");
        search.escape();
        assert_eq!(search.query, "");
        assert_eq!(search.matched.len(), SettingsField::ALL.len());
    }

    #[test]
    fn highlights_cyrillic_match_range() {
        assert_eq!(match_range("SOCKS5 порт", "ПОРТ"), Some(7..15));
        assert_eq!(match_range("Тема", "тема"), Some(0..8));
        assert_eq!(match_range("Тема", ""), None);
        assert_eq!(match_range("Тема", "zzz"), None);
    }

    #[test]
    fn tabs_have_russian_labels() {
        assert_eq!(
            Tab::ALL.map(Tab::label),
            ["Обзор", "Приложения", "Журнал", "Настройки"]
        );
    }

    #[test]
    fn badge_tones_cover_every_phase() {
        assert_eq!(badge_tone(Phase::Connected), BadgeTone::Online);
        assert_eq!(badge_tone(Phase::Connecting), BadgeTone::Pending);
        assert_eq!(badge_tone(Phase::Checking), BadgeTone::Pending);
        assert_eq!(badge_tone(Phase::Error), BadgeTone::Error);
        assert_eq!(badge_tone(Phase::Disconnected), BadgeTone::Idle);
        assert_eq!(phase_label(Phase::Connected), "Подключено");
        assert_eq!(phase_label(Phase::Error), "Ошибка");
    }

    #[test]
    fn bundled_icon_is_valid_rgba() {
        let icon = app_icon().expect("icon");
        assert_eq!((icon.width, icon.height), (256, 256));
        assert_eq!(icon.rgba.len(), 256 * 256 * 4);
    }
}
