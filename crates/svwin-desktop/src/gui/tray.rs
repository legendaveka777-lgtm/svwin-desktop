//! Tray icon of the GUI (Linux StatusNotifierItem via D-Bus).
//!
//! The tray runs on its own small tokio runtime in a separate thread, so a
//! slow or missing D-Bus daemon never delays the first frame. Menu actions
//! send the same [`Command`]s as the window.

use std::sync::{Arc, Mutex};

use ksni::TrayMethods;
use ksni::menu::StandardItem;

use super::engine::{Command, EngineHandle, EngineState, Phase};

/// Starts the tray thread.
pub fn spawn(engine: EngineHandle) {
    let state = engine.shared_state();
    let builder = std::thread::Builder::new().name("svwin-tray".to_owned());
    let spawned = builder.spawn(move || {
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(error) => {
                log::warn!("tray: cannot create the tokio runtime: {error}");
                return;
            }
        };
        runtime.block_on(async move {
            let tray = Tray {
                engine,
                state,
                enabled: true,
                phase: Phase::Disconnected,
            };
            let shared = Arc::clone(&tray.state);
            let engine = tray.engine.clone();
            let handle = match tray.spawn().await {
                Ok(handle) => handle,
                Err(error) => {
                    log::warn!("tray: unavailable: {error}");
                    return;
                }
            };
            // Waits for the engine to report a change instead of polling the
            // version every 500 ms: an idle tray thread costs no wakeups.
            // The D-Bus update below still runs only when the tray-visible
            // state actually changed (T291).
            let mut sent_version = u64::MAX;
            let mut sent: Option<(bool, Phase)> = None;
            loop {
                let changed = engine.wait_for_change();
                let version = engine.version();
                if version != sent_version {
                    sent_version = version;
                    let (enabled, phase) = {
                        let state = shared
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        (state.settings.tray, state.phase)
                    };
                    if sent != Some((enabled, phase)) {
                        sent = Some((enabled, phase));
                        let closed = handle
                            .update(move |tray| {
                                tray.enabled = enabled;
                                tray.phase = phase;
                            })
                            .await
                            .is_none();
                        if closed {
                            return;
                        }
                    }
                }
                changed.await;
            }
        });
    });
    if let Err(error) = spawned {
        log::warn!("tray: cannot spawn the thread: {error}");
    }
}

struct Tray {
    engine: EngineHandle,
    state: Arc<Mutex<EngineState>>,
    enabled: bool,
    phase: Phase,
}
impl ksni::Tray for Tray {
    fn id(&self) -> String {
        "svwin-desktop".to_owned()
    }

    fn title(&self) -> String {
        format!("SvWin — {}", self.phase.label())
    }

    fn status(&self) -> ksni::Status {
        if self.enabled {
            ksni::Status::Active
        } else {
            ksni::Status::Passive
        }
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        vec![icon(self.phase, self.enabled)]
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        vec![
            StandardItem {
                label: "Показать окно".to_owned(),
                activate: Box::new(|tray: &mut Self| {
                    tray.engine.request_focus();
                }),
                ..StandardItem::default()
            }
            .into(),
            StandardItem {
                label: if self.phase.is_on() {
                    "Выключить".to_owned()
                } else {
                    "Включить".to_owned()
                },
                activate: Box::new(|tray: &mut Self| tray.engine.send(Command::ToggleConnect)),
                ..StandardItem::default()
            }
            .into(),
            ksni::MenuItem::Separator,
            StandardItem {
                label: "Выход".to_owned(),
                activate: Box::new(|tray: &mut Self| tray.engine.send(Command::Quit)),
                ..StandardItem::default()
            }
            .into(),
        ]
    }
}

/// 22x22 ARGB32 tray icon: a coloured disc for the connection state.
fn icon(phase: Phase, enabled: bool) -> ksni::Icon {
    const SIZE: i32 = 22;
    let (r, g, b) = match phase {
        Phase::Connected => (46, 160, 67),
        Phase::Connecting | Phase::Checking | Phase::Loading => (208, 154, 32),
        Phase::Error => (192, 48, 48),
        Phase::Disconnected => (128, 128, 128),
    };
    let mut data = vec![0u8; (SIZE * SIZE * 4) as usize];
    if enabled {
        for y in 0..SIZE {
            for x in 0..SIZE {
                let dx = x as f32 - 10.5;
                let dy = y as f32 - 10.5;
                let distance = (dx * dx + dy * dy).sqrt();
                if distance <= 10.0 {
                    let index = ((y * SIZE + x) * 4) as usize;
                    // ARGB32, network byte order.
                    data[index] = 0xFF;
                    data[index + 1] = if distance > 7.5 { r / 2 } else { r };
                    data[index + 2] = if distance > 7.5 { g / 2 } else { g };
                    data[index + 3] = if distance > 7.5 { b / 2 } else { b };
                }
            }
        }
    }
    ksni::Icon {
        width: SIZE,
        height: SIZE,
        data,
    }
}
