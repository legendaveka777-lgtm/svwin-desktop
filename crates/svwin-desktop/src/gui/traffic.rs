//! Traffic history, sparkline widget and the connection details panel.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use eframe::egui;

use super::engine::{self, EngineState};
use super::logs;
use super::theme;

/// Number of one-second samples kept by the sparkline (60 s window).
pub const WINDOW: usize = 60;

/// Interval between two sparkline samples.
const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);

/// Rolling window of per-second speeds in bytes per second.
#[derive(Debug, Clone)]
pub struct TrafficHistory {
    samples: VecDeque<f64>,
}

impl Default for TrafficHistory {
    fn default() -> Self {
        Self::new()
    }
}

impl TrafficHistory {
    /// Creates an empty history.
    pub fn new() -> Self {
        Self {
            samples: VecDeque::with_capacity(WINDOW),
        }
    }

    /// Appends one sample, dropping the oldest when the window is full.
    ///
    /// Negative and non-finite values are stored as zero.
    pub fn push(&mut self, bytes_per_sec: f64) {
        let value = if bytes_per_sec.is_finite() {
            bytes_per_sec.max(0.0)
        } else {
            0.0
        };
        if self.samples.len() == WINDOW {
            self.samples.pop_front();
        }
        self.samples.push_back(value);
    }

    /// Removes every sample.
    pub fn clear(&mut self) {
        self.samples.clear();
    }

    /// Stored samples from oldest to newest.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = f64> + '_ {
        self.samples.iter().copied()
    }

    /// Number of stored samples.
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    /// Whether no sample was stored yet.
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    /// Newest sample, or zero when empty.
    pub fn latest(&self) -> f64 {
        self.samples.back().copied().unwrap_or(0.0)
    }

    /// Mean of the stored samples, or zero when empty.
    pub fn average(&self) -> f64 {
        if self.samples.is_empty() {
            return 0.0;
        }
        self.samples.iter().sum::<f64>() / self.samples.len() as f64
    }

    /// Largest stored sample, or zero when empty.
    pub fn peak(&self) -> f64 {
        self.samples.iter().copied().fold(0.0, f64::max)
    }
}

/// Down/up histories sampled once per second from the live speeds.
#[derive(Debug, Clone, Default)]
pub struct TrafficSampler {
    down: TrafficHistory,
    up: TrafficHistory,
    last: Option<Instant>,
}

impl TrafficSampler {
    /// Creates an empty sampler.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a sample when at least [`SAMPLE_INTERVAL`] passed since the last one.
    pub fn sample(&mut self, now: Instant, down: f64, up: f64) {
        let due = self
            .last
            .is_none_or(|last| now.duration_since(last) >= SAMPLE_INTERVAL);
        if due {
            self.down.push(down);
            self.up.push(up);
            self.last = Some(now);
        }
    }

    /// Drops both histories and the sampling clock.
    pub fn reset(&mut self) {
        self.down.clear();
        self.up.clear();
        self.last = None;
    }

    /// Downstream (receive) history.
    pub fn down(&self) -> &TrafficHistory {
        &self.down
    }

    /// Upstream (send) history.
    pub fn up(&self) -> &TrafficHistory {
        &self.up
    }
}

/// Human speed (`1.5 КиБ/с`).
pub fn format_rate(bytes_per_sec: f64) -> String {
    let bytes = if bytes_per_sec.is_finite() {
        bytes_per_sec.max(0.0).round() as u64
    } else {
        0
    };
    format!("{}/с", engine::format_bytes(bytes))
}

/// Human speed, or `—` when the data plane has not answered yet.
pub fn format_rate_opt(bytes_per_sec: Option<f64>) -> String {
    bytes_per_sec.map_or_else(|| "—".to_owned(), format_rate)
}

/// Per-second `(up, down)` speeds between two counter snapshots.
///
/// A counter that went backwards (the daemon restarted) or a non-positive
/// interval yields zero instead of a bogus spike.
pub fn rates(previous: (u64, u64), current: (u64, u64), elapsed: Duration) -> (f64, f64) {
    let seconds = elapsed.as_secs_f64();
    if seconds <= 0.0 || current.0 < previous.0 || current.1 < previous.1 {
        return (0.0, 0.0);
    }
    (
        (current.0 - previous.0) as f64 / seconds,
        (current.1 - previous.1) as f64 / seconds,
    )
}

/// Draws `history` as a sparkline aligned to the right edge.
pub fn sparkline(
    ui: &mut egui::Ui,
    history: &TrafficHistory,
    pal: &theme::Palette,
    color: egui::Color32,
) -> egui::Response {
    let width = ui.available_width().clamp(60.0, 640.0);
    let (rect, response) = ui.allocate_exact_size(egui::vec2(width, 36.0), egui::Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect(
        rect,
        egui::CornerRadius::same(4),
        pal.input,
        egui::Stroke::new(1.0, pal.border),
        egui::StrokeKind::Inside,
    );
    if history.is_empty() || history.len() < 2 {
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            "нет данных",
            theme::body(11.0),
            pal.muted,
        );
        return response.on_hover_text(format!("сейчас {}", format_rate(history.latest())));
    }
    let peak = history.peak().max(1.0);
    let step = (rect.width() - 8.0) / (WINDOW - 1) as f32;
    let usable = (rect.height() - 8.0).max(1.0);
    let len = history.len();
    let points: Vec<egui::Pos2> = history
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let x = rect.right() - 4.0 - (len - 1 - index) as f32 * step;
            let y = rect.bottom() - 4.0 - (value / peak) as f32 * usable;
            egui::pos2(x, y)
        })
        .collect();
    painter.add(egui::Shape::line(points, egui::Stroke::new(1.5, color)));
    response.on_hover_text(format!("сейчас {}", format_rate(history.latest())))
}

/// Connection details: uptime, counters and two speed graphs.
pub fn details_panel(
    ui: &mut egui::Ui,
    pal: &theme::Palette,
    state: &EngineState,
    down_speed: f64,
    up_speed: f64,
    traffic: &TrafficSampler,
) {
    let live = state.stats.available;
    let text = |value: String| if live { value } else { "—".to_owned() };
    ui.label(theme::heading("Трафик", pal));
    ui.add_space(8.0);
    egui::Grid::new("details")
        .num_columns(4)
        .spacing([16.0, 8.0])
        .min_col_width(92.0)
        .show(ui, |ui| {
            ui.label(theme::caption("Время", pal));
            ui.label(mono(text(engine::format_uptime(state.stats.uptime)), pal));
            ui.label(theme::caption("Соединения", pal));
            ui.label(mono(
                text(logs::format_connections(
                    state.stats.active_connections,
                    state.stats.total_connections,
                )),
                pal,
            ));
            ui.end_row();
            ui.label(theme::caption("Принято", pal));
            ui.label(mono(
                text(engine::format_bytes(state.stats.down_bytes)),
                pal,
            ));
            ui.label(theme::caption("Отдано", pal));
            ui.label(mono(text(engine::format_bytes(state.stats.up_bytes)), pal));
            ui.end_row();
            ui.label(theme::caption("Приём", pal));
            ui.label(mono(format_rate_opt(live.then_some(down_speed)), pal));
            ui.label(theme::caption("Отдача", pal));
            ui.label(mono(format_rate_opt(live.then_some(up_speed)), pal));
            ui.end_row();
        });
    ui.add_space(12.0);
    ui.columns(2, |columns| {
        rate_row(&mut columns[0], pal, "Приём", down_speed, traffic.down());
        sparkline(
            &mut columns[0],
            traffic.down(),
            pal,
            if pal.dark {
                theme::SUCCESS
            } else {
                pal.success
            },
        );
        rate_row(&mut columns[1], pal, "Отдача", up_speed, traffic.up());
        sparkline(
            &mut columns[1],
            traffic.up(),
            pal,
            egui::Color32::from_rgb(0x6F, 0x9E, 0xD8),
        );
    });
}

fn rate_row(
    ui: &mut egui::Ui,
    pal: &theme::Palette,
    label: &str,
    speed: f64,
    history: &TrafficHistory,
) {
    ui.horizontal(|ui| {
        ui.label(theme::caption(label, pal));
        ui.label(mono(format_rate(speed), pal));
        if !history.is_empty() {
            ui.label(
                egui::RichText::new(format!("сред. {}", format_rate(history.average())))
                    .font(theme::body(11.0))
                    .color(pal.muted),
            );
            ui.label(
                egui::RichText::new(format!("пик {}", format_rate(history.peak())))
                    .font(theme::body(11.0))
                    .color(pal.muted),
            );
        }
    });
}

fn mono(text: String, pal: &theme::Palette) -> egui::RichText {
    egui::RichText::new(text)
        .font(theme::mono(12.0))
        .color(pal.text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_keeps_newest_samples() {
        let mut history = TrafficHistory::new();
        for value in 0..=WINDOW as u32 + 5 {
            history.push(f64::from(value));
        }
        assert_eq!(history.len(), WINDOW);
        let samples: Vec<f64> = history.iter().collect();
        assert_eq!(samples.first().copied(), Some(6.0));
        assert_eq!(samples.last().copied(), Some((WINDOW + 5) as f64));
    }

    #[test]
    fn formats_rates() {
        assert_eq!(format_rate(0.0), "0 Б/с");
        assert_eq!(format_rate(1023.0), "1023 Б/с");
        assert_eq!(format_rate(1024.0), "1.0 КиБ/с");
        assert_eq!(format_rate(3.0 * 1024.0 * 1024.0), "3.0 МиБ/с");
        assert_eq!(format_rate(-5.0), "0 Б/с");
    }

    #[test]
    fn missing_rates_are_dashes_not_zeros() {
        assert_eq!(format_rate_opt(None), "—");
        assert_eq!(format_rate_opt(Some(0.0)), "0 Б/с");
        assert_eq!(format_rate_opt(Some(1024.0)), "1.0 КиБ/с");
    }

    #[test]
    fn rates_are_counter_deltas_over_the_interval() {
        let (up, down) = rates((100, 200), (300, 1_200), Duration::from_secs(2));
        assert_eq!((up, down), (100.0, 500.0));
    }

    #[test]
    fn counter_reset_and_zero_interval_give_zero() {
        // The daemon restarted: counters went backwards, not a negative rate.
        assert_eq!(
            rates((500, 500), (10, 20), Duration::from_secs(1)),
            (0.0, 0.0)
        );
        assert_eq!(rates((0, 0), (100, 100), Duration::ZERO), (0.0, 0.0));
    }

    #[test]
    fn averages_and_peaks() {
        let mut history = TrafficHistory::new();
        for value in [100.0, 300.0, 200.0] {
            history.push(value);
        }
        assert_eq!(history.average(), 200.0);
        assert_eq!(history.peak(), 300.0);
    }

    #[test]
    fn empty_history_is_zero() {
        let history = TrafficHistory::new();
        assert!(history.is_empty());
        assert_eq!(history.len(), 0);
        assert_eq!(history.average(), 0.0);
        assert_eq!(history.peak(), 0.0);
    }

    #[test]
    fn clamps_invalid_samples() {
        let mut history = TrafficHistory::new();
        history.push(-10.0);
        history.push(f64::NAN);
        history.push(f64::INFINITY);
        let samples: Vec<f64> = history.iter().collect();
        assert_eq!(samples, [0.0, 0.0, 0.0]);
    }

    #[test]
    fn clear_drops_samples() {
        let mut history = TrafficHistory::new();
        history.push(42.0);
        history.clear();
        assert!(history.is_empty());
        assert_eq!(history.average(), 0.0);
    }

    #[test]
    fn sampler_keeps_one_sample_per_second() {
        let start = Instant::now();
        let mut sampler = TrafficSampler::new();
        sampler.sample(start, 100.0, 10.0);
        sampler.sample(start + Duration::from_millis(500), 200.0, 20.0);
        assert_eq!(sampler.down().len(), 1);
        assert_eq!(sampler.up().len(), 1);
        sampler.sample(start + SAMPLE_INTERVAL, 300.0, 30.0);
        assert_eq!(sampler.down().len(), 2);
        assert_eq!(sampler.down().iter().last(), Some(300.0));
        assert_eq!(sampler.up().iter().last(), Some(30.0));
        sampler.reset();
        assert!(sampler.down().is_empty());
        assert!(sampler.up().is_empty());
    }
}
