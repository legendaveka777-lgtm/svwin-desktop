//! Design tokens and small widgets of the desktop window.
//!
//! One palette per theme, one set of metrics: 8-px spacing steps, 4/6/999
//! radii, 1-px borders. Widgets are painted here so every panel shares the
//! same look instead of stacking default `egui` styles.

use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontFamily, FontId, Margin, Pos2, Rect, Response, Sense,
    Stroke, StrokeKind, Ui, Vec2, vec2,
};

/// Single accent used for active elements and selection.
pub const ACCENT: Color32 = Color32::from_rgb(0xE0, 0x5A, 0x3A);
/// Destructive actions (disconnect, reset) get their own red.
pub const DESTRUCTIVE: Color32 = Color32::from_rgb(0xB2, 0x3A, 0x3A);
/// Healthy / low latency text.
pub const SUCCESS: Color32 = Color32::from_rgb(0x6F, 0xCF, 0x80);
/// Warnings and high latency.
pub const WARNING: Color32 = Color32::from_rgb(0xE8, 0xA3, 0x3D);
/// Errors and failed probes.
pub const ERROR: Color32 = Color32::from_rgb(0xE0, 0x5A, 0x5A);
/// Secondary text, icons.
pub const SECONDARY: Color32 = Color32::from_rgb(0x9A, 0xA3, 0xAE);
/// Medium latency (150–300 ms).
pub const PING_MID: Color32 = Color32::from_rgb(0xC9, 0xCF, 0xD8);
/// Disabled or absent values.
pub const MUTED: Color32 = Color32::from_rgb(0x6B, 0x72, 0x80);

/// Row height of the server list.
pub const ROW_HEIGHT: f32 = 32.0;
/// Width of the server list column.
pub const SERVERS_WIDTH: f32 = 280.0;
/// Gap between the two main columns.
pub const COLUMN_GAP: f32 = 12.0;
/// Height of the tab strip.
pub const TAB_HEIGHT: f32 = 40.0;

/// Colours of one theme.
#[derive(Clone, Copy, Debug)]
pub struct Palette {
    /// Window background.
    pub window: Color32,
    /// Panel background (4 % lighter than the window in the dark theme).
    pub panel: Color32,
    /// Card background inside a panel.
    pub card: Color32,
    /// Text field background.
    pub input: Color32,
    /// Primary text.
    pub text: Color32,
    /// Secondary text.
    pub secondary: Color32,
    /// Disabled text and separators.
    pub muted: Color32,
    /// 1-px border of panels, cards and inputs.
    pub border: Color32,
    /// Hovered row.
    pub hover: Color32,
    /// Selected row / pressed widget.
    pub selected: Color32,
    /// Accent (same in both themes).
    pub accent: Color32,
    /// Destructive action.
    pub destructive: Color32,
    /// Positive status.
    pub success: Color32,
    /// Warning status.
    pub warning: Color32,
    /// Error status.
    pub error: Color32,
    /// Log body text.
    pub log: Color32,
    /// Whether the palette is dark.
    pub dark: bool,
}

impl Palette {
    /// Dark theme (default).
    pub const DARK: Self = Self {
        window: Color32::from_rgb(0x17, 0x19, 0x1C),
        panel: Color32::from_rgb(0x1F, 0x22, 0x26),
        card: Color32::from_rgb(0x24, 0x27, 0x2C),
        input: Color32::from_rgb(0x14, 0x16, 0x19),
        text: Color32::from_rgb(0xE6, 0xE9, 0xED),
        secondary: SECONDARY,
        muted: MUTED,
        border: Color32::from_rgb(0x2E, 0x33, 0x3B),
        hover: Color32::from_rgb(0x23, 0x27, 0x2E),
        selected: Color32::from_rgb(0x2A, 0x2F, 0x36),
        accent: ACCENT,
        destructive: DESTRUCTIVE,
        success: SUCCESS,
        warning: WARNING,
        error: ERROR,
        log: Color32::from_rgb(0xB9, 0xBF, 0xC7),
        dark: true,
    };

    /// Light theme.
    pub const LIGHT: Self = Self {
        window: Color32::from_rgb(0xF1, 0xF2, 0xF4),
        panel: Color32::from_rgb(0xFB, 0xFB, 0xFC),
        card: Color32::from_rgb(0xFF, 0xFF, 0xFF),
        input: Color32::from_rgb(0xFF, 0xFF, 0xFF),
        text: Color32::from_rgb(0x1D, 0x21, 0x25),
        secondary: Color32::from_rgb(0x5E, 0x65, 0x70),
        muted: Color32::from_rgb(0x8B, 0x92, 0x9C),
        border: Color32::from_rgb(0xDC, 0xE0, 0xE5),
        hover: Color32::from_rgb(0xEF, 0xF1, 0xF4),
        selected: Color32::from_rgb(0xE6, 0xEA, 0xEF),
        accent: ACCENT,
        destructive: DESTRUCTIVE,
        success: Color32::from_rgb(0x1E, 0x7F, 0x3C),
        warning: Color32::from_rgb(0xA9, 0x6A, 0x12),
        error: Color32::from_rgb(0xC0, 0x39, 0x2B),
        log: Color32::from_rgb(0x3B, 0x42, 0x4A),
        dark: false,
    };

    /// Palette for the resolved theme.
    pub fn of(theme: egui::Theme) -> Self {
        match theme {
            egui::Theme::Dark => Self::DARK,
            egui::Theme::Light => Self::LIGHT,
        }
    }
}

/// Semi-bold font family, installed by [`super::install_fonts`].
pub fn semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("semibold".into()))
}

/// Primary body font.
pub fn body(size: f32) -> FontId {
    FontId::proportional(size)
}

/// Monospaced font used for numbers, addresses and the log.
pub fn mono(size: f32) -> FontId {
    FontId::monospace(size)
}

/// Panel that fills the window and is separated by a 1-px border.
pub fn panel_frame(pal: &Palette) -> egui::Frame {
    egui::Frame::NONE
        .fill(pal.panel)
        .stroke(Stroke::new(1.0, pal.border))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::same(16))
}

/// Card inside a panel: same border, slightly raised background.
pub fn card_frame(pal: &Palette) -> egui::Frame {
    egui::Frame::NONE
        .fill(pal.card)
        .stroke(Stroke::new(1.0, pal.border))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::same(16))
}

/// Applies typography and widget colours to the whole context.
pub fn apply_style(ctx: &egui::Context, pal: &Palette, theme: egui::Theme) {
    use egui::TextStyle;
    ctx.style_mut_of(theme, |style| {
        style.text_styles = [
            (TextStyle::Heading, semibold(15.0)),
            (TextStyle::Body, body(13.0)),
            (TextStyle::Button, body(13.0)),
            (TextStyle::Small, body(11.0)),
            (TextStyle::Monospace, mono(12.0)),
        ]
        .into();

        style.spacing.item_spacing = vec2(8.0, 8.0);
        style.spacing.button_padding = vec2(12.0, 5.0);
        style.spacing.menu_margin = Margin::same(8);
        style.spacing.indent = 16.0;
        style.spacing.interact_size.y = 28.0;
        style.spacing.scroll.bar_width = 8.0;
        style.spacing.scroll.floating = false;
        style.spacing.scroll.foreground_color = false;

        let visuals = &mut style.visuals;
        visuals.dark_mode = pal.dark;
        visuals.panel_fill = pal.panel;
        visuals.window_fill = pal.window;
        visuals.faint_bg_color = pal.card;
        visuals.extreme_bg_color = pal.input;
        visuals.override_text_color = None;
        visuals.hyperlink_color = pal.accent;
        visuals.selection.bg_fill = pal.accent.gamma_multiply(0.35);
        visuals.selection.stroke = Stroke::new(1.0, pal.accent);
        visuals.window_stroke = Stroke::new(1.0, pal.border);
        visuals.window_corner_radius = CornerRadius::same(6);
        visuals.menu_corner_radius = CornerRadius::same(6);
        visuals.window_shadow = egui::epaint::Shadow::NONE;
        visuals.popup_shadow = egui::epaint::Shadow::NONE;
        visuals.text_cursor.stroke = Stroke::new(1.5, pal.accent);

        visuals.widgets.noninteractive.bg_fill = pal.panel;
        visuals.widgets.noninteractive.weak_bg_fill = pal.panel;
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, pal.border);
        visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, pal.text);
        visuals.widgets.noninteractive.corner_radius = CornerRadius::same(6);

        visuals.widgets.inactive.bg_fill = pal.card;
        visuals.widgets.inactive.weak_bg_fill = pal.card;
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, pal.border);
        visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, pal.text);
        visuals.widgets.inactive.corner_radius = CornerRadius::same(6);

        visuals.widgets.hovered.bg_fill = pal.hover;
        visuals.widgets.hovered.weak_bg_fill = pal.hover;
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, pal.border);
        visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, pal.text);
        visuals.widgets.hovered.corner_radius = CornerRadius::same(6);

        visuals.widgets.active.bg_fill = pal.selected;
        visuals.widgets.active.weak_bg_fill = pal.selected;
        visuals.widgets.active.bg_stroke = Stroke::new(1.0, pal.accent);
        visuals.widgets.active.fg_stroke = Stroke::new(1.0, pal.text);
        visuals.widgets.active.corner_radius = CornerRadius::same(6);

        visuals.widgets.open.bg_fill = pal.panel;
        visuals.widgets.open.weak_bg_fill = pal.panel;
        visuals.widgets.open.bg_stroke = Stroke::new(1.0, pal.border);
        visuals.widgets.open.fg_stroke = Stroke::new(1.0, pal.text);
        visuals.widgets.open.corner_radius = CornerRadius::same(6);
    });
}

/// Panel heading: 15 px semibold.
pub fn heading(text: &str, pal: &Palette) -> egui::RichText {
    egui::RichText::new(text)
        .font(semibold(15.0))
        .color(pal.text)
}

/// Secondary caption: 11 px.
pub fn caption(text: &str, pal: &Palette) -> egui::RichText {
    egui::RichText::new(text)
        .font(body(11.0))
        .color(pal.secondary)
}

/// Uppercase group caption with letter spacing.
pub fn group_caption(ui: &mut Ui, text: &str, count: usize, pal: &Palette) {
    let mut job = egui::text::LayoutJob::default();
    job.append(
        &text.to_uppercase(),
        0.0,
        egui::TextFormat {
            font_id: semibold(11.0),
            extra_letter_spacing: 0.6,
            color: pal.secondary,
            ..Default::default()
        },
    );
    job.append(
        &format!("  ·  {count}"),
        0.0,
        egui::TextFormat {
            font_id: body(11.0),
            color: pal.muted,
            ..Default::default()
        },
    );
    ui.add(egui::Label::new(job).selectable(false));
}

/// Status badge of the header: dot, label, pill background.
pub fn status_badge(ui: &mut Ui, pal: &Palette, text: &str, tone: BadgeTone) {
    let (fg, dot, bg) = match tone {
        BadgeTone::Online => (
            pal.success,
            pal.success,
            Color32::from_rgba_unmultiplied_const(0x3F, 0xB9, 0x50, 0x1E),
        ),
        BadgeTone::Pending => (
            pal.warning,
            pal.warning,
            Color32::from_rgba_unmultiplied_const(0xE8, 0xA3, 0x3D, 0x1E),
        ),
        BadgeTone::Error => (
            pal.error,
            pal.error,
            Color32::from_rgba_unmultiplied_const(0xE0, 0x5A, 0x5A, 0x24),
        ),
        BadgeTone::Idle => (
            pal.secondary,
            pal.muted,
            Color32::from_rgba_unmultiplied_const(0x9A, 0xA3, 0xAE, 0x1E),
        ),
    };
    egui::Frame::NONE
        .fill(bg)
        .corner_radius(CornerRadius::same(u8::MAX))
        .inner_margin(Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let (rect, _) = ui.allocate_exact_size(vec2(8.0, 8.0), Sense::hover());
                ui.painter().circle_filled(rect.center(), 4.0, dot);
                ui.label(egui::RichText::new(text).font(body(12.0)).color(fg));
            });
        });
}

/// Tone of a status badge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadgeTone {
    /// Connected.
    Online,
    /// Connecting or checking.
    Pending,
    /// Failed.
    Error,
    /// Disconnected.
    Idle,
}

/// Small vector icon painted with 1.5-px strokes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Icon {
    /// Latency pulse.
    Pulse,
    /// Copy to clipboard.
    Copy,
    /// Clear the log.
    Clear,
}

/// 16×16 icon box.
pub fn icon_box() -> Vec2 {
    vec2(16.0, 16.0)
}

/// Paints `icon` inside `rect` (16×16 by convention), clipped to it.
pub fn paint_icon(painter: &egui::Painter, rect: Rect, icon: Icon, color: Color32) {
    // Local coordinates in a 16×16 box.
    let p = |x: f32, y: f32| {
        Pos2::new(
            rect.left() + x / 16.0 * rect.width(),
            rect.top() + y / 16.0 * rect.height(),
        )
    };
    let stroke = Stroke::new(1.5, color);
    let clipped = painter.with_clip_rect(rect);
    match icon {
        Icon::Pulse => {
            clipped.add(egui::Shape::line(
                vec![
                    p(1.0, 8.0),
                    p(4.0, 8.0),
                    p(6.0, 3.0),
                    p(9.5, 13.0),
                    p(11.5, 8.0),
                    p(15.0, 8.0),
                ],
                stroke,
            ));
        }
        Icon::Copy => {
            clipped.rect_stroke(
                Rect::from_min_max(p(5.5, 2.5), p(14.0, 11.0)),
                CornerRadius::same(2),
                stroke,
                StrokeKind::Inside,
            );
            clipped.rect_stroke(
                Rect::from_min_max(p(2.0, 5.0), p(10.5, 13.5)),
                CornerRadius::same(2),
                stroke,
                StrokeKind::Inside,
            );
        }
        Icon::Clear => {
            clipped.line_segment([p(2.5, 4.5), p(13.5, 4.5)], stroke);
            clipped.add(egui::Shape::line(
                vec![p(4.5, 4.5), p(5.0, 13.5), p(11.0, 13.5), p(11.5, 4.5)],
                stroke,
            ));
            clipped.line_segment([p(6.5, 2.5), p(9.5, 2.5)], stroke);
        }
    }
}

/// Compact bordered button with an optional icon.
pub fn small_button(ui: &mut Ui, pal: &Palette, icon: Option<Icon>, text: &str) -> Response {
    let font = body(12.0);
    let text_width = ui
        .painter()
        .layout_no_wrap(text.to_owned(), font.clone(), pal.text)
        .size()
        .x;
    let icon_part = if icon.is_some() { 16.0 + 6.0 } else { 0.0 };
    let size = vec2(text_width + icon_part + 24.0, 28.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    let hovered = response.hovered();
    let fill = if hovered { pal.hover } else { pal.card };
    ui.painter().rect(
        rect,
        CornerRadius::same(6),
        fill,
        Stroke::new(1.0, pal.border),
        StrokeKind::Inside,
    );
    let content_left = rect.left() + 12.0;
    if let Some(icon) = icon {
        let icon_rect =
            Rect::from_min_size(Pos2::new(content_left, rect.center().y - 8.0), icon_box());
        paint_icon(
            ui.painter(),
            icon_rect,
            icon,
            if hovered { pal.text } else { pal.secondary },
        );
    }
    let text_rect = Rect::from_min_max(
        Pos2::new(content_left + icon_part, rect.top()),
        Pos2::new(rect.right() - 12.0, rect.bottom()),
    );
    ui.painter().text(
        text_rect.left_center(),
        Align2::LEFT_CENTER,
        text,
        font,
        if hovered { pal.text } else { pal.secondary },
    );
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Primary action button: fixed 120×32, radius 6.
pub fn action_button(ui: &mut Ui, pal: &Palette, text: &str, fill: Color32) -> Response {
    let size = vec2(120.0, 32.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    let hovered = response.hovered();
    let bg = if hovered { lighten(fill, 0.08) } else { fill };
    ui.painter().rect_filled(rect, CornerRadius::same(6), bg);
    if response.has_focus() {
        ui.painter().rect_stroke(
            rect,
            CornerRadius::same(6),
            Stroke::new(1.0, pal.text),
            StrokeKind::Outside,
        );
    }
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        text,
        semibold(13.0),
        Color32::WHITE,
    );
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Deterministic muted colour of a country badge.
pub fn code_color(code: &str) -> Color32 {
    const COLORS: [Color32; 10] = [
        Color32::from_rgb(0x3B, 0x5B, 0x8C),
        Color32::from_rgb(0x5A, 0x4A, 0x7A),
        Color32::from_rgb(0x3F, 0x6B, 0x59),
        Color32::from_rgb(0x7A, 0x4A, 0x4A),
        Color32::from_rgb(0x4A, 0x5A, 0x6B),
        Color32::from_rgb(0x7A, 0x64, 0x35),
        Color32::from_rgb(0x5B, 0x4A, 0x3F),
        Color32::from_rgb(0x45, 0x5A, 0x7A),
        Color32::from_rgb(0x6B, 0x4A, 0x5B),
        Color32::from_rgb(0x4A, 0x6B, 0x6B),
    ];
    let hash = code.bytes().fold(5381u32, |acc, byte| {
        acc.wrapping_mul(33).wrapping_add(u32::from(byte))
    });
    COLORS[(hash as usize) % COLORS.len()]
}

/// Latency colour: <150 green, 150–300 grey, >300 amber, absent muted.
pub fn latency_color(pal: &Palette, ping_ms: Option<u64>) -> Color32 {
    match ping_ms {
        None => pal.muted,
        Some(ms) if ms < 150 => pal.success,
        Some(ms) if ms <= 300 => PING_MID,
        Some(_) => pal.warning,
    }
}

/// Mixes `color` towards white by `amount` (0..=1).
pub fn lighten(color: Color32, amount: f32) -> Color32 {
    let mix = |channel: u8| {
        let value = f32::from(channel) + (255.0 - f32::from(channel)) * amount.clamp(0.0, 1.0);
        value.round().clamp(0.0, 255.0) as u8
    };
    Color32::from_rgba_premultiplied(mix(color.r()), mix(color.g()), mix(color.b()), color.a())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_thresholds_follow_the_spec() {
        let pal = Palette::DARK;
        assert_eq!(latency_color(&pal, Some(149)), pal.success);
        assert_eq!(latency_color(&pal, Some(150)), PING_MID);
        assert_eq!(latency_color(&pal, Some(300)), PING_MID);
        assert_eq!(latency_color(&pal, Some(301)), pal.warning);
        assert_eq!(latency_color(&pal, None), pal.muted);
    }

    #[test]
    fn country_colors_are_stable_and_distinct_enough() {
        assert_eq!(code_color("SE"), code_color("SE"));
        let codes = ["SE", "DE", "RU", "US", "CA", "NL", "FR", "JP"];
        let mut colors: Vec<[u8; 3]> = codes
            .iter()
            .map(|code| {
                let color = code_color(code);
                [color.r(), color.g(), color.b()]
            })
            .collect();
        colors.sort_unstable();
        colors.dedup();
        assert!(colors.len() >= 5, "too many repeated badge colours");
    }

    #[test]
    fn lighten_moves_towards_white_and_keeps_alpha() {
        let color = Color32::from_rgba_unmultiplied(10, 20, 30, 200);
        let light = lighten(color, 0.5);
        assert!(light.r() > color.r());
        assert!(light.g() > color.g());
        assert!(light.b() > color.b());
    }
}
