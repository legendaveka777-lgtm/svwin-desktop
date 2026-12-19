//! Server list: country grouping, row metrics and the painted list widget.

use eframe::egui::{
    self, Align2, Color32, CornerRadius, Pos2, Rect, Sense, Stroke, StrokeKind, Ui, vec2,
};

use super::engine::EngineState;
use super::flags::FlagTextures;
use super::theme::{self, Palette};

/// One country section of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountryGroup {
    /// Country name without the flag and the duplicate suffix.
    pub country: String,
    /// ISO 3166-1 alpha-2 code, when known.
    pub code: Option<String>,
    /// Indices into the server slice, in display order.
    pub rows: Vec<usize>,
}

/// Server name without the flag emoji.
pub fn display_name(tag: &str) -> String {
    let mut text = tag;
    // Strip leading regional-indicator pairs (flag emoji) and separators.
    loop {
        let mut chars = text.chars();
        match (chars.next(), chars.next()) {
            (Some(a), Some(b)) if is_regional(a) && is_regional(b) => {
                text = chars.as_str().trim_start_matches([' ', '·', '-', '|']);
            }
            _ => break,
        }
    }
    text.trim().to_owned()
}

/// Country part of a tag: the name without flag, `-2` suffix and noise.
pub fn country_name(tag: &str) -> String {
    let name = display_name(tag);
    let trimmed = name.trim();
    let core = trimmed
        .rsplit_once(['-', '_'])
        .filter(|(_, tail)| !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()))
        .map_or(trimmed, |(head, _)| head.trim());
    let core = match core.rsplit_once(' ') {
        Some((head, tail)) if tail.chars().all(|c| c.is_ascii_digit()) => head.trim(),
        _ => core,
    };
    if core.is_empty() {
        "Другие".to_owned()
    } else {
        core.to_owned()
    }
}

fn is_regional(ch: char) -> bool {
    (0x1F1E6..=0x1F1FF).contains(&(ch as u32))
}

/// Groups servers by country, alphabetical, members in natural order.
///
/// Each server's country name is computed once, the ISO code only when a new
/// group is created, and the natural sort keys are built once per row
/// (decorate-sort) instead of allocating inside the comparator (T291).
pub fn group_servers(servers: &[super::engine::ServerEntry]) -> Vec<CountryGroup> {
    let mut groups: Vec<CountryGroup> = Vec::new();
    for (index, server) in servers.iter().enumerate() {
        let country = country_name(&server.tag);
        match groups.iter_mut().find(|group| group.country == country) {
            Some(group) => group.rows.push(index),
            None => {
                let code = super::flag_code(&server.tag).or_else(|| country_code(&country));
                groups.push(CountryGroup {
                    country,
                    code,
                    rows: vec![index],
                });
            }
        }
    }
    for group in &mut groups {
        let mut decorated: Vec<((String, u8, u64), usize)> = group
            .rows
            .iter()
            .map(|&index| (natural_key(&display_name(&servers[index].tag)), index))
            .collect();
        decorated.sort();
        group.rows = decorated.into_iter().map(|(_, index)| index).collect();
    }
    groups.sort_by_cached_key(|group| group.country.to_lowercase());
    groups
}

/// Sort key where trailing numbers compare numerically (`Канада-2` < `Канада-10`).
fn natural_key(name: &str) -> (String, u8, u64) {
    let lower = name.to_lowercase();
    if let Some((head, tail)) = lower.rsplit_once('-')
        && !tail.is_empty()
        && tail.chars().all(|c| c.is_ascii_digit())
    {
        return (head.to_owned(), 1, tail.parse().unwrap_or(u64::MAX));
    }
    (lower, 0, 0)
}

/// ISO code of a server tag: flag emoji or prefix first, then the country name.
pub fn server_code(tag: &str) -> Option<String> {
    super::flag_code(tag).or_else(|| country_code(&country_name(tag)))
}

/// ISO code for a country name in Russian or English (common VPN locations).
pub fn country_code(country: &str) -> Option<String> {
    const TABLE: &[(&str, &str)] = &[
        ("австралия", "AU"),
        ("австрия", "AT"),
        ("албания", "AL"),
        ("алматы", "KZ"),
        ("амстердам", "NL"),
        ("армения", "AM"),
        ("аргентина", "AR"),
        ("африка", "ZA"),
        ("азербайджан", "AZ"),
        ("бельгия", "BE"),
        ("беларусь", "BY"),
        ("болгария", "BG"),
        ("босния", "BA"),
        ("бразилия", "BR"),
        ("бухарест", "RO"),
        ("варшава", "PL"),
        ("великобритания", "GB"),
        ("венгрия", "HU"),
        ("вьетнам", "VN"),
        ("германия", "DE"),
        ("гонконг", "HK"),
        ("греция", "GR"),
        ("грузия", "GE"),
        ("дания", "DK"),
        ("ереван", "AM"),
        ("израиль", "IL"),
        ("индия", "IN"),
        ("индонезия", "ID"),
        ("ирландия", "IE"),
        ("исландия", "IS"),
        ("испания", "ES"),
        ("италия", "IT"),
        ("казахстан", "KZ"),
        ("канада", "CA"),
        ("кипр", "CY"),
        ("киев", "UA"),
        ("корея", "KR"),
        ("латвия", "LV"),
        ("литва", "LT"),
        ("лондон", "GB"),
        ("лос-анджелес", "US"),
        ("люксембург", "LU"),
        ("македония", "MK"),
        ("малайзия", "MY"),
        ("мальта", "MT"),
        ("мексика", "MX"),
        ("молдова", "MD"),
        ("нидерланды", "NL"),
        ("новая зеландия", "NZ"),
        ("норвегия", "NO"),
        ("оаэ", "AE"),
        ("париж", "FR"),
        ("польша", "PL"),
        ("португалия", "PT"),
        ("прага", "CZ"),
        ("рига", "LV"),
        ("россия", "RU"),
        ("румыния", "RO"),
        ("сербия", "RS"),
        ("сингапур", "SG"),
        ("словакия", "SK"),
        ("словения", "SI"),
        ("сша", "US"),
        ("софия", "BG"),
        ("стамбул", "TR"),
        ("стокгольм", "SE"),
        ("таиланд", "TH"),
        ("таллин", "EE"),
        ("тбилиси", "GE"),
        ("тель-авив", "IL"),
        ("токио", "JP"),
        ("турция", "TR"),
        ("украина", "UA"),
        ("филиппины", "PH"),
        ("финляндия", "FI"),
        ("франкфурт", "DE"),
        ("франция", "FR"),
        ("хельсинки", "FI"),
        ("хорватия", "HR"),
        ("чехия", "CZ"),
        ("черногория", "ME"),
        ("швейцария", "CH"),
        ("швеция", "SE"),
        ("эстония", "EE"),
        ("юар", "ZA"),
        ("япония", "JP"),
        ("australia", "AU"),
        ("austria", "AT"),
        ("belgium", "BE"),
        ("brazil", "BR"),
        ("bulgaria", "BG"),
        ("canada", "CA"),
        ("china", "CN"),
        ("czech", "CZ"),
        ("denmark", "DK"),
        ("estonia", "EE"),
        ("finland", "FI"),
        ("france", "FR"),
        ("germany", "DE"),
        ("greece", "GR"),
        ("hong kong", "HK"),
        ("hungary", "HU"),
        ("iceland", "IS"),
        ("india", "IN"),
        ("indonesia", "ID"),
        ("ireland", "IE"),
        ("israel", "IL"),
        ("italy", "IT"),
        ("japan", "JP"),
        ("kazakhstan", "KZ"),
        ("korea", "KR"),
        ("latvia", "LV"),
        ("lithuania", "LT"),
        ("london", "GB"),
        ("mexico", "MX"),
        ("moldova", "MD"),
        ("netherlands", "NL"),
        ("new zealand", "NZ"),
        ("norway", "NO"),
        ("poland", "PL"),
        ("portugal", "PT"),
        ("romania", "RO"),
        ("russia", "RU"),
        ("serbia", "RS"),
        ("singapore", "SG"),
        ("slovakia", "SK"),
        ("slovenia", "SI"),
        ("spain", "ES"),
        ("sweden", "SE"),
        ("switzerland", "CH"),
        ("thailand", "TH"),
        ("turkey", "TR"),
        ("ukraine", "UA"),
        ("united kingdom", "GB"),
        ("united states", "US"),
        ("usa", "US"),
        ("vietnam", "VN"),
    ];
    let key = country.trim().to_lowercase();
    TABLE
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, code)| (*code).to_owned())
}

/// Paints the grouped server list; returns the tag clicked this frame.
///
/// `groups` is the caller's cached [`group_servers`] result for this exact
/// snapshot (tags are immutable in a snapshot, so the grouping cannot go
/// stale while the snapshot `Arc` is the same) (T291).
pub fn server_list(
    ui: &mut Ui,
    state: &EngineState,
    pal: &Palette,
    flags: &mut FlagTextures,
    groups: &[CountryGroup],
) -> Option<String> {
    let width = ui.available_width().max(160.0);
    let mut clicked = None;
    let mut number = 0usize;
    if groups.is_empty() {
        ui.add_space(16.0);
        ui.label(
            egui::RichText::new("Загрузите подписку, чтобы увидеть серверы")
                .font(theme::body(13.0))
                .color(pal.secondary),
        );
        return None;
    }
    for (group_index, group) in groups.iter().enumerate() {
        if group_index > 0 {
            ui.add_space(12.0);
        } else {
            ui.add_space(4.0);
        }
        theme::group_caption(ui, &group.country, group.rows.len(), pal);
        ui.add_space(2.0);
        for &index in &group.rows {
            let server = &state.servers[index];
            number += 1;
            let selected = state.selected.as_deref() == Some(server.tag.as_str());
            let best = state.best.as_deref() == Some(server.tag.as_str());
            if row(
                ui,
                pal,
                width,
                number,
                server,
                group.code.as_deref(),
                selected,
                best,
                flags,
            ) {
                clicked = Some(server.tag.clone());
            }
        }
    }
    clicked
}

#[allow(clippy::too_many_arguments)]
fn row(
    ui: &mut Ui,
    pal: &Palette,
    width: f32,
    number: usize,
    server: &super::engine::ServerEntry,
    country: Option<&str>,
    selected: bool,
    best: bool,
    flags: &mut FlagTextures,
) -> bool {
    let (rect, response) = ui.allocate_exact_size(vec2(width, theme::ROW_HEIGHT), Sense::click());
    if selected {
        ui.painter().rect_filled(
            rect.shrink2(vec2(0.0, 1.0)),
            CornerRadius::same(4),
            pal.selected,
        );
        ui.painter().rect_filled(
            Rect::from_min_size(
                Pos2::new(rect.left(), rect.top() + 4.0),
                vec2(2.0, rect.height() - 8.0),
            ),
            0,
            pal.accent,
        );
    } else if response.hovered() {
        ui.painter().rect_filled(
            rect.shrink2(vec2(0.0, 1.0)),
            CornerRadius::same(4),
            pal.hover,
        );
    }

    let number_rect = Rect::from_min_size(
        Pos2::new(rect.left() + 8.0, rect.center().y - 8.0),
        vec2(28.0, 16.0),
    );
    ui.painter().text(
        number_rect.right_center(),
        Align2::RIGHT_CENTER,
        number.to_string(),
        theme::mono(12.0),
        pal.muted,
    );

    let badge_rect = Rect::from_min_size(
        Pos2::new(number_rect.right() + 8.0, rect.center().y - 7.0),
        vec2(20.0, 14.0),
    );
    let code = country.unwrap_or("··");
    if country.is_none_or(|iso| !flags.paint(ui, iso, badge_rect)) {
        iso_badge(ui, badge_rect, code);
    }

    let name_left = badge_rect.right() + 8.0;
    let ping_width = 56.0;
    let name_right = rect.right() - 8.0 - ping_width - 8.0;
    let font = if selected {
        theme::semibold(13.0)
    } else {
        theme::body(13.0)
    };
    let name = truncate(
        ui,
        &display_name(&server.tag),
        &font,
        name_right - name_left,
    );
    let painter = ui.painter();
    painter.text(
        Pos2::new(name_left, rect.center().y),
        Align2::LEFT_CENTER,
        name,
        font,
        pal.text,
    );

    let ping_rect = Rect::from_min_max(
        Pos2::new(rect.right() - 8.0 - ping_width, rect.top()),
        Pos2::new(rect.right() - 8.0, rect.bottom()),
    );
    let (text, color) = match server.ping_ms {
        Some(ms) => (ms.to_string(), theme::latency_color(pal, Some(ms))),
        None => (
            "—".to_owned(),
            match server.health {
                crate::supervisor::Health::Unhealthy => pal.error,
                _ => pal.muted,
            },
        ),
    };
    let (text, color) = if best {
        (format!("★ {text}"), pal.success)
    } else {
        (text, color)
    };
    painter.text(
        Pos2::new(ping_rect.right_center().x, rect.center().y - 6.0),
        Align2::RIGHT_CENTER,
        text,
        theme::mono(12.0),
        color,
    );
    // Second line under the latency: a cooldown after a live failure wins
    // (it explains why the server is not tried), else the measured speed.
    let (detail, detail_color) = if server.cooldown_secs > 0 {
        (format!("⏳ {}с", server.cooldown_secs), pal.warning)
    } else if let Some(mbps) = server.speed_mbps {
        (format!("{mbps:.1} М"), pal.secondary)
    } else {
        (String::new(), pal.muted)
    };
    if !detail.is_empty() {
        painter.text(
            Pos2::new(ping_rect.right_center().x, rect.center().y + 6.0),
            Align2::RIGHT_CENTER,
            detail,
            theme::mono(10.0),
            detail_color,
        );
    }

    // Hover separator keeps the list airy without full table lines.
    if !selected && response.hovered() {
        ui.painter().rect_stroke(
            rect.shrink2(vec2(0.0, 1.0)),
            CornerRadius::same(4),
            Stroke::new(1.0, pal.border),
            StrokeKind::Inside,
        );
    }

    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
}

/// Fallback badge for a country without a flag asset: coloured ISO chip.
pub fn iso_badge(ui: &mut Ui, rect: Rect, code: &str) {
    let fill = theme::code_color(code);
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(3), fill);
    let text = if fill.r() as u32 + fill.g() as u32 + fill.b() as u32 > 420 {
        Color32::from_rgb(0x14, 0x16, 0x19)
    } else {
        Color32::from_rgb(0xF2, 0xF4, 0xF6)
    };
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        code,
        theme::semibold(11.0),
        text,
    );
}

/// Shortens `text` with an ellipsis until it fits `max_width`.
fn truncate(ui: &Ui, text: &str, font: &egui::FontId, max_width: f32) -> String {
    fit_text(text, max_width, |candidate| {
        ui.painter()
            .layout_no_wrap(candidate.to_owned(), font.clone(), Color32::WHITE)
            .size()
            .x
    })
}

/// Longest prefix of `text` plus `…` that fits `max_width`.
///
/// Same result as dropping one character at a time, but the width is
/// monotone in the prefix length, so a binary search needs O(log n) layout
/// calls instead of O(n) - this runs for every overflowing server row on
/// every frame.
fn fit_text(text: &str, max_width: f32, measure: impl Fn(&str) -> f32) -> String {
    if measure(text) <= max_width {
        return text.to_owned();
    }
    // The shortest candidate is the fallback: when even it is too wide the
    // character-by-character loop also ended on "…".
    if measure("…") > max_width {
        return "…".to_owned();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut best = "…".to_owned();
    let mut low = 0usize;
    let mut high = chars.len().saturating_sub(1);
    while low < high {
        let mid = (low + high).div_ceil(2);
        let candidate: String = chars[..mid].iter().collect::<String>() + "…";
        if measure(&candidate) <= max_width {
            low = mid;
            best = candidate;
        } else {
            high = mid - 1;
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::engine::ServerEntry;
    use crate::supervisor::Health;

    fn entry(tag: &str) -> ServerEntry {
        ServerEntry {
            tag: tag.to_owned(),
            protocol: "VLESS",
            ping_ms: None,
            speed_mbps: None,
            cooldown_secs: 0,
            health: Health::Unknown,
            active: false,
        }
    }

    #[test]
    fn strips_flags_and_duplicate_suffixes() {
        assert_eq!(display_name("🇸🇪 Швеция-2"), "Швеция-2");
        assert_eq!(country_name("🇸🇪 Швеция-2"), "Швеция");
        assert_eq!(country_name("🇨🇦 Канада"), "Канада");
        assert_eq!(country_name("🇺🇸 США 10"), "США");
        assert_eq!(country_name("proxy"), "proxy");
        assert_eq!(country_name("🇩🇪"), "Другие");
    }

    #[test]
    fn groups_by_country_and_orders_members_naturally() {
        let servers = vec![
            entry("🇨🇦 Канада-10"),
            entry("🇸🇪 Швеция-2"),
            entry("🇨🇦 Канада"),
            entry("🇸🇪 Швеция"),
            entry("🇨🇦 Канада-2"),
        ];
        let groups = group_servers(&servers);
        assert_eq!(groups.len(), 2);
        let canada = groups
            .iter()
            .find(|g| g.country == "Канада")
            .expect("canada");
        assert_eq!(canada.code.as_deref(), Some("CA"));
        let names: Vec<&str> = canada
            .rows
            .iter()
            .map(|index| servers[*index].tag.as_str())
            .collect();
        assert_eq!(names, ["🇨🇦 Канада", "🇨🇦 Канада-2", "🇨🇦 Канада-10"]);
        assert_eq!(groups[0].country, "Канада");
        assert_eq!(groups[1].country, "Швеция");
    }

    #[test]
    fn maps_country_names_to_iso_codes() {
        assert_eq!(country_code("Швеция").as_deref(), Some("SE"));
        assert_eq!(country_code("Германия").as_deref(), Some("DE"));
        assert_eq!(country_code("Нидерланды").as_deref(), Some("NL"));
        assert_eq!(country_code("США").as_deref(), Some("US"));
        assert_eq!(country_code("Гонконг").as_deref(), Some("HK"));
        assert_eq!(country_code("canada").as_deref(), Some("CA"));
        assert_eq!(country_code("Atlantis"), None);
    }

    #[test]
    fn natural_key_sorts_numbers_numerically() {
        assert!(natural_key("Канада-2") < natural_key("Канада-10"));
        assert!(natural_key("Канада") < natural_key("Канада-2"));
    }

    /// The previous character-by-character shortening, kept as the oracle.
    fn reference_truncate(
        text: &str,
        max_width: f32,
        mut measure: impl FnMut(&str) -> f32,
    ) -> String {
        if measure(text) <= max_width {
            return text.to_owned();
        }
        let mut chars: Vec<char> = text.chars().collect();
        while !chars.is_empty() {
            chars.pop();
            let candidate: String = chars.iter().collect::<String>() + "…";
            if measure(&candidate) <= max_width {
                return candidate;
            }
        }
        "…".to_owned()
    }

    #[test]
    fn fit_text_matches_the_character_by_character_result() {
        // Every char is 10 wide, so the oracle and the binary search can be
        // compared exactly over the whole interesting width range.
        let measure = |text: &str| text.chars().count() as f32 * 10.0;
        let text = "🇸🇪 Швеция-2 | Очень длинное имя сервера";
        for max_width in (0..=320).step_by(10) {
            let max_width = max_width as f32;
            assert_eq!(
                reference_truncate(text, max_width, measure),
                fit_text(text, max_width, measure),
                "max_width={max_width}",
            );
        }
    }

    #[test]
    fn fit_text_needs_logarithmically_many_layouts() {
        use std::cell::Cell;
        let calls = Cell::new(0usize);
        let measure = |text: &str| {
            calls.set(calls.get() + 1);
            text.chars().count() as f32 * 10.0
        };
        let text = "x".repeat(200);
        // Only "…" fits: the old loop laid out all 200 prefixes.
        let fitted = fit_text(&text, 15.0, measure);
        let binary = calls.get();
        assert_eq!(fitted, "…");
        let mut linear = 0usize;
        assert_eq!(
            fitted,
            reference_truncate(&text, 15.0, |candidate| {
                linear += 1;
                candidate.chars().count() as f32 * 10.0
            }),
            "same answer",
        );
        assert!(
            binary * 10 < linear,
            "binary search: {binary} layouts, character loop: {linear}",
        );
    }
}
