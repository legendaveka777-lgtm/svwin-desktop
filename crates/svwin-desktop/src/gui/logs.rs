//! Bounded event log shared by the engine and the Logs/Traffic panel.

use std::collections::VecDeque;

/// Number of log lines kept by the engine.
pub const LOG_CAPACITY: usize = 200;

/// Severity of a log line, used for colouring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    /// Normal event.
    Info,
    /// Non-fatal problem (warnings, failed probes).
    Warn,
    /// Failed action.
    Error,
}

/// One sanitized line of the event log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    /// Text shown to the user.
    pub text: String,
    /// Severity.
    pub level: LogLevel,
}

impl LogLine {
    /// Creates a line, stripping control characters and UI-hostile glyphs.
    pub fn new(level: LogLevel, text: impl AsRef<str>) -> Self {
        Self {
            text: sanitize(text.as_ref()),
            level,
        }
    }
}

/// Cleans a message before it reaches the UI:
///
/// - control characters, zero-width and replacement characters are dropped;
/// - pseudo-graphics (`⬤`, `▼`, `⚠`, `☾`, `Ω`, ...) are removed;
/// - whitespace is collapsed and the line is trimmed;
/// - the result is capped at [`MAX_LINE_CHARS`] characters.
pub fn sanitize(text: &str) -> String {
    let mut cleaned = String::with_capacity(text.len());
    let mut spaces = 0usize;
    for ch in text.chars() {
        if ch.is_whitespace() {
            spaces += 1;
            if spaces == 1 {
                cleaned.push(' ');
            }
            continue;
        }
        if is_dropped(ch) {
            continue;
        }
        spaces = 0;
        cleaned.push(ch);
    }
    let trimmed = cleaned.trim();
    let mut result: String = trimmed.chars().take(MAX_LINE_CHARS).collect();
    if trimmed.chars().count() > MAX_LINE_CHARS {
        result.push('…');
    }
    result
}

/// Longest log line kept in the UI.
pub const MAX_LINE_CHARS: usize = 400;

fn is_dropped(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{FFFD}'
        )
        || matches!(
            ch,
            '⬤' | '●' | '▼' | '▲' | '⚠' | '☾' | 'Ω' | '▸' | '▶' | '✕' | '\u{FE0F}'
        )
}

/// Fixed-capacity FIFO: pushing past the capacity drops the oldest entry.
#[derive(Debug, Clone)]
pub struct RingBuffer<T> {
    capacity: usize,
    items: VecDeque<T>,
}

impl<T> RingBuffer<T> {
    /// Creates a buffer that keeps at most `capacity` entries (at least one).
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            items: VecDeque::new(),
        }
    }

    /// Appends `item`, dropping the oldest entry when full.
    pub fn push(&mut self, item: T) {
        if self.items.len() == self.capacity {
            self.items.pop_front();
        }
        self.items.push_back(item);
    }

    /// Removes every entry.
    pub fn clear(&mut self) {
        self.items.clear();
    }

    /// Entries from oldest to newest.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &T> {
        self.items.iter()
    }

    /// Number of stored entries.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether nothing is stored.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

/// `active / total` connection counter for the panel header.
pub fn format_connections(active: u64, total: u64) -> String {
    format!("{active} / {total}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_newest_entries() {
        let mut log = RingBuffer::new(3);
        for line in ["a", "b", "c", "d", "e"] {
            log.push(line);
        }
        assert_eq!(log.len(), 3);
        assert_eq!(log.iter().copied().collect::<Vec<_>>(), ["c", "d", "e"]);
    }

    #[test]
    fn iterates_newest_last() {
        let mut log = RingBuffer::new(4);
        log.push("first");
        log.push("second");
        let lines: Vec<_> = log.iter().collect();
        assert_eq!(lines, [&"first", &"second"]);
    }

    #[test]
    fn clears_entries() {
        let mut log = RingBuffer::new(4);
        log.push(1);
        log.push(2);
        log.clear();
        assert!(log.is_empty());
        log.push(3);
        assert_eq!(log.iter().copied().collect::<Vec<_>>(), [3]);
    }

    #[test]
    fn zero_capacity_still_stores_one() {
        let mut log = RingBuffer::new(0);
        log.push("a");
        log.push("b");
        assert_eq!(log.iter().copied().collect::<Vec<_>>(), ["b"]);
    }

    #[test]
    fn formats_connection_counter() {
        assert_eq!(format_connections(0, 0), "0 / 0");
        assert_eq!(format_connections(3, 17), "3 / 17");
    }

    #[test]
    fn sanitizes_control_and_pseudo_graphics() {
        let text = "туннель ⬤ запущен\nв\u{200B} 12:00 ▼ ошибка 6null; dele 4\u{7}1c";
        let clean = sanitize(text);
        assert!(!clean.contains('⬤'));
        assert!(!clean.contains('▼'));
        assert!(!clean.contains('\u{200B}'));
        assert!(!clean.contains('\u{7}'));
        assert_eq!(clean, "туннель запущен в 12:00 ошибка 6null; dele 41c");
    }

    #[test]
    fn caps_long_lines() {
        let clean = sanitize(&"я".repeat(MAX_LINE_CHARS + 20));
        assert_eq!(clean.chars().count(), MAX_LINE_CHARS + 1);
        assert!(clean.ends_with('…'));
    }

    #[test]
    fn stores_level_on_each_line() {
        let line = LogLine::new(LogLevel::Warn, "предупреждение: тест");
        assert_eq!(line.level, LogLevel::Warn);
        assert_eq!(line.text, "предупреждение: тест");
    }
}
