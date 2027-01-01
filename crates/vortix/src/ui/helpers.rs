use std::borrow::Cow;

use ratatui::layout::{Constraint, Flex, Layout, Rect};
use ratatui::{
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Clear},
    Frame,
};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::ui::theme;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

/// The dim vertical rule between panel segments.
pub(crate) fn divider() -> Span<'static> {
    Span::styled(
        " │",
        Style::default().fg(theme::current().nord_polar_night_4),
    )
}

/// `divider`, padded on the right for segments that don't lead with a space.
pub(crate) fn divider_padded() -> Span<'static> {
    Span::styled(
        " │ ",
        Style::default().fg(theme::current().nord_polar_night_4),
    )
}

/// A `label: value` detail row — label in secondary, value in `color`.
pub(crate) fn detail_row<'a>(
    label: &'a str,
    value: impl Into<Cow<'a, str>>,
    color: Color,
) -> Line<'a> {
    Line::from(vec![
        Span::styled(label, Style::default().fg(theme::current().text_secondary)),
        Span::styled(value, Style::default().fg(color)),
    ])
}

/// How a link looks everywhere: the accent colour, underlined. A click opens it.
#[must_use]
pub(crate) fn link_style() -> Style {
    Style::default()
        .fg(theme::current().accent_primary)
        .add_modifier(ratatui::style::Modifier::UNDERLINED)
}

/// Keys drawn as buttons, and where: a click on one presses its key.
pub(crate) type Buttons = Vec<(Rect, KeyEvent)>;

/// The key a hint or button shows, when it shows one key (`c`, `Del`, `^R`),
/// so a click on it can press that key.
pub(crate) fn key_event(label: &str) -> Option<KeyEvent> {
    let (key, modifiers) = match label.strip_prefix('^') {
        Some(key) => (key, KeyModifiers::CONTROL),
        None => (label, KeyModifiers::NONE),
    };
    let code = match key {
        "Tab" => KeyCode::Tab,
        "Del" => KeyCode::Delete,
        "Esc" => KeyCode::Esc,
        "Enter" => KeyCode::Enter,
        _ => {
            let mut chars = key.chars();
            let key = chars.next()?;
            if chars.next().is_some() {
                return None;
            }
            KeyCode::Char(if modifiers.is_empty() {
                key
            } else {
                key.to_ascii_lowercase()
            })
        }
    };
    Some(KeyEvent::new(code, modifiers))
}

/// A scrolling list of `lines` in `inner` with a scrollbar on `area`'s right
/// border: at `position` rows down, or following the end when `None`.
/// Returns how far it can scroll.
pub(crate) fn render_scrolled(
    frame: &mut ratatui::Frame,
    area: ratatui::layout::Rect,
    inner: ratatui::layout::Rect,
    lines: &[Line],
    position: Option<usize>,
) -> usize {
    use ratatui::widgets::{Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState, Wrap};
    let visible_lines = inner.height as usize;
    let width = usize::from(inner.width.max(1));
    // Wrapping thousands of long lines every frame made the panel crawl, so
    // only the lines on screen are wrapped. Positions come from each line's
    // width; the bottom, where the panel usually sits, is exact.
    let rows = |line: &Line| line.width().div_ceil(width).max(1);
    let total_visual_lines: usize = lines.iter().map(rows).sum();
    let max_scroll = total_visual_lines.saturating_sub(visible_lines);
    let scroll_pos = position.map_or(max_scroll, |position| position.min(max_scroll));

    let shown = if scroll_pos == max_scroll {
        // The last lines that fill the panel, wrapped exactly.
        let mut start = lines.len();
        let mut filled = 0;
        while start > 0 && filled < visible_lines {
            start -= 1;
            filled += Paragraph::new(lines[start].clone())
                .wrap(Wrap { trim: false })
                .line_count(inner.width);
        }
        let skip = filled.saturating_sub(visible_lines);
        Paragraph::new(lines[start..].to_vec())
            .wrap(Wrap { trim: false })
            .scroll((u16::try_from(skip).unwrap_or(u16::MAX), 0))
    } else {
        let mut start = 0;
        let mut above = 0;
        while start < lines.len() && above + rows(&lines[start]) <= scroll_pos {
            above += rows(&lines[start]);
            start += 1;
        }
        let end = (start + visible_lines + 1).min(lines.len());
        Paragraph::new(lines[start..end].to_vec())
            .wrap(Wrap { trim: false })
            .scroll((u16::try_from(scroll_pos - above).unwrap_or(u16::MAX), 0))
    };
    frame.render_widget(shown, inner);

    let scrollbar = Scrollbar::default()
        .orientation(ScrollbarOrientation::VerticalRight)
        .begin_symbol(Some("↑"))
        .end_symbol(Some("↓"))
        .style(Style::default().fg(theme::current().nord_polar_night_4))
        .thumb_style(Style::default().fg(theme::current().accent_primary));

    let mut scrollbar_state = ScrollbarState::new(max_scroll).position(scroll_pos);

    frame.render_stateful_widget(
        scrollbar,
        area.inner(ratatui::layout::Margin {
            vertical: 1,
            horizontal: 0,
        }),
        &mut scrollbar_state,
    );
    max_scroll
}

/// `text` word-wrapped to `width` columns, each line indented by `indent` spaces.
pub(crate) fn wrapped_lines(
    text: &str,
    width: usize,
    indent: usize,
    style: Style,
) -> Vec<Line<'static>> {
    wrap_to_width(text, width.saturating_sub(indent))
        .into_iter()
        .map(|line| {
            Line::from(vec![
                Span::raw(" ".repeat(indent)),
                Span::styled(line, style),
            ])
        })
        .collect()
}

/// `line` cut to `width` columns: the span that crosses the edge ends in an ellipsis and the
/// spans after it go, so a row never stops mid-word at a panel edge.
pub(crate) fn fit_line(line: Line<'_>, width: usize) -> Line<'_> {
    if line.width() <= width {
        return line;
    }
    let Line {
        spans,
        style,
        alignment,
    } = line;
    let mut used = 0;
    let mut kept = Vec::new();
    for mut span in spans {
        let span_width = span.width();
        if used + span_width < width {
            used += span_width;
            kept.push(span);
            continue;
        }
        // The trailing space makes a span that ends exactly at the edge still get its ellipsis.
        span.content = truncate_to_width(&format!("{} ", span.content), width - used).into();
        kept.push(span);
        break;
    }
    Line {
        spans: kept,
        style,
        alignment,
    }
}

/// One labelled reading: on one line (`label: value · suffix`) when the panel is wide enough,
/// otherwise the label and suffix above the value, so an address or reason is never cut.
pub(crate) fn reading_rows(
    label: &str,
    label_width: usize,
    value: &str,
    suffix: Option<String>,
    width: usize,
) -> Vec<Line<'static>> {
    let dim = Style::default().fg(theme::current().text_secondary);
    let bright = Style::default().fg(theme::current().text_primary);
    let suffix = suffix
        .map(|suffix| format!(" · {suffix}"))
        .unwrap_or_default();
    let label_col = format!("{label:<label_width$}: ");
    if label_col.chars().count() + value.chars().count() + suffix.chars().count() <= width {
        return vec![Line::from(vec![
            Span::styled(label_col, dim),
            Span::styled(value.to_string(), bright),
            Span::styled(suffix, dim),
        ])];
    }
    let mut lines = vec![Line::from(Span::styled(format!("{label}{suffix}"), dim))];
    lines.extend(wrapped_lines(value, width, 2, bright));
    lines
}

/// A key hint in the bottom border of a panel `width` wide; none where it would be cut.
pub(crate) fn border_hint(text: &'static str, width: u16) -> Line<'static> {
    if text.width() + 2 > usize::from(width) {
        return Line::default();
    }
    Line::from(Span::styled(
        text,
        Style::default().fg(theme::current().key_hint_desc),
    ))
    .right_aligned()
}

/// The first of `choices` that fits a panel `width` wide, longest first, so a title
/// is never cut mid-word; none when even the last does not fit.
pub(crate) fn panel_title(choices: &[&str], width: u16) -> String {
    choices
        .iter()
        .find(|title| title.width() + 2 <= usize::from(width))
        .map_or_else(String::new, |title| (*title).to_string())
}

/// Draw a dialog's `[Key] Action` hints centered in the bottom border of `area`: the
/// last hints go first when they do not all fit, and none show if the first does not.
/// Returns the one-key hints as buttons.
pub(crate) fn dialog_hints(frame: &mut Frame, area: Rect, text: &str) -> Buttons {
    let mut hints: Vec<&str> = text.trim().split("  ").collect();
    let fits = |hints: &[&str]| hints.join("  ").width() + 4 <= usize::from(area.width);
    while !fits(&hints) && hints.len() > 1 {
        hints.pop();
    }
    if !fits(&hints) {
        return Vec::new();
    }
    let line = format!(" {} ", hints.join("  "));
    let width = |text: &str| u16::try_from(text.width()).unwrap_or(u16::MAX);
    let line_area = centered_rect_fixed(
        width(&line),
        1,
        Rect {
            y: area.bottom().saturating_sub(1),
            height: 1,
            ..area
        },
    );
    frame.render_widget(line.as_str(), line_area);
    let mut x = line_area.x + 1;
    hints
        .into_iter()
        .filter_map(|hint| {
            let place = Rect {
                x,
                width: width(hint),
                ..line_area
            };
            x = x.saturating_add(width(hint) + 2);
            let key = hint.strip_prefix('[')?.split_once(']')?.0;
            Some((place, key_event(key)?))
        })
        .collect()
}

/// `items` joined with commas, or `none`.
pub(crate) fn list_or_none<T: ToString>(items: &[T]) -> String {
    if items.is_empty() {
        return "none".to_string();
    }
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// `value`, or `fallback` when the backend reported the field blank.
pub(crate) fn nonempty_or<'a>(value: &'a str, fallback: &'a str) -> &'a str {
    if value.is_empty() {
        fallback
    } else {
        value
    }
}

/// On the thresholds `QualityLevel::from_metrics` grades latency by.
pub(crate) fn latency_color(latency_ms: u64) -> Color {
    if latency_ms < 100 {
        theme::current().success
    } else if latency_ms < 300 {
        theme::current().warning
    } else {
        theme::current().error
    }
}

/// Clear an area and repaint the active theme's owned surface.
pub(crate) fn clear_area(frame: &mut Frame, area: Rect) {
    frame.render_widget(Clear, area);
    frame.render_widget(
        Block::default().style(
            Style::default()
                .fg(crate::ui::theme::current().text_primary)
                .bg(crate::ui::theme::current().panel_bg),
        ),
        area,
    );
}

/// `9/13 up, 2 relayed`: a mesh network's peers in one line.
pub(crate) fn peers_summary(peers: &[crate::tunnel::MeshPeer]) -> String {
    let reachable = peers.iter().filter(|peer| peer.reachable()).count();
    let relayed = peers
        .iter()
        .filter(|peer| peer.connected && peer.relayed)
        .count();
    match relayed {
        0 => format!("{reachable}/{} up", peers.len()),
        _ => format!("{reachable}/{} up, {relayed} relayed", peers.len()),
    }
}

/// Center a rectangle sized as a percentage of the parent area.
pub(crate) fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vertical = Layout::vertical([Constraint::Percentage(percent_y)]).flex(Flex::Center);
    let horizontal = Layout::horizontal([Constraint::Percentage(percent_x)]).flex(Flex::Center);

    let [area] = vertical.areas(area);
    let [area] = horizontal.areas(area);
    area
}

/// Center a rectangle with fixed pixel dimensions.
pub(crate) fn centered_rect_fixed(width: u16, height: u16, area: Rect) -> Rect {
    let vertical = Layout::vertical([Constraint::Length(height)]).flex(Flex::Center);
    let horizontal = Layout::horizontal([Constraint::Length(width)]).flex(Flex::Center);

    let [area] = vertical.areas(area);
    let [area] = horizontal.areas(area);
    area
}

/// `character`, or `�` for a control character that would corrupt the terminal.
pub(crate) fn display_character(character: char) -> char {
    if character.is_control() {
        '\u{FFFD}'
    } else {
        character
    }
}

/// Truncate text to a terminal-column budget, including the ellipsis.
pub(crate) fn truncate_to_width(text: &str, max_width: usize) -> String {
    let sanitized: String = text.chars().map(display_character).collect();
    let sanitized_width = sanitized
        .chars()
        .map(|character| character.width().unwrap_or(1))
        .sum::<usize>();

    if sanitized_width <= max_width {
        return sanitized;
    }
    if max_width == 0 {
        return String::new();
    }
    let content_width = max_width - 1;
    let mut width = 0;
    let mut truncated = String::new();
    for character in sanitized.chars() {
        let character_width = character.width().unwrap_or(1);
        if width + character_width > content_width {
            break;
        }
        truncated.push(character);
        width += character_width;
    }
    truncated.push('…');
    truncated
}

/// Keep the end of `text` within `budget` columns, marking a cut start with `…`.
pub(crate) fn truncate_start_to_width(text: &str, budget: usize) -> String {
    let characters: Vec<char> = text.chars().map(display_character).collect();
    let mut width = 0;
    let mut start = characters.len();
    for (index, character) in characters.iter().enumerate().rev() {
        let character_width = character.width().unwrap_or(1);
        let ellipsis = usize::from(index > 0);
        if width + character_width + ellipsis > budget {
            break;
        }
        width += character_width;
        start = index;
    }
    let mut output = String::new();
    if start > 0 && budget > 0 {
        output.push('…');
    }
    output.extend(&characters[start..]);
    output
}

/// Word-wrap `text` into lines of at most `width` columns; a word longer
/// than a line is split.
pub(crate) fn wrap_to_width(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut lines = Vec::new();
    let mut line = String::new();
    let mut line_width = 0;
    for word in text.split_whitespace() {
        let word_width: usize = word.chars().map(|c| c.width().unwrap_or(1)).sum();
        if line_width > 0 && line_width + 1 + word_width > width {
            lines.push(std::mem::take(&mut line));
            line_width = 0;
        } else if line_width > 0 {
            line.push(' ');
            line_width += 1;
        }
        for character in word.chars() {
            let character_width = character.width().unwrap_or(1);
            if line_width > 0 && line_width + character_width > width {
                lines.push(std::mem::take(&mut line));
                line_width = 0;
            }
            line.push(character);
            line_width += character_width;
        }
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

/// Typed text, a blinking cursor, then the remainder.
///
/// Every text-entry overlay draws this. Keeping the cursor's treatment here
/// stops one field blinking differently from the next.
pub(crate) fn text_entry_spans(
    before: String,
    cursor: String,
    after: String,
) -> Vec<Span<'static>> {
    let theme = crate::ui::theme::current();
    let mut spans = vec![
        Span::styled(before, Style::default().fg(theme.text_primary)),
        Span::styled(
            cursor,
            Style::default()
                .fg(theme.accent_secondary)
                .add_modifier(Modifier::REVERSED)
                .add_modifier(Modifier::SLOW_BLINK),
        ),
    ];
    if !after.is_empty() {
        spans.push(Span::styled(after, Style::default().fg(theme.text_primary)));
    }
    spans
}

/// Formats bytes per second into a human-readable string.
///
/// # Arguments
///
/// * `bytes` - Number of bytes per second
///
/// # Returns
///
/// A formatted string with appropriate units (B/s, KB/s, or MB/s).
///
/// # Example
///
/// ```ignore
/// assert_eq!(format_bytes_speed(1_500_000), "1.5 MB/s");
/// assert_eq!(format_bytes_speed(1_500), "1.5 KB/s");
/// ```
#[must_use]
pub fn format_bytes_speed(bytes: u64) -> String {
    format!("{}/s", format_bytes(bytes))
}

/// A byte count with its unit: `1.5 MB`, `512 B`.
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    #[allow(clippy::cast_precision_loss)]
    if bytes >= 1_000_000_000 {
        format!("{:.1} GB", bytes as f64 / 1_000_000_000.0)
    } else if bytes >= 1_000_000 {
        format!("{:.1} MB", bytes as f64 / 1_000_000.0)
    } else if bytes >= 1_000 {
        format!("{:.1} KB", bytes as f64 / 1_000.0)
    } else {
        format!("{bytes} B")
    }
}

/// A tunnel's transfer counter for display: a raw byte count gets its unit;
/// anything else (already formatted, or empty) shows as it is, or `0 B`.
#[must_use]
pub fn transfer_text(counter: &str) -> String {
    counter
        .parse()
        .map_or_else(|_| nonempty_or(counter, "0 B").to_string(), format_bytes)
}

/// Returns the current local time formatted as HH:MM:SS.
///
/// Uses libc `localtime_r` for zero-overhead local time formatting
/// (called every tick, so avoiding a subprocess matters).
#[must_use]
pub fn format_local_time() -> String {
    format_system_time_local(std::time::SystemTime::now())
}

/// Converts any `SystemTime` into a local `HH:MM:SS` string.
///
/// Used for both "right now" timestamps (via `format_local_time()`) and for
/// formatting historical log entries in the TUI.
#[must_use]
pub fn format_system_time_local(time: std::time::SystemTime) -> String {
    format_system_time_inner(time).unwrap_or_else(|| "00:00:00".to_string())
}

#[allow(unsafe_code)]
fn format_system_time_inner(time: std::time::SystemTime) -> Option<String> {
    let secs = time
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .ok()?
        .as_secs();

    // SAFETY: localtime_r writes into our stack-allocated `tm` and is
    // thread-safe (unlike localtime). We pass a valid pointer to both args.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // The type comes from localtime_r, so the (deprecated on musl) libc::time_t alias is never named.
    let time_t = secs.try_into().ok()?;
    let result =
        unsafe { libc::localtime_r(std::ptr::from_ref(&time_t), std::ptr::from_mut(&mut tm)) };
    if result.is_null() {
        return None;
    }

    Some(format!(
        "{:02}:{:02}:{:02}",
        tm.tm_hour, tm.tm_min, tm.tm_sec
    ))
}

/// How long ago `time` was, as a bare compact age (`5s`, `2m`, `3h`, `4d`, `2M`, `3Y`); a
/// future time is `0s`. Callers say whether it is "ago" or "for".
#[must_use]
pub fn format_relative_time(time: std::time::SystemTime) -> String {
    let now = std::time::SystemTime::now();
    match now.duration_since(time) {
        Ok(duration) => {
            let secs = duration.as_secs();
            if secs < 60 {
                format!("{secs}s")
            } else if secs < 3600 {
                format!("{}m", secs / 60)
            } else if secs < 86400 {
                format!("{}h", secs / 3600)
            } else if secs < 2_592_000 {
                // 30 days
                format!("{}d", secs / 86400)
            } else if secs < 31_536_000 {
                // 365 days
                format!("{}M", secs / 2_592_000)
            } else {
                format!("{}Y", secs / 31_536_000)
            }
        }
        Err(_) => "0s".to_string(),
    }
}

/// Window a long text field around its cursor so the cursor stays visible:
/// the text before it, the cursor cell, and the text after it.
pub(crate) fn text_window(path: &str, cursor: usize, max_width: usize) -> (String, String, String) {
    let characters = path.chars().collect::<Vec<_>>();
    let cursor = cursor.min(characters.len());
    let cursor_character = characters
        .get(cursor)
        .copied()
        .map_or('█', display_character);
    let cursor_text = cursor_character.to_string();
    let remaining = max_width.saturating_sub(cursor_text.width());
    let after_start = cursor + usize::from(cursor < characters.len());
    let width_of = |part: &[char]| part.iter().map(|c| c.width().unwrap_or(1)).sum::<usize>();
    // Each side gets half, and whatever the other side does not need.
    let left_budget = width_of(&characters[..cursor])
        .min(remaining.div_ceil(2))
        .max(remaining.saturating_sub(width_of(&characters[after_start..])))
        .min(remaining);
    let right_budget = remaining - left_budget;
    (
        truncate_start_to_width(
            &characters[..cursor].iter().collect::<String>(),
            left_budget,
        ),
        cursor_text,
        truncate_to_width(
            &characters[after_start..].iter().collect::<String>(),
            right_budget,
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{backend::TestBackend, Terminal};
    use std::time::{Duration, SystemTime};
    use unicode_width::UnicodeWidthStr;

    #[test]
    fn key_event_reads_one_key_hints_only() {
        assert_eq!(key_event("c"), Some(KeyCode::Char('c').into()));
        assert_eq!(key_event("Del"), Some(KeyCode::Delete.into()));
        assert_eq!(
            key_event("^R"),
            Some(KeyEvent::new(KeyCode::Char('r'), KeyModifiers::CONTROL))
        );
        assert_eq!(key_event("j/k"), None);
        assert_eq!(key_event("↑/↓"), None);
    }

    #[test]
    fn centered_rect_fixed_centers_within_area() {
        let area = Rect::new(0, 0, 100, 50);
        let r = centered_rect_fixed(20, 10, area);
        assert_eq!(r.width, 20);
        assert_eq!(r.height, 10);
        assert_eq!(r.x, 40); // (100 - 20) / 2
        assert_eq!(r.y, 20); // (50 - 10) / 2
    }

    #[test]
    fn centered_rect_fixed_clamps_to_area() {
        let area = Rect::new(0, 0, 10, 10);
        let r = centered_rect_fixed(30, 30, area);
        assert!(r.width <= area.width);
        assert!(r.height <= area.height);
    }

    #[test]
    fn centered_rect_percentage_scales() {
        let area = Rect::new(0, 0, 100, 100);
        let r = centered_rect(50, 50, area);
        assert_eq!(r.width, 50);
        assert_eq!(r.height, 50);
    }

    #[test]
    fn fit_line_cuts_the_span_at_the_edge_and_drops_the_rest() {
        let line = Line::from(vec![
            Span::raw("Stats   : "),
            Span::raw("PID 12345 | Drops "),
            Span::raw("0"),
        ]);
        let fitted = fit_line(line, 22);
        assert_eq!(fitted.width(), 22);
        assert_eq!(fitted.to_string(), "Stats   : PID 12345 |…");
        let exact = fit_line(Line::from(vec![Span::raw("abcd"), Span::raw("ef")]), 4);
        assert_eq!(exact.to_string(), "abc…");
    }

    #[test]
    fn truncate_start_keeps_the_end() {
        assert_eq!(truncate_start_to_width("/a/b/wg.conf", 9), "…/wg.conf");
        assert_eq!(truncate_start_to_width("wg.conf", 8), "wg.conf");
    }

    #[test]
    fn wraps_on_words_and_splits_only_overlong_ones() {
        assert_eq!(
            wrap_to_width("Connect to a profile to protect", 12),
            ["Connect to a", "profile to", "protect"]
        );
        assert_eq!(wrap_to_width("abcdefgh ij", 4), ["abcd", "efgh", "ij"]);
    }

    #[test]
    fn a_transfer_counter_shows_its_unit() {
        assert_eq!(transfer_text("2180"), "2.2 KB");
        assert_eq!(transfer_text("92"), "92 B");
        assert_eq!(transfer_text(""), "0 B");
        assert_eq!(transfer_text("12.0 MiB"), "12.0 MiB", "already formatted");
    }

    #[test]
    fn truncates_wide_text_to_terminal_column_budget() {
        let truncated = truncate_to_width("office-世界-network", 12);
        assert!(truncated.width() <= 12);
        assert!(truncated.ends_with("…"));
    }

    #[test]
    fn a_narrow_cell_keeps_a_prefix_of_the_name() {
        assert_eq!(truncate_to_width("wg08", 3), "wg…");
        assert_eq!(truncate_to_width("wg08", 1), "…");
        assert_eq!(truncate_to_width("wg08", 0), "");
    }

    #[test]
    fn truncation_sanitizes_terminal_controls_even_when_text_fits() {
        assert_eq!(
            truncate_to_width("profile\u{1b}[31m\n", 32),
            "profile�[31m�"
        );
    }

    #[test]
    fn sanitized_controls_consume_terminal_width_when_truncated() {
        let truncated = truncate_to_width("\u{1b}abcdef", 5);
        assert_eq!(truncated, "�abc…");
        assert_eq!(truncated.width(), 5);
    }

    #[test]
    fn clear_area_paints_each_fixed_palette_and_leaves_terminal_adaptive() {
        for choice in [
            crate::ui::theme::ThemeChoice::Synthwave,
            crate::ui::theme::ThemeChoice::Terminal,
            crate::ui::theme::ThemeChoice::CatppuccinMocha,
            crate::ui::theme::ThemeChoice::Dracula,
            crate::ui::theme::ThemeChoice::Nord,
            crate::ui::theme::ThemeChoice::GruvboxDark,
            crate::ui::theme::ThemeChoice::TokyoNight,
        ] {
            let mut terminal = Terminal::new(TestBackend::new(2, 1)).unwrap();
            crate::ui::theme::with_choice(choice, || {
                terminal
                    .draw(|frame| clear_area(frame, frame.area()))
                    .unwrap();
            });
            let cell = &terminal.backend().buffer()[(0, 0)];
            assert_eq!(cell.bg, choice.palette().panel_bg, "{choice:?}");
            assert_eq!(cell.fg, choice.palette().text_primary, "{choice:?}");
        }
    }

    #[test]
    fn test_format_bytes_speed_bytes() {
        assert_eq!(format_bytes_speed(0), "0 B/s");
        assert_eq!(format_bytes_speed(2_500_000_000), "2.5 GB/s");
        assert_eq!(format_bytes_speed(500), "500 B/s");
        assert_eq!(format_bytes_speed(999), "999 B/s");
    }

    #[test]
    fn test_format_bytes_speed_kilobytes() {
        assert_eq!(format_bytes_speed(1_000), "1.0 KB/s");
        assert_eq!(format_bytes_speed(1_500), "1.5 KB/s");
        assert_eq!(format_bytes_speed(999_999), "1000.0 KB/s");
    }

    #[test]
    fn test_format_bytes_speed_megabytes() {
        assert_eq!(format_bytes_speed(1_000_000), "1.0 MB/s");
        assert_eq!(format_bytes_speed(1_500_000), "1.5 MB/s");
        assert_eq!(format_bytes_speed(100_000_000), "100.0 MB/s");
    }

    #[test]
    fn test_format_relative_time() {
        let now = SystemTime::now();

        // Seconds
        let just_now = now - Duration::from_secs(5);
        assert_eq!(format_relative_time(just_now), "5s");

        // Minutes
        let five_mins = now - Duration::from_secs(300);
        assert_eq!(format_relative_time(five_mins), "5m");

        // Hours
        let two_hours = now - Duration::from_secs(7200);
        assert_eq!(format_relative_time(two_hours), "2h");

        // Days
        let three_days = now - Duration::from_secs(86400 * 3);
        assert_eq!(format_relative_time(three_days), "3d");

        // Months
        let two_months = now - Duration::from_secs(2_592_000 * 2);
        assert_eq!(format_relative_time(two_months), "2M");

        // Years
        let three_years = now - Duration::from_secs(31_536_000 * 3);
        assert_eq!(format_relative_time(three_years), "3Y");

        // Future or now
        let future = now + Duration::from_secs(10);
        assert_eq!(format_relative_time(future), "0s");
    }
}
