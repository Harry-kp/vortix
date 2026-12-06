//! UI overlay modules

pub mod action_menu {
    //! Action Menu overlay for context-sensitive actions.
    //!
    //! Provides a lazydocker-style popup menu triggered by 'x'.

    use crate::message::ActionMenuItem;
    use crate::ui::helpers::centered_rect_fixed;
    use crate::ui::theme;
    use ratatui::{
        style::{Modifier, Style},
        text::{Line, Span},
        widgets::{Block, Borders, List, ListItem, ListState},
        Frame,
    };

    /// Render the action menu overlay
    pub fn render(
        frame: &mut Frame,
        items: &[ActionMenuItem],
        list_state: &mut ListState,
        title: &str,
    ) {
        // Calculate menu dimensions based on content
        let max_label_len = items.iter().map(|i| i.label.len()).max().unwrap_or(20);
        let max_key_len = items.iter().map(|i| i.key.len()).max().unwrap_or(1).max(3);
        // borders, "▶ ", " key ", " ", label, " "; both capped well inside u16
        let menu_width = u16::try_from((max_key_len + max_label_len + 8).min(60)).unwrap_or(60);
        let menu_height = u16::try_from((items.len().max(1) + 2).min(18)).unwrap_or(18);

        let area = centered_rect_fixed(menu_width, menu_height, frame.area());

        // Clear background
        crate::ui::helpers::clear_area(frame, area);

        // Build the block
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme::current().border_focused))
            .title(format!(" {title} "));

        let inner = block.inner(area);
        frame.render_widget(block, area);

        // Build list items
        let list_items: Vec<ListItem> = if items.is_empty() {
            vec![ListItem::new(Line::from(vec![Span::styled(
                " No actions available ",
                Style::default().fg(theme::current().inactive),
            )]))]
        } else {
            items
                .iter()
                .map(|item| {
                    let line = Line::from(vec![
                        Span::styled(
                            format!(" {:<3} ", item.key),
                            Style::default()
                                .fg(theme::current().accent_primary)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::raw(" "),
                        Span::styled(
                            item.label,
                            Style::default().fg(theme::current().text_primary),
                        ),
                    ]);
                    ListItem::new(line)
                })
                .collect()
        };

        let list = List::new(list_items);

        if items.is_empty() {
            frame.render_widget(list, inner);
        } else {
            let list = list
                .highlight_style(
                    Style::default()
                        .bg(theme::current().row_selected_bg)
                        .fg(theme::current().row_selected_fg)
                        .add_modifier(Modifier::BOLD),
                )
                .highlight_symbol("▶ ");
            frame.render_stateful_widget(list, inner, list_state);
        }
    }
}
pub mod auth {
    use crate::app::AuthField;
    use crate::{constants, ui::theme};
    use ratatui::{
        layout::{Alignment, Constraint, Layout},
        style::{Modifier, Style},
        text::{Line, Span},
        widgets::{Block, Borders, Paragraph},
        Frame,
    };

    /// Auth-overlay layout.
    ///
    /// Form-style rendering: each row has a focus marker, a fixed-width label
    /// column, and an aligned value column so the eye scans down a single
    /// column instead of zig-zagging across stacked label/input pairs. The
    /// focus indicator (▸) is the only per-row marker that moves; the cursor
    /// block sits inline with the value. Static-challenge profiles add a
    /// third row whose label comes from the .ovpn directive verbatim.
    ///
    /// ```text
    /// ┌─ Authenticate ───────────────────────────────────┐
    /// │                                                  │
    /// │   ovpn-totp · OpenVPN                            │
    /// │                                                  │
    /// │   ▸ Username        vortix▌                      │
    /// │     Password        ●●●●●●●●●●●                  │
    /// │     Enter TOTP      ●●●●●●                       │
    /// │                                                  │
    /// │     [x] Save credentials for future sessions     │
    /// └──────────────────────────────────────────────────┘
    /// ```
    // ── Label column width: keep alignment stable across all rows. ──
    //
    // 11 chars accommodates "Password" (8), "Username" (8), and most
    // common static-challenge prompts ("Enter TOTP", "TOTP code",
    // "PIN code", "Verification"). Longer prompts truncate at the
    // column boundary so the value column stays aligned with the
    // shorter rows -- the full prompt remains visible in the .ovpn
    // file and the user already saw it when configuring the profile.
    const LABEL_WIDTH: usize = 11;

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn render(
        frame: &mut Frame,
        profile_name: &str,
        username: &str,
        username_cursor: usize,
        password: &str,
        password_cursor: usize,
        otp: &str,
        otp_cursor: usize,
        focused_field: &AuthField,
        save_credentials: bool,
        connect_after: bool,
        static_challenge_prompt: Option<&str>,
        reveal_secrets: bool,
    ) {
        let has_otp_field = static_challenge_prompt.is_some();
        let area = frame.area();

        // Vertical: center the popup with ~50% of screen height. Horizontal:
        // fixed ~58 cells wide, centered. The fixed width keeps the label-
        // value column alignment stable at any terminal width >= 60 cols.
        let popup_height: u16 = if has_otp_field { 14 } else { 12 };
        let popup_width: u16 = 60.min(area.width.saturating_sub(4));

        let popup_layout = Layout::vertical([
            Constraint::Length(area.height.saturating_sub(popup_height) / 2),
            Constraint::Length(popup_height),
            Constraint::Min(1),
        ])
        .split(area);

        let popup_area = Layout::horizontal([
            Constraint::Length(area.width.saturating_sub(popup_width) / 2),
            Constraint::Length(popup_width),
            Constraint::Min(1),
        ])
        .split(popup_layout[1])[1];

        crate::ui::helpers::clear_area(frame, popup_area);

        let (title, footer) = if connect_after {
            (constants::TITLE_AUTH_PROMPT, constants::TITLE_AUTH_FOOTER)
        } else {
            (
                constants::TITLE_AUTH_MANAGE,
                constants::TITLE_AUTH_MANAGE_FOOTER,
            )
        };

        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme::current().accent_primary))
            .title(title)
            .title_bottom(crate::ui::helpers::dialog_hints(footer, popup_area.width));

        let inner = block.inner(popup_area);
        frame.render_widget(block, popup_area);

        // ── Per-row builder ──────────────────────────────────────────────
        //
        // Row format: `  <focus-marker> <label, fixed-width> <value-with-cursor>`
        //   - focus marker: '▸' on the focused row, ' ' otherwise
        //   - label: left-justified in LABEL_WIDTH cells
        //   - value: masked password / OTP renders as filled-circle dots;
        //     cursor block sits inline; non-focused rows show muted text
        //     without a blinking cursor
        let row =
            |label: &str, value: &str, cursor: usize, mask: bool, focused: bool| -> Line<'static> {
                let display_text: String = if mask {
                    "\u{25CF}".repeat(value.chars().count())
                } else {
                    value.to_string()
                };

                let marker = if focused { "\u{25B8}" } else { " " }; // ▸

                let label_style = if focused {
                    Style::default()
                        .fg(theme::current().accent_primary)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(theme::current().text_secondary)
                };

                // Truncate over-long labels to keep the value column aligned;
                // pad shorter labels with spaces. Both arms always produce
                // exactly LABEL_WIDTH visible chars.
                let label_text: String = {
                    let count = label.chars().count();
                    if count > LABEL_WIDTH {
                        label.chars().take(LABEL_WIDTH).collect()
                    } else {
                        let mut s = label.to_string();
                        s.push_str(&" ".repeat(LABEL_WIDTH - count));
                        s
                    }
                };

                let mut spans: Vec<Span<'static>> = vec![
                    Span::styled(
                        format!("   {marker} "),
                        Style::default().fg(theme::current().accent_primary),
                    ),
                    Span::styled(label_text, label_style),
                    Span::raw("  "),
                ];

                if focused {
                    // Split the displayed value around the cursor position so
                    // the cursor block falls between the right characters when
                    // the user moves left/right inside the field.
                    let before: String = display_text.chars().take(cursor).collect();
                    let cursor_char: String = display_text
                        .chars()
                        .nth(cursor)
                        .map_or_else(|| "\u{2588}".to_string(), |c| c.to_string()); // █
                    let after: String = display_text.chars().skip(cursor + 1).collect();
                    spans.extend(crate::ui::helpers::text_entry_spans(
                        before,
                        cursor_char,
                        after,
                    ));
                } else {
                    // Non-focused rows: show the value muted; empty values
                    // render an em-dash placeholder so the row never looks
                    // visually broken on first paint.
                    let shown = if display_text.is_empty() {
                        "\u{2014}".to_string() // —
                    } else {
                        display_text
                    };
                    spans.push(Span::styled(
                        shown,
                        Style::default().fg(theme::current().inactive),
                    ));
                }
                Line::from(spans)
            };

        // ── Build the body ──
        let mut text: Vec<Line> = Vec::with_capacity(if has_otp_field { 12 } else { 10 });

        text.push(Line::from(""));
        let protocol = crate::profile::ProtocolKind::OpenVpn.to_string();
        text.push(Line::from(vec![
            Span::raw("   "),
            Span::styled(
                crate::ui::helpers::truncate_to_width(
                    profile_name,
                    usize::from(inner.width).saturating_sub(3 + 5 + protocol.len()),
                ),
                Style::default()
                    .fg(theme::current().accent_primary)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("  ·  ", Style::default().fg(theme::current().inactive)),
            Span::styled(
                protocol,
                Style::default().fg(theme::current().text_secondary),
            ),
        ]));
        text.push(Line::from(""));

        text.push(row(
            "Username",
            username,
            username_cursor,
            false,
            *focused_field == AuthField::Username,
        ));
        text.push(row(
            "Password",
            password,
            password_cursor,
            !reveal_secrets,
            *focused_field == AuthField::Password,
        ));
        if let Some(prompt) = static_challenge_prompt {
            text.push(row(
                prompt,
                otp,
                otp_cursor,
                !reveal_secrets,
                *focused_field == AuthField::Otp,
            ));
        }
        text.push(Line::from(""));

        // ── Checkbox row ──────────────────────────────────────────────────
        let checkbox_focused = *focused_field == AuthField::SaveCheckbox;
        let checkbox_icon = if save_credentials {
            "\u{2611}" // ☑
        } else {
            "\u{2610}" // ☐
        };
        let (marker, marker_style) = if checkbox_focused {
            (
                "\u{25B8}",
                Style::default().fg(theme::current().accent_primary),
            )
        } else {
            (" ", Style::default().fg(theme::current().accent_primary))
        };
        let checkbox_style = if checkbox_focused {
            Style::default()
                .fg(theme::current().accent_primary)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme::current().text_secondary)
        };
        text.push(Line::from(vec![
            Span::styled(format!("   {marker} "), marker_style),
            Span::styled(format!("{checkbox_icon}  "), checkbox_style),
            Span::styled("Save credentials for future sessions", checkbox_style),
        ]));

        frame.render_widget(Paragraph::new(text).alignment(Alignment::Left), inner);
    }
}
pub mod whats_new {
    //! What changed since the version that last ran here.

    use crate::ui::helpers::centered_rect;
    use crate::ui::theme;
    use crate::whats_new::{command_text, releases_since, steps, upgrade_url, CHANGELOG_URL};
    use ratatui::{
        style::{Modifier, Style},
        text::{Line, Span},
        widgets::{Block, Borders, Paragraph, Wrap},
        Frame,
    };

    #[must_use]
    pub fn lines(from: &str, current: &str) -> Vec<Line<'static>> {
        let t = theme::current();
        let releases = releases_since(from, current);
        let bold = |color| Style::default().fg(color).add_modifier(Modifier::BOLD);
        let mut out = vec![Line::from(format!("Upgraded from {from}.")), Line::from("")];
        let steps = steps(&releases);
        if !steps.is_empty() {
            out.push(Line::from(Span::styled("Action needed", bold(t.warning))));
            for (n, step) in steps.iter().enumerate() {
                out.push(Line::from(Span::styled(
                    format!("{}. {}", n + 1, step.title),
                    bold(t.text_primary),
                )));
                out.push(Line::from(Span::styled(
                    format!("   Why: {}", step.why),
                    Style::default().fg(t.text_secondary),
                )));
                for cmd in step.commands {
                    out.push(Line::from(Span::styled(
                        format!("   $ {}", command_text(cmd)),
                        Style::default().fg(t.accent_primary),
                    )));
                }
            }
            out.push(Line::from(vec![
                Span::styled("Details: ", Style::default().fg(t.text_secondary)),
                Span::styled(upgrade_url(), crate::ui::helpers::link_style()),
            ]));
            out.push(Line::from(""));
        }
        out.push(Line::from(Span::styled(
            "What's new",
            bold(t.accent_primary),
        )));
        for release in &releases {
            for highlight in release.highlights {
                out.push(Line::from(format!("• {highlight}")));
            }
        }
        out.push(Line::from(""));
        out.push(Line::from(vec![
            Span::styled("Full changelog: ", Style::default().fg(t.text_secondary)),
            Span::styled(CHANGELOG_URL, crate::ui::helpers::link_style()),
        ]));
        out
    }

    /// How far the notes scroll on a `width`×`height` terminal: the last line at the bottom.
    #[must_use]
    pub fn max_scroll(from: &str, (width, height): (u16, u16)) -> u16 {
        let area = centered_rect(85, 85, ratatui::layout::Rect::new(0, 0, width, height));
        let rows = Paragraph::new(lines(from, crate::constants::APP_VERSION))
            .wrap(Wrap { trim: false })
            .line_count(area.width.saturating_sub(2));
        u16::try_from(rows)
            .unwrap_or(u16::MAX)
            .saturating_sub(area.height.saturating_sub(2))
    }

    pub fn render(frame: &mut Frame, from: &str, scroll: u16) {
        let area = centered_rect(85, 85, frame.area());
        crate::ui::helpers::clear_area(frame, area);
        let version = crate::constants::APP_VERSION;
        // Steps that must not be dismissed by habit: red, and only `y` closes.
        let (border, title, keys) = if crate::whats_new::needs_action(from, version) {
            (
                theme::current().error,
                format!(" Action needed: Vortix {version} "),
                " [y] I've done these steps  [↑/↓] Scroll ",
            )
        } else {
            (
                theme::current().border_focused,
                format!(" What's new in Vortix {version} "),
                " [Enter/Esc] Close  [↑/↓] Scroll ",
            )
        };
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(border).add_modifier(Modifier::BOLD))
            .title(Span::styled(
                title,
                Style::default().fg(border).add_modifier(Modifier::BOLD),
            ))
            .title_bottom(crate::ui::helpers::dialog_hints(keys, area.width));
        frame.render_widget(
            Paragraph::new(lines(from, crate::constants::APP_VERSION))
                .block(block)
                .wrap(Wrap { trim: false })
                .scroll((scroll, 0)),
            area,
        );
    }
}

#[cfg(test)]
mod whats_new_tests {
    use ratatui::{backend::TestBackend, widgets::Paragraph, widgets::Wrap, Terminal};

    #[test]
    fn the_upgrade_popup_leads_with_the_steps_and_fits_80_columns() {
        let lines = super::whats_new::lines("0.4.3", "0.5.0");
        let text: Vec<String> = lines.iter().map(ToString::to_string).collect();
        assert_eq!(text[0], "Upgraded from 0.4.3.");
        assert_eq!(text[2], "Action needed");
        assert!(text.iter().any(|l| l.starts_with("   Why: ")));
        assert!(text.iter().any(|l| l == "What's new"));
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        terminal
            .draw(|frame| {
                frame.render_widget(
                    Paragraph::new(lines).wrap(Wrap { trim: false }),
                    frame.area(),
                );
            })
            .unwrap();
        assert!(super::whats_new::lines("0.5.0", "0.5.0")
            .iter()
            .all(|l| l.to_string() != "Action needed"));
    }
}

pub mod action {
    use crate::ui::{helpers, theme};
    use ratatui::{style::Style, text::Line, Frame};

    const WIDTH: u16 = 64;

    /// The link in what a connect waits for: the one `c` copies.
    #[must_use]
    pub fn link(text: &str) -> Option<&str> {
        text.split_whitespace()
            .find(|word| word.starts_with("https://"))
    }

    /// What a connect waits for the user to do, in the standard dialog. A
    /// long link shows on one shortened line; `c` copies all of it.
    pub fn render(frame: &mut Frame, text: &str) {
        use super::confirm_dialog::{self, ConfirmDialogConfig};
        let inner = confirm_dialog::text_width(frame.area().width, WIDTH);
        let style = Style::default().fg(theme::current().text_primary);
        let mut body = vec![Line::from("")];
        for paragraph in text.lines() {
            match paragraph.split_once("https://") {
                Some((before, after)) => {
                    let (rest, tail) = after.split_once(' ').unwrap_or((after, ""));
                    body.extend(helpers::wrapped_lines(before.trim(), inner, 0, style));
                    body.push(Line::styled(
                        helpers::truncate_to_width(&format!("https://{rest}"), inner),
                        helpers::link_style(),
                    ));
                    body.extend(helpers::wrapped_lines(tail.trim(), inner, 0, style));
                }
                None if paragraph.is_empty() => body.push(Line::from("")),
                None => body.extend(helpers::wrapped_lines(paragraph, inner, 0, style)),
            }
        }
        body.push(Line::from(""));
        body.extend(helpers::wrapped_lines(
            "Hiding this does not stop the connect; it keeps waiting.",
            inner,
            0,
            Style::default().fg(theme::current().text_secondary),
        ));
        let height = u16::try_from(body.len() + 4).unwrap_or(u16::MAX);
        confirm_dialog::render(
            frame,
            ConfirmDialogConfig {
                title: " Waiting for you ",
                body,
                border_color: theme::current().warning,
                // Enter hides, so Hide is the highlighted choice.
                confirm_selected: false,
                choices: [("C", "Copy link"), ("Esc", "Hide")],
                width: WIDTH,
                height,
            },
        );
    }
}

pub mod config_viewer {
    //! Config file viewer overlay

    use crate::app::App;
    use crate::ui::helpers::centered_rect;
    use crate::ui::theme;
    use ratatui::{
        layout::{Constraint, Layout, Rect},
        style::{Modifier, Style},
        text::{Line, Span},
        widgets::{Block, Borders, Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState},
        Frame,
    };
    use std::path::PathBuf;

    /// Render config file viewer overlay
    pub fn render(frame: &mut Frame, app: &App) {
        let area = centered_rect(85, 85, frame.area());

        // Clear the background
        crate::ui::helpers::clear_area(frame, area);

        // Read directly from the cached view; if the user opened the viewer
        // with no profile selected (or read failed in OpenConfig and stashed
        // an error string), the cache holds the right body to display.
        let (profile_name, config_path): (String, PathBuf) =
            if let Some(idx) = app.profile_list_state.selected() {
                if let Some(profile) = app.runtime.profiles.get(idx) {
                    (profile.name.clone(), profile.config_path.clone())
                } else {
                    (String::new(), PathBuf::new())
                }
            } else {
                (String::new(), PathBuf::new())
            };

        let title = if profile_name.is_empty() {
            " Config Viewer ".to_string()
        } else {
            let max_name = (area.width as usize).saturating_sub(14); // " " + " - Config " + borders
            let short = crate::ui::helpers::truncate_to_width(&profile_name, max_name);
            format!(" {short} - Config ")
        };

        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme::current().border_focused))
            .title(title)
            .title_bottom(crate::ui::helpers::dialog_hints(
                " [Esc] Close  [↑/↓] Scroll ",
                area.width,
            ));

        let inner = block.inner(area);
        frame.render_widget(block, area);

        // Show the file path at the top
        let path_style = Style::default().fg(theme::current().key_hint_desc);

        // Lines + count come straight from the cache built in `OpenConfig`.
        // No file re-read, no per-line re-highlighting per frame.
        let (lines, total_lines): (Vec<Line<'static>>, usize) = match app.cached_config.as_ref() {
            Some(cached) => (
                cached.highlighted_lines.clone(),
                cached.highlighted_lines.len(),
            ),
            None => (vec![highlight_config_line("No config loaded")], 1),
        };
        let paragraph = Paragraph::new(lines)
            .style(Style::default().fg(theme::current().text_primary))
            .scroll((app.config_scroll, 0));

        // Add path hint at bottom
        let content_area = Layout::vertical([
            Constraint::Length(1), // Path
            Constraint::Min(1),    // Content
        ])
        .split(inner);

        // Render path with scroll indicator
        let path_display = config_path.display().to_string();
        let scroll_info = format!(" (line {}/{})", app.config_scroll + 1, total_lines.max(1));
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled("Path: ", path_style),
                Span::styled(
                    path_display,
                    Style::default().fg(theme::current().text_secondary),
                ),
                Span::styled(
                    scroll_info,
                    Style::default().fg(theme::current().key_hint_desc),
                ),
            ])),
            content_area[0],
        );

        // Render content
        frame.render_widget(paragraph, content_area[1]);

        // Scrollbar Logic
        let scrollbar = Scrollbar::default()
            .orientation(ScrollbarOrientation::VerticalRight)
            .begin_symbol(Some("↑"))
            .end_symbol(Some("↓"))
            .style(Style::default().fg(theme::current().nord_polar_night_4))
            .thumb_style(Style::default().fg(theme::current().accent_primary));

        let mut scrollbar_state =
            ScrollbarState::new(total_lines.saturating_sub(content_area[1].height as usize))
                .position(app.config_scroll as usize);

        // Scrollbar on the right border
        let scroll_area = Rect {
            x: area.right().saturating_sub(1),
            y: content_area[1].y,
            width: 1,
            height: content_area[1].height,
        };

        frame.render_stateful_widget(scrollbar, scroll_area, &mut scrollbar_state);
    }

    /// Inline profile blocks whose body is a secret.
    const SECRET_BLOCKS: [&str; 7] = [
        "key",
        "tls-auth",
        "tls-crypt",
        "tls-crypt-v2",
        "secret",
        "pkcs12",
        "auth-user-pass",
    ];

    /// Highlight a whole config, replacing the body of each secret block with one masked line.
    pub(crate) fn highlight_config(content: &str) -> Vec<Line<'static>> {
        let mut lines = Vec::new();
        let mut secret: Option<&str> = None;
        for line in content.lines() {
            let tag = line
                .trim()
                .strip_prefix('<')
                .and_then(|t| t.strip_suffix('>'));
            match (secret, tag) {
                (Some(open), Some(tag)) if tag.strip_prefix('/') == Some(open) => secret = None,
                (Some(_), _) => continue,
                (None, Some(tag)) if SECRET_BLOCKS.contains(&tag) => {
                    secret = Some(tag);
                    lines.push(highlight_config_line(line));
                    lines.push(Line::from(Span::styled(
                        "•••••••••••• (masked)",
                        Style::default().fg(theme::current().inactive),
                    )));
                    continue;
                }
                (None, _) => {}
            }
            lines.push(highlight_config_line(line));
        }
        lines
    }

    /// Apply syntax highlighting to config lines.
    ///
    /// Exposed `pub(crate)` so the App's open-config handler can build a
    /// pre-highlighted cache of the entire file once, and the renderer just
    /// clones the cached Vec each frame instead of re-running this function
    /// (and its sub-allocations) for every visible line on every keystroke.
    pub(crate) fn highlight_config_line(line: &str) -> Line<'static> {
        let line = line.to_string();
        let trimmed = line.trim();

        // Comments
        if trimmed.starts_with('#') || trimmed.starts_with(';') {
            return Line::from(Span::styled(
                line,
                Style::default().fg(theme::current().inactive),
            ));
        }

        // Section headers [Interface], [Peer], etc.
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            return Line::from(Span::styled(
                line,
                Style::default()
                    .fg(theme::current().accent_secondary)
                    .add_modifier(Modifier::BOLD),
            ));
        }

        // Key = Value pairs
        if let Some(eq_pos) = line.find('=') {
            let (key, rest) = line.split_at(eq_pos);
            let value = &rest[1..]; // Skip the '='

            // Mask sensitive values
            let masked_value = mask_sensitive_value(key.trim(), value.trim());

            return Line::from(vec![
                Span::styled(
                    key.trim_end().to_string(),
                    Style::default().fg(theme::current().accent_primary),
                ),
                Span::styled(" = ", Style::default().fg(theme::current().separator)),
                Span::styled(
                    masked_value,
                    Style::default().fg(theme::current().text_primary),
                ),
            ]);
        }

        // OpenVPN directives (single words or with args)
        if !trimmed.is_empty() {
            let parts: Vec<&str> = trimmed.splitn(2, ' ').collect();
            let directive = parts[0];

            // Known OpenVPN directives
            let known_directives = [
                "client",
                "dev",
                "proto",
                "remote",
                "resolv-retry",
                "nobind",
                "persist-key",
                "persist-tun",
                "ca",
                "cert",
                "key",
                "cipher",
                "auth",
                "verb",
                "tls-client",
                "remote-cert-tls",
                "auth-user-pass",
                "comp-lzo",
                "route",
                "redirect-gateway",
                "dhcp-option",
            ];

            if known_directives.contains(&directive.to_lowercase().as_str()) {
                if parts.len() > 1 {
                    return Line::from(vec![
                        Span::styled(
                            directive.to_string(),
                            Style::default().fg(theme::current().accent_primary),
                        ),
                        Span::styled(" ", Style::default()),
                        Span::styled(
                            parts[1].to_string(),
                            Style::default().fg(theme::current().text_primary),
                        ),
                    ]);
                }
                return Line::from(Span::styled(
                    line,
                    Style::default().fg(theme::current().accent_primary),
                ));
            }
        }

        // Default: just return the line
        Line::from(Span::styled(
            line,
            Style::default().fg(theme::current().text_primary),
        ))
    }

    /// Mask sensitive values like private keys
    fn mask_sensitive_value(key: &str, value: &str) -> String {
        let sensitive_keys = [
            "privatekey",
            "presharedkey",
            "password",
            "secret",
            "auth_key",
        ];

        let key_lower = key.to_lowercase();
        if sensitive_keys.iter().any(|k| key_lower.contains(k)) {
            // Show first 4 and last 4 chars, mask the rest
            let chars: Vec<char> = value.chars().collect();
            if chars.len() > 12 {
                let head: String = chars[..4].iter().collect();
                let tail: String = chars[chars.len() - 4..].iter().collect();
                format!("{head}…{tail} (masked)")
            } else {
                "••••••••••••".to_string()
            }
        } else {
            value.to_string()
        }
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn inline_openvpn_secrets_are_masked() {
            let config = "client\n<ca>\nCA-BODY\n</ca>\n<key>\nKEYBODY\n</key>\n<tls-crypt>\nSTATICBODY\n</tls-crypt>\nverb 3";
            let shown: Vec<String> = super::highlight_config(config)
                .iter()
                .map(ToString::to_string)
                .collect();
            let text = shown.join("\n");
            assert!(text.contains("CA-BODY"), "{text}");
            assert!(
                !text.contains("KEYBODY") && !text.contains("STATICBODY"),
                "{text}"
            );
            assert!(
                text.contains("<key>") && text.contains("</tls-crypt>") && text.contains("verb 3"),
                "{text}"
            );
        }

        #[test]
        fn a_mesh_auth_key_is_masked() {
            let shown =
                super::mask_sensitive_value("auth_key", "\"A1B2C3D4-E5F6-7788-99AA-BBCCDDEEFF00\"");
            assert!(
                shown.ends_with("(masked)") && !shown.contains("E5F6"),
                "{shown}"
            );
        }
    }
}
pub mod confirm_dialog {
    //! The one dialog every popup uses: a title, a body and two choices.

    use crate::ui::theme;
    use ratatui::{
        layout::Rect,
        style::{Color, Modifier, Style},
        text::{Line, Span},
        widgets::{Block, Borders, Paragraph},
        Frame,
    };

    /// Everything that varies between confirmation dialogs.
    pub struct ConfirmDialogConfig<'a> {
        pub title: &'a str,
        pub body: Vec<Line<'a>>,
        pub border_color: Color,
        pub confirm_selected: bool,
        /// The two choices as `(key, label)`: the action, then the way out,
        /// e.g. `[("Y", "Delete"), ("N", "Cancel")]`.
        pub choices: [(&'a str, &'a str); 2],
        pub width: u16,
        pub height: u16,
    }

    /// The usual action-or-cancel pair, `[Y] <action>` and `[N] Cancel`.
    #[must_use]
    pub const fn yes_no(action: &str) -> [(&str, &str); 2] {
        [("Y", action), ("N", "Cancel")]
    }

    /// Columns a body line has in a dialog `width` wide on a `frame_width` terminal.
    #[must_use]
    pub fn text_width(frame_width: u16, width: u16) -> usize {
        usize::from(width.min(frame_width.saturating_sub(4)).saturating_sub(4))
    }

    /// Render a centered dialog with its two choices.
    pub fn render(frame: &mut Frame, config: ConfirmDialogConfig) {
        let area = frame.area();
        let width = config.width.min(area.width.saturating_sub(4));
        let height = config.height.min(area.height.saturating_sub(2));
        let overlay = Rect {
            x: (area.width / 2).saturating_sub(width / 2),
            y: (area.height / 2).saturating_sub(height / 2),
            width,
            height,
        };

        crate::ui::helpers::clear_area(frame, overlay);

        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(config.border_color))
            .title(Span::styled(
                config.title,
                Style::default()
                    .fg(config.border_color)
                    .add_modifier(Modifier::BOLD),
            ));

        let inner = block
            .inner(overlay)
            .inner(ratatui::layout::Margin::new(1, 0));
        frame.render_widget(block, overlay);

        let yes_style = if config.confirm_selected {
            Style::default()
                .fg(theme::current().text_dark)
                .bg(config.border_color)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme::current().text_secondary)
        };
        let no_style = if config.confirm_selected {
            Style::default().fg(theme::current().text_secondary)
        } else {
            Style::default()
                .fg(theme::current().text_dark)
                .bg(theme::current().accent_primary)
                .add_modifier(Modifier::BOLD)
        };

        let [(yes_key, yes), (no_key, no)] = config.choices;
        let mark = |selected: bool| if selected { "▸ " } else { "  " };
        let yes_label = format!("{}[{yes_key}] {yes} ", mark(config.confirm_selected));
        let no_label = format!("{}[{no_key}] {no} ", mark(!config.confirm_selected));

        let mut lines = config.body;
        lines.push(Line::from(""));
        lines.push(
            Line::from(vec![
                Span::styled(yes_label, yes_style),
                Span::styled("  ", Style::default()),
                Span::styled(no_label, no_style),
            ])
            .centered(),
        );

        frame.render_widget(Paragraph::new(lines), inner);
    }
}
pub mod help {
    //! Help overlay with four tabs: Keys, Roles, Sigils, Guard.
    //!
    //! `?` opens the overlay on the Keys tab. `Tab` / `Shift+Tab` cycle
    //! through the tabs (browser-style strip rendered at the top with the
    //! active tab highlighted). `j`/`k`/arrows scroll within the active
    //! tab; `Esc` or `?` close.
    //!
    //! Each tab gets a layout appropriate to its content density:
    //!
    //! - **Keys** — compact two-column reference (key + short action).
    //!   Many entries, short on either side.
    //! - **Roles** — card-style with multi-line prose. Few entries, each
    //!   needs ~3-5 lines of plain-English explanation. Same vocabulary
    //!   as `connection_details::role_line`.
    //! - **Sigils** — 3-column grid (glyph in its TUI color │ short label
    //!   │ one-line description). Reads from
    //!   [`crate::ui::sigils::CATALOG`] — the single source of truth that
    //!   the actual renderers also use. Drift between what users see
    //!   on-screen and what the help shows is structurally impossible.
    //! - **Guard** — card-style explainer for the Security Guard panel:
    //!   the three headline states (EXPOSED / PARTIAL / PROTECTED) and
    //!   what each row (IP, DNS, Encryption) actually
    //!   checks. Complements the Sigils tab — sigils explain the glyphs,
    //!   Guard explains the semantics.

    use crate::app::{state, state::HelpTab};
    use crate::ui::sigils::{SigilCategory, CATALOG};
    use crate::ui::theme;
    use ratatui::{
        layout::{Constraint, Direction, Layout, Rect},
        style::{Modifier, Style},
        text::{Line, Span},
        widgets::{Block, Borders, Paragraph, Tabs},
        Frame,
    };

    // ────────────────────────────── Keys tab ───────────────────────────────

    const HELP_TEXT: &[(&str, &[(&str, &str)])] = &[
        (
            "Global",
            &[
                ("1-9", "Connect / disconnect profile N"),
                ("d", "Disconnect focused tunnel / Cancel"),
                ("D", "Sidebar: disconnect all (asks if 2+); else: primary"),
                ("r", "Reconnect"),
                ("i", "Add a VPN (file, folder, link, netbird)"),
                ("K", "Cycle kill switch mode"),
                ("y", "Copy public IPv4 to clipboard"),
                ("Mouse drag", "Select text; release copies it"),
                ("Click link", "Open it in your browser"),
                ("Tab/S-Tab, l/h", "Next / Previous panel"),
                ("F1-F5", "Jump to panel (Prof/Det/Chart/Sec/Log)"),
                ("z", "Zoom focused panel"),
                (
                    "f",
                    "Flip: Details routes & peers, Security why, Throughput apps",
                ),
                ("x", "Action menu"),
                ("b", "Bulk action menu"),
                ("p", "Switch color theme"),
                ("/", "Search profiles"),
                ("?", "Toggle this help"),
                ("q", "Quit"),
            ],
        ),
        (
            "Sidebar (Profiles)",
            &[
                ("j / ↓", "Next profile"),
                ("k / ↑", "Previous profile"),
                ("g / Home", "First profile"),
                ("G / End", "Last profile"),
                ("PgUp/PgDn", "Page up / down"),
                ("c / Enter", "Connect / disconnect focused row"),
                ("R", "Rename profile"),
                ("S", "Choose server (Mullvad)"),
                ("v", "View config"),
                ("s", "Cycle sort order"),
                ("a", "Manage auth (OpenVPN)"),
                ("A", "Clear saved auth"),
                ("Del", "Delete profile"),
            ],
        ),
        (
            "Connection Details",
            &[
                ("c", "Cancel in-flight connect"),
                (
                    "(switch tunnels)",
                    "Use the sidebar (j/k) — Details follows the selected profile",
                ),
            ],
        ),
        (
            "Switch-VPN overlay",
            &[
                (
                    "Y / Enter",
                    "Switch — stop the conflicting tunnel, keep the new one",
                ),
                ("N / Esc", "Cancel"),
            ],
        ),
        (
            "Logs Panel",
            &[
                ("j / ↓", "Scroll down"),
                ("k / ↑", "Scroll up"),
                ("f", "Cycle level filter, then each VPN's own log"),
                ("L", "Clear logs"),
            ],
        ),
        (
            "Config Viewer",
            &[
                ("j / ↓ / k / ↑", "Scroll"),
                ("g / G", "Top / Bottom"),
                ("Esc", "Close"),
            ],
        ),
        (
            "Help overlay",
            &[
                ("Tab", "Next tab (Keys → Roles → Sigils → Guard)"),
                ("Shift+Tab", "Previous tab"),
                ("j / k / ↑ / ↓", "Scroll within tab"),
                ("g / G", "Top / Bottom of tab"),
                ("? / Esc / q", "Close help"),
            ],
        ),
    ];

    // ────────────────────────────── Roles tab ───────────────────────────────

    /// `(label, description_paragraph)` for every Role label that
    /// `connection_details::role_line` can emit. Descriptions wrap inside
    /// the overlay so paragraph length is unlimited.
    const ROLE_GLOSSARY: &[(&str, &str)] = &[
    (
        "Primary (0.0.0.0/0)",
        "Your exit: it owns the default route, so all traffic without a more specific route goes through it. `multi` instead of a CIDR means the profile has more than one route. The newest full tunnel is the primary.",
    ),
    (
        "Split tunnel (10.0.0.0/8)",
        "Carries only the routes its profile declares (WireGuard AllowedIPs, OpenVPN `route` lines); everything else leaves as before. Example: a work VPN for internal hosts while browsing stays on your normal connection.",
    ),
    (
        "Split tunnel (…, yielded)",
        "A full tunnel whose default route a newer full tunnel took. You see it briefly during a switch, before Vortix stops the tunnel being replaced.",
    ),
    (
        "Reconnecting via …",
        "The tunnel dropped unexpectedly and Vortix is waiting for the next reconnect attempt. `via` names the role it had before the drop.",
    ),
    (
        "Stopped via …",
        "The tunnel dropped and Vortix stopped retrying: attempts ran out, or auto-reconnect is off. Press r to reconnect.",
    ),
];

    const ROLE_GLOSSARY_FOOTER: &str = "More in docs/usage.md (Connection Details) on GitHub.";

    // ────────────────────────────── Guard tab ───────────────────────────────

    /// Plain-English explainer for the Security Guard panel. Each entry is
    /// `(label, description_paragraph)` matching the same card-style
    /// layout as the Roles tab. Two clusters:
    ///   1. The three headline states (EXPOSED / PARTIAL / PROTECTED).
    ///   2. Each row the panel renders (IP, DNS, etc.) and
    ///      what makes that row light up vs stay quiet.
    const GUARD_GLOSSARY: &[(&str, &str)] = &[
    (
        "EXPOSED",
        "No tunnel is up. All internet traffic flows via your normal ISP — websites see your real IPv4 (and IPv6 if you have it). If you intended a VPN, this is the alarm state: connect a profile or check why your tunnel dropped.",
    ),
    (
        "PARTIAL",
        "At least one tunnel is Connected, but none owns the default route (split-only topology), OR a primary IS up but a defense row is degraded (kill switch off, a broken cipher, DNS policy not verified, or an app's connections going around the tunnel). Declared subnets tunnel correctly; general internet traffic posture depends on which signal demoted the panel.",
    ),
    (
        "PROTECTED",
        "A tunnel owns your kernel default route, the cipher is not broken, the kill switch is engaged, and the current DNS policy has been applied and read back. New outbound connections flow through the tunnel. This is the goal state for a full-tunnel VPN.",
    ),
    (
        "Identity → Real IPv4 / Real IPv6",
        "Your cached pre-VPN public addresses — what your ISP would expose you as if no tunnel were up. Always informational (no safety verdict on these rows): they're what you'd revert to if the VPN dropped. When your host has no IPv6 connectivity the row collapses to a single `Real IP` line; with v6 present, `Real IPv4` and `Real IPv6` render as separate rows. `Real IPv6` reads `checking…` until Vortix can prove the v6 probe escaped any active tunnel (either a fully-disconnected sample or a tunnel whose AllowedIPs lack `::/0`).",
    ),
    (
        "Identity → Exit IPv4 / Exit IPv6",
        "The public addresses the rest of the internet sees you as right now. With a working full-tunnel VPN these are the tunnel's exit addresses and the rows read ✓. When `Exit IPv4` matches `Real IPv4` the row goes ✗ with 'real IPv4 exposed' — IPv4 masking has failed. The `Exit IPv6` row carries the same per-family verdict: ✓ when it differs from `Real IPv6`, ✗ with 'v6 exposed — matches real IPv6' when they match.",
    ),
    (
        "Identity → Location",
        "Geo lookup of the IPv4 exit (city + country). Sanity check: connect a German VPN, this should say DE. If it still says your home country, the tunnel didn't take over the default route.",
    ),
    (
        "Identity → DNS",
        "The active primary VPN's intended system resolver, including DNS learned from an OpenVPN server. ✓ means Vortix read back that exact resolver policy and the kernel routes every resolver through the owning VPN interface. ⚠ means the VPN supplied no system resolver or either proof is unavailable. This covers system DNS, not application-owned encrypted DNS such as browser DoH. A recursive server's public egress address is not compared with the configured server because forwarding and anycast make that comparison unreliable.",
    ),
    (
        "Defense → Killswitch",
        "Current kill switch mode and runtime state. Modes: {off} (no firewall), {block_on_drop} (firewall armed but quiet while VPN is up; engages default-DROP egress the moment VPN drops and while it reconnects — also reads 'VPN dropped' with 'press r to reconnect' sub-line meanwhile), {vpn_only} (firewall always engaged with per-tunnel ACCEPT rules — blocks whenever no VPN is up). Cycle modes with Shift+K.",
    ),
    (
        "Defense → Encryption",
        "The tunnel's cipher annotated with its security grade. ChaCha20-Poly1305 / AES-GCM → modern AEAD. AES-256-CBC / AES-256-CTR → strong. 3DES / AES-128-CBC → deprecated (alarm + 'upgrade to AES-GCM' sub-line). BF / DES / RC4 / NULL → INSECURE (loud alarm + 'broken cipher' sub-line).",
    ),
    (
        "Defense → Apps",
        "While a tunnel is up: how many apps use it (`12 in VPN`), or how many the kill switch stops (`2 blocked`). `dropbox leaks` / `3 apps leak` when an app sends outside the tunnel it is meant for; this makes the verdict PARTIAL. Flip Throughput (f) to see each app. Checked every 3 seconds.",
    ),
];

    const GUARD_GLOSSARY_FOOTER: &str =
        "Sigils tab covers the glyphs (✓ ✗ ⚠ ─); this tab covers what each row checks.";

    // ────────────────────────────── Rendering ──────────────────────────────

    const OVERLAY_MAX_WIDTH: u16 = 120;
    const TAB_STRIP_HEIGHT: u16 = 2;

    /// The overlay's width on a terminal `terminal_width` columns wide.
    fn overlay_width(terminal_width: u16) -> u16 {
        terminal_width.saturating_sub(4).min(OVERLAY_MAX_WIDTH)
    }

    /// How many lines `tab` has on a terminal `terminal_width` columns wide.
    #[must_use]
    pub fn total_lines(tab: HelpTab, terminal_width: u16) -> u16 {
        let width = usize::from(overlay_width(terminal_width).saturating_sub(2));
        u16::try_from(tab_lines(tab, width).len()).unwrap_or(u16::MAX)
    }

    /// A tab's content, already wrapped to `width`.
    fn tab_lines(tab: HelpTab, width: usize) -> Vec<Line<'static>> {
        match tab {
            HelpTab::Keys => build_keys_lines(width),
            HelpTab::Roles => {
                build_glossary_lines(ROLE_GLOSSARY, Some(ROLE_GLOSSARY_FOOTER), width)
            }
            HelpTab::Sigils => build_sigils_lines(width),
            HelpTab::Guard => build_guard_glossary_lines(width),
        }
    }

    /// A label padded to `label_width`, then `description` wrapped beneath itself.
    fn labelled_rows(
        lead: Vec<Span<'static>>,
        label: Span<'static>,
        label_width: usize,
        description: &str,
        width: usize,
    ) -> Vec<Line<'static>> {
        let indent: usize = lead.iter().map(Span::width).sum::<usize>() + label_width;
        let style = Style::default().fg(theme::current().text_secondary);
        let pad = " ".repeat(label_width.saturating_sub(label.width()));
        let mut rows =
            crate::ui::helpers::wrap_to_width(description, width.saturating_sub(indent + 1))
                .into_iter();
        let mut first = lead;
        first.extend([label, Span::raw(pad)]);
        first.push(Span::styled(rows.next().unwrap_or_default(), style));
        std::iter::once(Line::from(first))
            .chain(
                rows.map(|row| {
                    Line::from(Span::styled(format!("{}{row}", " ".repeat(indent)), style))
                }),
            )
            .collect()
    }

    pub fn render(frame: &mut Frame, scroll: u16, tab: HelpTab) {
        let area = frame.area();
        let width = overlay_width(area.width);
        let height = area
            .height
            .saturating_sub(2)
            .min(state::HELP_OVERLAY_MAX_HEIGHT);
        if width == 0 || height == 0 {
            return;
        }

        let overlay = Rect {
            x: (area.width / 2).saturating_sub(width / 2),
            y: (area.height / 2).saturating_sub(height / 2),
            width,
            height,
        };

        crate::ui::helpers::clear_area(frame, overlay);

        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme::current().accent_primary))
            .title(Span::styled(
                " Help ",
                Style::default()
                    .fg(theme::current().accent_primary)
                    .add_modifier(Modifier::BOLD),
            ))
            .title_bottom(Span::styled(
                " Tab next · Shift+Tab prev · ↑↓ j/k scroll · ? close ",
                Style::default().fg(theme::current().key_hint_desc),
            ));

        let inner = block.inner(overlay);
        frame.render_widget(block, overlay);

        // Top strip = tabs. Below = active tab content. Layout the inner
        // area into [tabs | divider | content].
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(TAB_STRIP_HEIGHT),
                Constraint::Length(1),
                Constraint::Min(1),
            ])
            .split(inner);

        render_tab_strip(frame, chunks[0], tab);
        render_divider(frame, chunks[1]);

        // Clamp scroll against the ACTUAL content-paragraph height
        // (chunks[2]), not the full inner area. The tab strip + divider
        // eat 3 rows from the top of inner; without accounting for that
        // here, max_scroll would underestimate and the bottom 3 lines of
        // each tab would be unreachable.
        let content_height = chunks[2].height;
        let content_width = usize::from(chunks[2].width);
        let lines = tab_lines(tab, content_width);
        let max_scroll = u16::try_from(lines.len())
            .unwrap_or(u16::MAX)
            .saturating_sub(content_height);
        let paragraph = Paragraph::new(lines).scroll((scroll.min(max_scroll), 0));
        frame.render_widget(paragraph, chunks[2]);
    }

    /// Render the browser-style tab strip across the top of the overlay.
    /// Active tab gets accent + BOLD + UNDERLINED; inactive tabs get
    /// muted secondary text. ratatui's `Tabs` widget does the layout +
    /// separator handling consistently.
    fn render_tab_strip(frame: &mut Frame, area: Rect, active: HelpTab) {
        let titles: Vec<Line> = HelpTab::ALL
            .iter()
            .map(|t| Line::from(Span::styled(t.title(), Style::default())))
            .collect();
        let active_idx = HelpTab::ALL.iter().position(|t| *t == active).unwrap_or(0);
        let tabs = Tabs::new(titles)
            .select(active_idx)
            .style(Style::default().fg(theme::current().text_secondary))
            .highlight_style(
                Style::default()
                    .fg(theme::current().accent_primary)
                    .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
            )
            .divider(Span::styled(
                " │ ",
                Style::default().fg(theme::current().nord_polar_night_4),
            ));
        frame.render_widget(tabs, area);
    }

    fn render_divider(frame: &mut Frame, area: Rect) {
        let line = Line::from(Span::styled(
            "─".repeat(area.width as usize),
            Style::default().fg(theme::current().nord_polar_night_4),
        ));
        frame.render_widget(Paragraph::new(line), area);
    }

    fn build_keys_lines(width: usize) -> Vec<Line<'static>> {
        let key_width = HELP_TEXT
            .iter()
            .flat_map(|(_, bindings)| bindings.iter())
            .map(|(key, _)| key.chars().count() + 2)
            .max()
            .unwrap_or(0);
        let mut lines: Vec<Line> = Vec::new();
        for (section_idx, (section, bindings)) in HELP_TEXT.iter().enumerate() {
            if section_idx > 0 {
                lines.push(Line::from(""));
            }
            lines.push(Line::from(Span::styled(
                format!("  {section}"),
                Style::default()
                    .fg(theme::current().accent_primary)
                    .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
            )));
            lines.push(Line::from(""));

            for (key, desc) in *bindings {
                let key = Span::styled(
                    (*key).to_string(),
                    Style::default()
                        .fg(theme::current().key_hint)
                        .add_modifier(Modifier::BOLD),
                );
                lines.extend(labelled_rows(
                    vec![Span::raw("    ")],
                    key,
                    key_width,
                    desc,
                    width,
                ));
            }
        }
        lines
    }

    /// Card-style glossary renderer for the Roles tab. Each entry:
    ///   blank
    ///   ●  <label>
    ///   <description, wrapped to `width` and indented on every line>
    fn build_glossary_lines(
        entries: &'static [(&'static str, &'static str)],
        footer: Option<&'static str>,
        width: usize,
    ) -> Vec<Line<'static>> {
        build_glossary_lines_with(entries, footer, width, |_, description| {
            description.to_string()
        })
    }

    fn build_glossary_lines_with(
        entries: &'static [(&'static str, &'static str)],
        footer: Option<&'static str>,
        width: usize,
        description_for: impl Fn(&str, &str) -> String,
    ) -> Vec<Line<'static>> {
        let mut lines: Vec<Line> = Vec::with_capacity(entries.len() * 6 + 2);
        lines.push(Line::from(""));
        for (label, desc) in entries {
            lines.push(Line::from(vec![
                Span::styled(
                    "  \u{25cf}  ",
                    Style::default()
                        .fg(theme::current().accent_primary)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    *label,
                    Style::default()
                        .fg(theme::current().accent_primary)
                        .add_modifier(Modifier::BOLD),
                ),
            ]));
            let description = description_for(label, desc);
            for line in crate::ui::helpers::wrap_to_width(&description, width.saturating_sub(6)) {
                lines.push(Line::from(Span::styled(
                    format!("     {line}"),
                    Style::default().fg(theme::current().text_secondary),
                )));
            }
            lines.push(Line::from(""));
        }
        if let Some(footer) = footer {
            for line in crate::ui::helpers::wrap_to_width(footer, width.saturating_sub(3)) {
                lines.push(Line::from(Span::styled(
                    format!("  {line}"),
                    Style::default()
                        .fg(theme::current().key_hint_desc)
                        .add_modifier(Modifier::ITALIC),
                )));
            }
        }
        lines
    }

    fn build_guard_glossary_lines(width: usize) -> Vec<Line<'static>> {
        build_glossary_lines_with(
            GUARD_GLOSSARY,
            Some(GUARD_GLOSSARY_FOOTER),
            width,
            |label, template| {
                if label != "Defense → Killswitch" {
                    return template.to_string();
                }
                template
                    .replace(
                        "{off}",
                        crate::control::killswitch::KillSwitchMode::Off.display_name(),
                    )
                    .replace(
                        "{block_on_drop}",
                        crate::control::killswitch::KillSwitchMode::Auto.display_name(),
                    )
                    .replace(
                        "{vpn_only}",
                        crate::control::killswitch::KillSwitchMode::AlwaysOn.display_name(),
                    )
            },
        )
    }

    /// 3-column grid for the Sigils tab. Each row:
    ///   <glyph in its real TUI color>  <label, bold>  <description, secondary>
    /// Grouped by [`SigilCategory`] with a category header above each group.
    fn build_sigils_lines(width: usize) -> Vec<Line<'static>> {
        let label_width = CATALOG
            .iter()
            .map(|entry| entry.label.chars().count() + 2)
            .max()
            .unwrap_or(0);
        let mut lines: Vec<Line> = Vec::with_capacity(CATALOG.len() * 2 + 6);

        for category in [
            SigilCategory::Sidebar,
            SigilCategory::SecurityGuard,
            SigilCategory::RoutesAndPeers,
        ] {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!("  {}", category_title(category)),
                Style::default()
                    .fg(theme::current().accent_primary)
                    .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
            )));
            lines.push(Line::from(""));

            for entry in CATALOG.iter().filter(|s| s.category == category) {
                let label = Span::styled(
                    entry.label,
                    Style::default()
                        .fg(theme::current().text_primary)
                        .add_modifier(Modifier::BOLD),
                );
                let glyph = Span::styled(format!("    {}   ", entry.glyph), entry.style());
                lines.extend(labelled_rows(
                    vec![glyph],
                    label,
                    label_width,
                    entry.description,
                    width,
                ));
            }
        }
        lines
    }

    fn category_title(c: SigilCategory) -> &'static str {
        match c {
            SigilCategory::Sidebar => "Sidebar (per-tunnel badges + suffixes)",
            SigilCategory::SecurityGuard => "Security Guard (per-row sigils)",
            SigilCategory::RoutesAndPeers => "Routes & peers (Details' back)",
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn multi_tunnel_keys_are_documented() {
            // The multi-tunnel keys (Shift+D, the takeover choices) are listed,
            // and the removed "connect both" choice is not.
            use std::fmt::Write;
            let blob = HELP_TEXT
                .iter()
                .flat_map(|(_, bindings)| bindings.iter())
                .fold(String::new(), |mut acc, (k, d)| {
                    let _ = writeln!(acc, "{k} {d}");
                    acc
                });
            assert!(blob.contains("disconnect all"));
            assert!(blob.contains("Switch — stop the conflicting tunnel"));
            assert!(!blob.contains("Connect both"));
        }

        #[test]
        fn palette_key_is_documented() {
            let global = HELP_TEXT
                .iter()
                .find(|(section, _)| *section == "Global")
                .map(|(_, bindings)| *bindings)
                .expect("Global help section must exist");
            assert!(global.contains(&("p", "Switch color theme")));
        }

        #[test]
        fn help_offers_flip_only_where_it_explains() {
            let flip = HELP_TEXT
                .iter()
                .flat_map(|(_, bindings)| bindings.iter())
                .find(|(key, _)| *key == "f")
                .expect("f is in the help");
            assert_eq!(
                flip.1,
                "Flip: Details routes & peers, Security why, Throughput apps"
            );
        }

        /// A number key on a connected profile disconnects it, as on the
        /// sidebar's `c`.
        #[test]
        fn number_keys_are_described_as_a_toggle() {
            assert!(HELP_TEXT[0]
                .1
                .contains(&("1-9", "Connect / disconnect profile N")));
        }

        #[test]
        fn panel_nav_help_mentions_h_and_l() {
            let global = HELP_TEXT
                .iter()
                .find(|(section, _)| *section == "Global")
                .map(|(_, bindings)| *bindings)
                .expect("Global help section must exist");
            assert!(global.contains(&("Tab/S-Tab, l/h", "Next / Previous panel")));
        }

        #[test]
        fn role_glossary_covers_every_label_role_line_can_emit() {
            let labels: Vec<&str> = ROLE_GLOSSARY.iter().map(|(k, _)| *k).collect();
            for expected in [
                "Primary (0.0.0.0/0)",
                "Split tunnel (10.0.0.0/8)",
                "Split tunnel (…, yielded)",
                "Reconnecting via …",
                "Stopped via …",
            ] {
                assert!(
                    labels.contains(&expected),
                    "Roles tab must document `{expected}`; found: {labels:?}"
                );
            }
        }

        #[test]
        fn sigils_tab_renders_every_catalog_entry() {
            // The Sigils tab content is generated from CATALOG — make sure
            // EVERY entry produces a row. This is the drift-detection
            // backstop: adding a sigil to the catalog automatically makes
            // it appear in help; removing one from the catalog removes it.
            let lines = build_sigils_lines(116);
            let blob: String = lines
                .iter()
                .flat_map(|l| l.spans.iter())
                .map(|s| s.content.as_ref())
                .collect::<String>();
            for entry in CATALOG {
                assert!(
                    blob.contains(entry.label),
                    "Sigils tab missing label `{}`; CATALOG entry not surfaced",
                    entry.label
                );
            }
        }

        #[test]
        fn glossary_descriptions_stay_indented_when_they_wrap() {
            let lines = build_glossary_lines(ROLE_GLOSSARY, None, 40);
            let body: Vec<String> = lines
                .iter()
                .map(ToString::to_string)
                .filter(|text| !text.trim().is_empty() && !text.contains('\u{25cf}'))
                .collect();
            assert!(
                body.len() > ROLE_GLOSSARY.len(),
                "nothing wrapped: {body:?}"
            );
            for text in &body {
                assert!(
                    text.starts_with("     ") && text.chars().count() <= 40,
                    "{text:?}"
                );
            }
        }

        #[test]
        fn keys_total_lines_invariant_holds() {
            for tab in HelpTab::ALL.iter().copied() {
                for terminal_width in [80, 100, 200] {
                    let width = usize::from(overlay_width(terminal_width) - 2);
                    let lines = tab_lines(tab, width);
                    assert_eq!(usize::from(total_lines(tab, terminal_width)), lines.len());
                    assert!(
                        lines.iter().all(|line| line.width() <= width),
                        "{tab:?} at {terminal_width}"
                    );
                }
            }
        }

        #[test]
        fn help_tab_cycle_wraps_in_both_directions() {
            let cycle: Vec<HelpTab> =
                std::iter::successors(Some(HelpTab::Keys), |t| Some(t.next()))
                    .take(HelpTab::ALL.len() + 1)
                    .collect();
            assert_eq!(
                cycle,
                vec![
                    HelpTab::Keys,
                    HelpTab::Roles,
                    HelpTab::Sigils,
                    HelpTab::Guard,
                    HelpTab::Keys
                ]
            );
            assert_eq!(HelpTab::Keys.prev(), HelpTab::Guard);
        }

        #[test]
        fn guard_glossary_covers_headline_states_and_every_panel_row() {
            // Drift-detection backstop: the Guard tab must document each
            // headline state the panel can render AND every row the panel
            // shows. If a new row or state is added to security.rs, the
            // assertion fails until the glossary catches up. Labels MUST
            // match the panel's actual row labels byte-for-byte.
            let labels: Vec<&str> = GUARD_GLOSSARY.iter().map(|(k, _)| *k).collect();
            for expected in [
                // Headline states (Verdict enum in security.rs).
                "EXPOSED",
                "PARTIAL",
                "PROTECTED",
                // Identity rows.
                "Identity → Real IPv4 / Real IPv6",
                "Identity → Exit IPv4 / Exit IPv6",
                "Identity → Location",
                "Identity → DNS",
                // Defense rows.
                "Defense → Killswitch",
                "Defense → Encryption",
                "Defense → Apps",
            ] {
                assert!(
                    labels.contains(&expected),
                    "Guard tab must document `{expected}`; found: {labels:?}"
                );
            }
        }

        #[test]
        fn guard_glossary_uses_the_canonical_long_form_killswitch_label() {
            let rendered = build_guard_glossary_lines(usize::MAX)
                .into_iter()
                .map(|line| line.to_string())
                .collect::<Vec<_>>()
                .join("\n");
            for mode in [
                crate::control::killswitch::KillSwitchMode::Off,
                crate::control::killswitch::KillSwitchMode::Auto,
                crate::control::killswitch::KillSwitchMode::AlwaysOn,
            ] {
                assert!(rendered.contains(mode.display_name()));
            }
            assert!(!rendered.contains("{block_on_drop}"));
        }
    }
}
pub mod import {
    use crate::{constants, ui::theme};
    use ratatui::{
        layout::Alignment,
        style::Style,
        text::{Line, Span},
        widgets::{Block, Borders, Paragraph},
        Frame,
    };

    pub fn render(frame: &mut Frame, path: &str, cursor: usize) {
        let area = frame.area();
        let popup_area = crate::ui::helpers::centered_rect_fixed(
            58.min(area.width.saturating_sub(2)),
            12.min(area.height.saturating_sub(2)),
            area,
        );

        crate::ui::helpers::clear_area(frame, popup_area);

        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme::current().accent_primary))
            .title(constants::TITLE_IMPORT_PROFILE)
            .title_bottom(crate::ui::helpers::dialog_hints(
                constants::TITLE_IMPORT_FOOTER,
                popup_area.width,
            ));

        let inner = block.inner(popup_area);
        frame.render_widget(block, popup_area);

        let (before, cursor_char, after) = crate::ui::helpers::text_window(
            path,
            cursor,
            usize::from(inner.width.saturating_sub(3)),
        );

        let mut text = vec![
            Line::from(Span::styled(
                constants::PROMPT_IMPORT_PATH,
                Style::default().fg(theme::current().text_primary),
            )),
            Line::from(""),
            Line::from(
                std::iter::once(Span::styled(
                    " > ",
                    Style::default().fg(theme::current().text_secondary),
                ))
                .chain(crate::ui::helpers::text_entry_spans(
                    before,
                    cursor_char,
                    after,
                ))
                .collect::<Vec<_>>(),
            ),
            Line::from(""),
            Line::from(Span::styled(
                "A folder adds every profile in it.",
                Style::default().fg(theme::current().accent_secondary),
            )),
            Line::from(vec![
                Span::styled(
                    format!("  {}", constants::EXT_CONF),
                    Style::default().fg(theme::current().nord_purple),
                ),
                Span::styled(
                    format!(" → {}   ", crate::profile::ProtocolKind::WireGuard),
                    Style::default().fg(theme::current().text_secondary),
                ),
                Span::styled(
                    constants::EXT_OVPN,
                    Style::default().fg(theme::current().warning),
                ),
                Span::styled(
                    format!(" → {}", crate::profile::ProtocolKind::OpenVpn),
                    Style::default().fg(theme::current().text_secondary),
                ),
            ]),
        ];
        for driver in crate::mesh::MeshDriver::ALL {
            for way in [
                format!(".{}", driver.slug()),
                format!("{} https://server.url", driver.slug()),
            ] {
                text.push(Line::from(vec![
                    Span::styled(
                        format!("  {way}"),
                        Style::default().fg(theme::current().success),
                    ),
                    Span::styled(
                        format!(" → {driver}"),
                        Style::default().fg(theme::current().text_secondary),
                    ),
                ]));
            }
        }
        for provider in crate::provider::ProviderDriver::ALL {
            text.push(Line::from(vec![
                Span::styled(
                    format!("  {} <account number>", provider.slug()),
                    Style::default().fg(theme::current().success),
                ),
                Span::styled(
                    format!(" → {}", provider.name()),
                    Style::default().fg(theme::current().text_secondary),
                ),
            ]));
        }

        frame.render_widget(Paragraph::new(text).alignment(Alignment::Left), inner);
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use ratatui::{backend::TestBackend, Terminal};

        #[test]
        fn supported_formats_remain_visible_at_minimum_terminal_size() {
            let mut terminal = Terminal::new(TestBackend::new(60, 20)).unwrap();
            terminal
                .draw(|frame| render(frame, "/tmp/profiles", 13))
                .unwrap();
            let buffer = terminal.backend().buffer();
            let output = buffer
                .content
                .iter()
                .map(ratatui::buffer::Cell::symbol)
                .collect::<String>();
            assert!(output.contains(".conf"), "{output}");
            assert!(output.contains("WireGuard"), "{output}");
            assert!(output.contains(".ovpn"), "{output}");
            assert!(output.contains("OpenVPN"), "{output}");
            assert!(
                output.contains(".netbird → NetBird")
                    && output.contains("netbird https://server.url → NetBird"),
                "{output}"
            );
            assert!(
                output.contains("mullvad <account number> → Mullvad"),
                "{output}"
            );
        }

        #[test]
        fn long_path_keeps_the_cursor_visible_inside_the_fixed_dialog() {
            use unicode_width::UnicodeWidthStr;
            let path = "/Users/harshit/Library/Application Support/vortix/profiles/imports";
            let (before, cursor, after) =
                crate::ui::helpers::text_window(path, path.chars().count(), 20);
            assert!(before.starts_with('…'), "{before}");
            assert_eq!(cursor, "█");
            assert!(after.is_empty());
            assert!(before.width() + cursor.width() <= 20);
        }

        /// Room the text before the cursor does not need goes to the text
        /// after it, so a long path is not cut short beside empty space.
        #[test]
        fn the_path_window_uses_its_whole_width() {
            use unicode_width::UnicodeWidthStr;
            let path = format!("~/Downloads/{}", "x".repeat(60));
            let (before, cursor, after) = crate::ui::helpers::text_window(&path, 3, 40);
            assert_eq!(before, "~/D");
            assert_eq!(
                before.width() + cursor.width() + after.width(),
                40,
                "{after}"
            );
            let (before, _, after) = crate::ui::helpers::text_window(&path, 70, 40);
            assert_eq!(before.width() + 1 + after.width(), 40, "{before}");
        }

        #[test]
        fn path_window_sanitizes_control_characters_without_changing_cursor_position() {
            let (before, cursor, after) = crate::ui::helpers::text_window("ab\u{1b}cd", 2, 20);
            assert_eq!(before, "ab");
            assert_eq!(cursor, "�");
            assert_eq!(after, "cd");
        }
    }
}
pub mod rename {
    use crate::ui::theme;
    use ratatui::{
        layout::Rect,
        style::{Modifier, Style},
        text::{Line, Span},
        widgets::{Block, Borders, Paragraph},
        Frame,
    };

    pub fn render(frame: &mut Frame, name: &str, cursor: usize) {
        let area = frame.area();
        let width = 45u16.min(area.width.saturating_sub(4));
        let height = 5u16;
        let overlay = Rect {
            x: (area.width / 2).saturating_sub(width / 2),
            y: (area.height / 2).saturating_sub(height / 2),
            width,
            height,
        };

        crate::ui::helpers::clear_area(frame, overlay);

        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme::current().accent_primary))
            .title(Span::styled(
                " Rename Profile ",
                Style::default()
                    .fg(theme::current().accent_primary)
                    .add_modifier(Modifier::BOLD),
            ))
            .title_bottom(crate::ui::helpers::dialog_hints(
                " [Enter] Rename  [Esc] Cancel ",
                width,
            ));

        let inner = block.inner(overlay);
        frame.render_widget(block, overlay);

        // "> " leads the field; the window keeps the cursor on screen.
        let (before, cursor_char, after) = crate::ui::helpers::text_window(
            name,
            cursor,
            usize::from(inner.width.saturating_sub(3)),
        );

        let mut spans = vec![Span::styled(
            "> ",
            Style::default().fg(theme::current().accent_primary),
        )];
        spans.extend(crate::ui::helpers::text_entry_spans(
            before,
            cursor_char,
            after,
        ));

        frame.render_widget(
            Paragraph::new(Line::from(spans)).alignment(ratatui::layout::Alignment::Left),
            inner,
        );
    }
}
pub mod servers {
    use crate::provider::{self, Place, ProviderDriver};
    use crate::ui::{helpers, theme};
    use ratatui::{
        layout::Rect,
        style::{Modifier, Style},
        text::{Line, Span},
        widgets::{Block, Borders, Paragraph},
        Frame,
    };

    /// The server picker: a filter field over Fastest, recent places, and
    /// every country followed by its cities.
    pub fn render(
        frame: &mut Frame,
        driver: ProviderDriver,
        places: &[Place],
        filter: &str,
        cursor: usize,
        selected: usize,
    ) {
        let area = helpers::centered_rect_fixed(48, 20, frame.area());
        helpers::clear_area(frame, area);
        let accent = theme::current().accent_primary;
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(accent))
            .title(Span::styled(
                format!(" {} servers ", driver.name()),
                Style::default().fg(accent).add_modifier(Modifier::BOLD),
            ))
            .title_bottom(helpers::dialog_hints(
                " [Enter] Connect  [↑/↓] Move  [Esc] Close ",
                area.width,
            ));
        let inner = block.inner(area);
        frame.render_widget(block, area);

        let field = Rect { height: 1, ..inner };
        let (before, cursor_char, after) =
            helpers::text_window(filter, cursor, usize::from(inner.width.saturating_sub(3)));
        let mut spans = vec![Span::styled("> ", Style::default().fg(accent))];
        spans.extend(helpers::text_entry_spans(before, cursor_char, after));
        frame.render_widget(Paragraph::new(Line::from(spans)), field);

        let list = Rect {
            y: inner.y + 2,
            height: inner.height.saturating_sub(2),
            ..inner
        };
        let rows = provider::filtered(places, filter);
        let lines: Vec<Line> = if places.is_empty() {
            vec![Line::styled(
                "Loading the server list…",
                Style::default().fg(theme::current().text_secondary),
            )]
        } else if rows.is_empty() {
            vec![Line::styled(
                "No country or city matches",
                Style::default().fg(theme::current().text_secondary),
            )]
        } else {
            rows.iter()
                .enumerate()
                .map(|(index, row)| {
                    let style = if index == selected {
                        Style::default()
                            .bg(theme::current().row_selected_bg)
                            .fg(theme::current().row_selected_fg)
                    } else if row.label.starts_with(' ') {
                        Style::default().fg(theme::current().text_secondary)
                    } else {
                        Style::default().fg(theme::current().text_primary)
                    };
                    Line::styled(row.label.clone(), style)
                })
                .collect()
        };
        let position = selected.saturating_sub(usize::from(list.height.saturating_sub(1)));
        helpers::render_scrolled(frame, area, list, &lines, Some(position));
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use ratatui::{backend::TestBackend, Terminal};

        fn place(label: &str, query: &str) -> Place {
            Place {
                label: label.into(),
                query: query.into(),
            }
        }

        fn screen(places: &[Place], filter: &str, selected: usize) -> String {
            let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
            terminal
                .draw(|frame| {
                    render(
                        frame,
                        ProviderDriver::Mullvad,
                        places,
                        filter,
                        filter.len(),
                        selected,
                    );
                })
                .unwrap();
            let buffer = terminal.backend().buffer();
            (0..buffer.area.height)
                .map(|y| {
                    (0..buffer.area.width)
                        .map(|x| buffer[(x, y)].symbol())
                        .collect::<String>()
                })
                .collect::<Vec<_>>()
                .join("\n")
        }

        /// At 80x24 the picker shows Fastest, the recent places and the
        /// countries without clipping, and follows the selection down.
        #[test]
        fn the_picker_fits_80x24_and_keeps_the_selection_in_view() {
            let mut places = vec![place("Fastest", ""), place("Recent: Gothenburg", "se-got")];
            for index in 0..40 {
                places.push(place(&format!("Country {index:02}"), &format!("c{index}")));
            }
            let top = screen(&places, "", 0);
            for text in [
                "Mullvad servers",
                "Fastest",
                "Recent: Gothenburg",
                "Country 00",
                "[Enter] Connect",
            ] {
                assert!(top.contains(text), "missing {text}:\n{top}");
            }
            let down = screen(&places, "", 41);
            assert!(down.contains("Country 39"), "{down}");
            assert!(!down.contains("Fastest"), "{down}");
            let none = screen(&places, "atlantis", 0);
            assert!(none.contains("No country or city matches"), "{none}");
            assert!(screen(&[], "", 0).contains("Loading the server list…"));
        }
    }
}
pub mod search {
    use crate::app::App;
    use crate::ui::theme;
    use ratatui::{
        layout::Rect,
        style::{Modifier, Style},
        text::{Line, Span},
        widgets::{Block, Borders, Paragraph},
        Frame,
    };

    pub fn render(frame: &mut Frame, app: &App, query: &str, cursor: usize, total: usize) {
        let area = frame.area();
        let bar_area = Rect {
            x: 0,
            y: area.height.saturating_sub(3),
            width: area.width.min(60),
            height: 3,
        };

        crate::ui::helpers::clear_area(frame, bar_area);

        let match_count = app.search_match_count;

        let count_text = if query.is_empty() {
            format!("{total} profiles")
        } else if match_count == 0 {
            "no matches".to_string()
        } else {
            format!("{match_count} of {total}")
        };

        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme::current().accent_primary))
            .title(Span::styled(
                " Search ",
                Style::default()
                    .fg(theme::current().accent_primary)
                    .add_modifier(Modifier::BOLD),
            ))
            .title_bottom(Line::from(Span::styled(
                format!(" {count_text} "),
                Style::default().fg(theme::current().key_hint_desc),
            )));

        let inner = block.inner(bar_area);
        frame.render_widget(block, bar_area);

        // "/" leads the field; the window keeps the cursor on screen.
        let (before, cursor_char, after) = crate::ui::helpers::text_window(
            query,
            cursor,
            usize::from(inner.width.saturating_sub(2)),
        );

        let mut spans = vec![Span::styled(
            "/",
            Style::default().fg(theme::current().accent_primary),
        )];
        spans.extend(crate::ui::helpers::text_entry_spans(
            before,
            cursor_char,
            after,
        ));

        if query.is_empty() {
            spans.push(Span::styled(
                "type to filter…",
                Style::default().fg(theme::current().inactive),
            ));
        }

        frame.render_widget(Paragraph::new(Line::from(spans)), inner);
    }

    #[cfg(test)]
    mod tests {
        use ratatui::{backend::TestBackend, Terminal};

        #[test]
        fn the_bar_covers_the_footer_from_the_first_column() {
            let app = crate::app::App::new_test();
            let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
            terminal
                .draw(|frame| {
                    frame.render_widget(ratatui::widgets::Paragraph::new("[".repeat(80)), {
                        let mut row = frame.area();
                        row.y = 23;
                        row.height = 1;
                        row
                    });
                    super::render(frame, &app, "x", 1, 3);
                })
                .unwrap();
            assert_eq!(terminal.backend().buffer()[(0, 23)].symbol(), "└");
        }
    }
}
pub mod toast {
    //! Toast notification overlay

    use crate::app::App;
    use ratatui::{
        layout::{Alignment, Constraint, Layout, Rect},
        style::{Modifier, Style},
        text::{Line, Span},
        widgets::{Block, Borders, Paragraph},
        Frame,
    };

    /// Where the toast goes and its message wrapped to fit, every line counted.
    fn toast_geometry(area: Rect, message: &str) -> Option<(Rect, Vec<String>)> {
        if area.width < 6 || area.height < 5 {
            return None;
        }
        let width = (area.width / 3)
            .clamp(28, 50)
            .min(area.width.saturating_sub(2));
        let inner_width = usize::from(width.saturating_sub(4));
        let mut lines: Vec<String> = message
            .lines()
            .flat_map(|line| crate::ui::helpers::wrap_to_width(line, inner_width))
            .collect();
        let height = u16::try_from(lines.len())
            .unwrap_or(u16::MAX)
            .saturating_add(4)
            .max(5)
            .min(area.height.saturating_sub(2));
        lines.truncate(usize::from(height.saturating_sub(2)));
        Some((
            Rect {
                x: area.width.saturating_sub(width + 1),
                y: 1,
                width,
                height,
            },
            lines,
        ))
    }

    /// Render toast notification (anchored to top-right corner)
    pub fn render(frame: &mut Frame, app: &App) {
        if let Some(ref toast) = app.toast {
            let area = frame.area();
            let Some((toast_area, lines)) = toast_geometry(area, &toast.message) else {
                return;
            };

            crate::ui::helpers::clear_area(frame, toast_area);

            let t = crate::ui::theme::current();
            let (title, bg_color, border_color) = match toast.toast_type {
                crate::app::state::ToastType::Info => (" INFO ", t.toast_info, t.toast_info),
                crate::app::state::ToastType::Success => {
                    (" SUCCESS ", t.toast_success, t.toast_success)
                }
                crate::app::state::ToastType::Warning => {
                    (" WARNING ", t.toast_warning, t.toast_warning)
                }
                crate::app::state::ToastType::Error => (" ERROR ", t.toast_error, t.toast_error),
            };

            let block = Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(border_color))
                .title(Span::styled(
                    title,
                    Style::default()
                        .fg(t.text_dark)
                        .bg(bg_color)
                        .add_modifier(Modifier::BOLD),
                ))
                .title_bottom(crate::ui::helpers::dialog_hints(
                    " [Esc] Dismiss ",
                    toast_area.width,
                ));

            let inner_area = block.inner(toast_area);
            frame.render_widget(block, toast_area);

            let vertical_chunks = Layout::vertical([
                Constraint::Fill(1),
                Constraint::Length(u16::try_from(lines.len()).unwrap_or(u16::MAX)),
                Constraint::Fill(1),
            ])
            .split(inner_area);

            let paragraph = Paragraph::new(lines.into_iter().map(Line::from).collect::<Vec<_>>())
                .alignment(Alignment::Center);

            frame.render_widget(paragraph, vertical_chunks[1]);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn long_toast_never_exceeds_the_terminal() {
            let area = Rect::new(0, 0, 80, 12);
            let (toast, lines) = toast_geometry(area, &"DNS failure ".repeat(80)).unwrap();
            assert!(toast.right() <= area.right());
            assert!(toast.bottom() <= area.bottom());
            assert!(lines.len() <= usize::from(toast.height.saturating_sub(2)));
        }

        /// Words that do not pack fill more lines than the characters
        /// suggest; every one of them is still shown.
        #[test]
        fn a_toast_shows_every_word() {
            let mut app = App::new_test();
            let words = [
                "alphabetically",
                "brightnesses01",
                "considerations",
                "deliberateness",
                "establishments",
                "fundamentalism",
            ];
            app.show_toast(words.join(" "), crate::app::state::ToastType::Error);
            let screen =
                crate::ui::dashboard::render_to_string(80, 24, |frame, _| render(frame, &app));
            for word in words {
                assert!(screen.contains(word), "{word}: {screen}");
            }
        }

        #[test]
        fn tiny_terminal_suppresses_an_unreadable_toast() {
            assert!(toast_geometry(Rect::new(0, 0, 5, 4), "error").is_none());
        }
    }
}
