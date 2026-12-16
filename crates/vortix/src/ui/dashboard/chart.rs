use crate::app::App;
use crate::ui::helpers;
use crate::{constants, ui::theme};
use ratatui::{
    layout::{Alignment, Constraint, Layout, Rect},
    style::Style,
    text::{Line, Span},
    widgets::{
        canvas::{Canvas, Line as CanvasLine},
        Block, Borders, Paragraph,
    },
    Frame,
};

/// Current up/down rates and the session's cumulative transfer. When the
/// padded, labelled form is wider than `width`, the rate words and padding go
/// so the session totals stay on screen.
fn stats_line(app: &App, session_rx: &str, session_tx: &str, width: usize) -> Line<'static> {
    let up = helpers::format_bytes_speed(app.runtime.current_up);
    let down = helpers::format_bytes_speed(app.runtime.current_down);
    let line = |[up_label, down_label, session_label]: [&str; 3], up: String, down: String| {
        let t = theme::current();
        let rule = Style::default().fg(t.nord_polar_night_4);
        Line::from(vec![
            Span::styled(up_label.to_string(), Style::default().fg(t.success)),
            Span::styled(up, Style::default().fg(t.text_primary)),
            Span::styled(" │ ", rule),
            Span::styled(
                down_label.to_string(),
                Style::default().fg(t.accent_primary),
            ),
            Span::styled(down, Style::default().fg(t.text_primary)),
            Span::styled(" │ ", rule),
            Span::styled(
                session_label.to_string(),
                Style::default().fg(t.text_secondary),
            ),
            Span::styled("↓", Style::default().fg(t.nord_frost_3)),
            Span::styled(session_rx.to_string(), Style::default().fg(t.text_primary)),
            Span::styled(" ↑", Style::default().fg(t.success)),
            Span::styled(session_tx.to_string(), Style::default().fg(t.text_primary)),
        ])
    };
    let full = line(
        [" ▲ UP: ", " ▼ DOWN: ", " Session: "],
        format!("{up:<10}"),
        format!("{down:<10}"),
    );
    if full.width() <= width {
        full
    } else {
        line(["▲", "▼", "Session "], up, down)
    }
}

pub(super) fn render(frame: &mut Frame, app: &App, area: Rect) {
    let is_focused = app.should_draw_focus(&crate::app::FocusedPanel::Chart);
    let border_style = if is_focused {
        Style::default().fg(theme::current().border_focused)
    } else {
        Style::default().fg(theme::current().border_default)
    };
    if app.is_flipped(&crate::app::FocusedPanel::Chart) {
        render_apps(frame, app, area, border_style);
        return;
    }

    let max_down = app.runtime.down_history.iter().copied().fold(0.0, f64::max);
    let max_up = app.runtime.up_history.iter().copied().fold(0.0, f64::max);
    let peak = (max_down.max(max_up) * 1.2).max(500_000.0);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let scale = crate::ui::helpers::format_bytes_speed(peak as u64);
    let peak_label = format!(" Peak: {scale} ");

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(border_style)
        .title(" Network Throughput ")
        .title(
            Line::from(Span::styled(
                peak_label,
                Style::default().fg(theme::current().inactive),
            ))
            .right_aligned(),
        )
        .title_bottom(
            Line::from(Span::styled(
                format!(" Scale: 0 – {scale} "),
                Style::default().fg(theme::current().key_hint_desc),
            ))
            .right_aligned(),
        );
    let block = if app.has_active_connection() {
        block.title_bottom(helpers::border_hint(constants::FLIP_APPS_HINT, area.width))
    } else {
        block
    };

    let inner = block.inner(area);
    frame.render_widget(block, area);

    let chunks = Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).split(inner);

    // Session totals of the tunnel carrying the internet; none means no total,
    // not zero bytes (a split tunnel may be busy).
    let primary_snap = app.primary_id().and_then(|id| app.tunnel(id));
    let (session_rx, session_tx) = match primary_snap {
        Some(tunnel) if tunnel.phase == crate::control::Phase::Up => (
            helpers::transfer_text(&tunnel.details.transfer_rx),
            helpers::transfer_text(&tunnel.details.transfer_tx),
        ),
        _ => ("–".to_string(), "–".to_string()),
    };

    frame.render_widget(
        Paragraph::new(stats_line(
            app,
            &session_rx,
            &session_tx,
            chunks[0].width as usize,
        ))
        .alignment(Alignment::Center),
        chunks[0],
    );

    let hist_len = app.runtime.down_history.len();
    #[allow(clippy::cast_precision_loss)]
    let x_max = constants::NETWORK_HISTORY_SIZE as f64;
    let canvas = Canvas::default()
        .block(Block::default())
        .background_color(theme::current().panel_bg)
        .x_bounds([0.0, x_max])
        .y_bounds([0.0, peak])
        .paint(|ctx| {
            // Down first so the up series wins wherever the two overlap.
            for (history, color) in [
                (&app.runtime.down_history, theme::current().accent_primary),
                (&app.runtime.up_history, theme::current().success),
            ] {
                #[allow(clippy::cast_precision_loss)]
                for i in 0..hist_len.saturating_sub(1) {
                    let (y1, y2) = (history[i], history[i + 1]);
                    if y1 > 0.0 || y2 > 0.0 {
                        ctx.draw(&CanvasLine {
                            x1: i as f64,
                            y1,
                            x2: (i + 1) as f64,
                            y2,
                            color,
                        });
                    }
                }
            }
        });
    frame.render_widget(canvas, chunks[1]);
}

/// The back: which tunnel each app's connections use, leaks first.
fn render_apps(frame: &mut Frame, app: &App, area: Rect, border_style: Style) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(border_style)
        .title(constants::TITLE_FLIP_APPS)
        .title_bottom(helpers::border_hint(constants::FLIP_BACK_HINT, area.width));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let width = usize::from(inner.width);
    let dim = Style::default().fg(theme::current().text_secondary);
    let note = if !app.has_active_connection() {
        Some("Connect a VPN to see which apps use it.".to_string())
    } else if let Some(error) = &app.runtime.apps_error {
        Some(format!("Could not read the connections: {error}"))
    } else if !app.runtime.apps_known {
        Some("Checking which apps use the VPN…".to_string())
    } else {
        None
    };
    if let Some(note) = note {
        frame.render_widget(
            Paragraph::new(helpers::wrapped_lines(&note, width, 0, dim)),
            inner,
        );
        return;
    }
    let mut lines = app_lines(&app.runtime.apps, &app.runtime.apps_stopped, width);
    lines.push(Line::from(""));
    lines.extend(helpers::wrapped_lines(
        "Checked every 3 s. Containers and VMs have their own network and are not fully listed.",
        width,
        0,
        dim,
    ));
    let max = helpers::render_scrolled(frame, area, inner, &lines, Some(app.routes_scroll));
    app.routes_max_scroll.set(max);
}

/// One line per app, interface and status, with its connection count and,
/// when blocked, how many packets the kill switch stopped; leaks first.
/// Connections to this machine itself are left out.
fn app_lines(
    sockets: &[crate::platform::SocketSnapshot],
    stopped: &[(String, u64)],
    width: usize,
) -> Vec<Line<'static>> {
    use crate::platform::SocketStatus;
    use crate::ui::sigils::SigilId;
    let mut rows: std::collections::BTreeMap<(SocketStatus, String, String), usize> =
        std::collections::BTreeMap::new();
    for s in sockets {
        let (Some(status), Some(remote)) = (s.status, s.remote) else {
            continue;
        };
        if remote.ip().to_canonical().is_loopback() {
            continue;
        }
        let name = if s.command.is_empty() {
            "-"
        } else {
            &s.command
        };
        let key = (
            status,
            name.to_string(),
            s.interface.clone().unwrap_or_else(|| "-".into()),
        );
        *rows.entry(key).or_default() += 1;
    }
    if rows.is_empty() {
        return vec![Line::styled(
            "No app is connected anywhere.",
            Style::default().fg(theme::current().text_secondary),
        )];
    }
    rows.into_iter()
        .map(|((status, name, interface), count)| {
            let mark = match status {
                SocketStatus::Leak => SigilId::SgAlarmError,
                SocketStatus::Blocked => SigilId::SgOk,
                SocketStatus::InTunnel | SocketStatus::VpnProcess => SigilId::InUse,
                SocketStatus::Incoming | SocketStatus::SplitTunnel | SocketStatus::Direct => {
                    SigilId::Unused
                }
            };
            let count = if count > 1 {
                format!("  ×{count}")
            } else {
                String::new()
            };
            let stops = stopped
                .iter()
                .find(|(program, _)| status == SocketStatus::Blocked && *program == name)
                .map(|(_, packets)| format!("  {packets} stopped"))
                .unwrap_or_default();
            let name = crate::ui::helpers::truncate_to_width(&name, 16);
            let interface = crate::ui::helpers::truncate_to_width(&interface, 8);
            super::connection_details::mark_line(
                mark,
                format!("{name:<16} {interface:<8} {}{count}{stops}", status.label()),
                width,
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The chart is 52 cells wide inside its border in an 80-column terminal.
    #[test]
    fn session_totals_stay_visible_at_80_columns() {
        let mut app = App::new_test();
        app.runtime.current_up = 12_300_000;
        app.runtime.current_down = 45_600_000;
        let line = stats_line(&app, "1.21GiB", "300.5MiB", 52);
        let text = line.to_string();
        assert!(line.width() <= 52, "{text}");
        assert!(text.contains("↓1.21GiB ↑300.5MiB"), "{text}");
    }

    #[test]
    fn the_apps_face_lists_leaks_first_one_line_per_app() {
        use crate::platform::{SocketProtocol, SocketSnapshot, SocketStatus};
        let connection = |command: &str, interface: &str, remote: &str, status| SocketSnapshot {
            pid: 1,
            command: command.into(),
            local: "10.8.0.2:5000".parse().unwrap(),
            remote: Some(remote.parse().unwrap()),
            protocol: SocketProtocol::Tcp,
            interface: Some(interface.into()),
            status: Some(status),
        };
        let lines: Vec<String> = app_lines(
            &[
                connection("chrome", "utun4", "1.1.1.1:443", SocketStatus::InTunnel),
                connection("chrome", "utun4", "8.8.8.8:443", SocketStatus::InTunnel),
                connection("sccache", "lo", "127.0.0.1:4226", SocketStatus::Direct),
                connection("dropbox", "en0", "1.1.1.1:443", SocketStatus::Leak),
                connection("curl", "en0", "1.1.1.1:443", SocketStatus::Blocked),
                connection(
                    "Browser Helper (Renderer)",
                    "br-0123456789ab",
                    "1.1.1.1:443",
                    SocketStatus::InTunnel,
                ),
            ],
            &[("curl".to_string(), 37)],
            60,
        )
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(lines.len(), 4, "{lines:?}");
        let column = |line: &str| line.split("vpn").next().map(|s| s.chars().count());
        assert_eq!(
            column(&lines[2]),
            column(&lines[3]),
            "a long name keeps the columns: {lines:?}"
        );
        assert!(
            lines[0].contains("dropbox") && lines[0].contains("en0") && lines[0].contains("LEAK")
        );
        assert!(lines[1].contains("curl") && lines[1].contains("blocked  37 stopped"));
        assert!(lines[3].contains("chrome") && lines[3].contains("vpn") && lines[3].contains("×2"));
    }

    /// The check right after a change sets aside older connects and sees only what is open
    /// that instant: empty, it is not "no app is connected"; a leak in it is shown at once.
    #[test]
    fn the_check_right_after_a_change_is_an_answer_only_when_it_found_something() {
        use crate::platform::{SocketProtocol, SocketSnapshot, SocketStatus};
        let mut app = App::new_test();
        let view = crate::app::connection::test_view("alpha", crate::control::Phase::Up);
        let id = view.profile_id.clone();
        app.set_tunnels_for_test(vec![view], Some(id));
        let render = |app: &App| {
            let mut terminal =
                ratatui::Terminal::new(ratatui::backend::TestBackend::new(70, 10)).unwrap();
            terminal
                .draw(|frame| render_apps(frame, app, frame.area(), Style::default()))
                .unwrap();
            terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(ratatui::buffer::Cell::symbol)
                .collect::<String>()
        };
        let check = |open| {
            Ok(crate::control::apps::Check {
                open,
                closed: Vec::new(),
                stopped: Vec::new(),
            })
        };
        let epoch = app.runtime.apps_epoch;
        app.handle_apps(epoch, check(Vec::new()));
        let out = render(&app);
        assert!(
            out.contains("Checking which apps") && !out.contains("No app is connected"),
            "{out}"
        );
        app.handle_apps(epoch, check(Vec::new()));
        assert!(render(&app).contains("No app is connected anywhere."));

        app.refresh_telemetry();
        let leak = SocketSnapshot {
            pid: 9,
            command: "dropbox".into(),
            local: "192.168.1.5:5000".parse().unwrap(),
            remote: Some("1.1.1.1:443".parse().unwrap()),
            protocol: SocketProtocol::Tcp,
            interface: Some("en0".into()),
            status: Some(SocketStatus::Leak),
        };
        app.handle_apps(app.runtime.apps_epoch, check(vec![leak]));
        assert!(render(&app).contains("dropbox"), "a leak is shown at once");
    }

    #[test]
    fn a_wide_chart_keeps_the_rate_labels() {
        let app = App::new_test();
        let text = stats_line(&app, "0 B", "0 B", 120).to_string();
        assert!(text.contains("UP:") && text.contains("DOWN:"), "{text}");
    }
}
