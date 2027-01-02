mod chart;
mod connection_details;
mod header;
mod logs;
mod security;
mod sidebar;

use super::helpers::centered_rect;
use super::helpers::Buttons;
use crate::app::{App, FocusedPanel, InputMode};
use crate::{constants, message, ui::theme};
use ratatui::{
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::Paragraph,
    Frame,
};
use unicode_width::UnicodeWidthStr;

/// Render the dashboard view
pub fn render(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    app.buttons.clear();

    if area.width < constants::MIN_TERMINAL_WIDTH || area.height < constants::MIN_TERMINAL_HEIGHT {
        let msg = format!(
            "Terminal too small ({}\u{00d7}{})\nResize to at least {}\u{00d7}{}",
            area.width,
            area.height,
            constants::MIN_TERMINAL_WIDTH,
            constants::MIN_TERMINAL_HEIGHT,
        );
        frame.render_widget(
            Paragraph::new(msg)
                .alignment(Alignment::Center)
                .style(Style::default().fg(theme::current().accent_primary)),
            centered_rect(80, 30, area),
        );
        return;
    }

    // Header, content, footer.
    let chunks = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .split(area);

    header::render(frame, app, chunks[0]);
    app.buttons = super::footer::render_dashboard(frame, app, chunks[2]);

    // Sidebar (profiles over details) | workspace.
    let main_layout = Layout::horizontal([Constraint::Percentage(32), Constraint::Percentage(68)])
        .split(chunks[1]);

    // Sidebar: Profiles (Top) | Connection Details (Bottom)
    let sidebar_layout = Layout::vertical([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(main_layout[0]);

    sidebar::render(frame, app, sidebar_layout[0]);
    render_animated_panel(
        frame,
        app,
        &FocusedPanel::ConnectionDetails,
        sidebar_layout[1],
        |f, a, r| {
            connection_details::render(f, a, r);
        },
    );

    // Right Workspace: Top (Chart) | Bottom (Security + Logs)
    let workspace_chunks =
        Layout::vertical([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(main_layout[1]);

    render_animated_panel(
        frame,
        app,
        &FocusedPanel::Chart,
        workspace_chunks[0],
        |f, a, r| {
            chart::render(f, a, r);
        },
    );

    // Bottom Dash: Left (Security Guard) | Right (Event Log).
    // 27 columns keeps an IPv4 address whole in the Guard at 80 columns.
    let dash_chunks = Layout::horizontal([Constraint::Min(27), Constraint::Percentage(60)])
        .split(workspace_chunks[1]);

    render_animated_panel(
        frame,
        app,
        &FocusedPanel::Security,
        dash_chunks[0],
        |f, a, r| {
            security::render(f, a, r);
        },
    );
    logs::render(frame, app, dash_chunks[1]);

    // Register Click Areas
    app.panel_areas
        .insert(crate::app::FocusedPanel::Sidebar, sidebar_layout[0]);
    app.panel_areas.insert(
        crate::app::FocusedPanel::ConnectionDetails,
        sidebar_layout[1],
    );
    app.panel_areas
        .insert(crate::app::FocusedPanel::Chart, workspace_chunks[0]);
    app.panel_areas
        .insert(crate::app::FocusedPanel::Security, dash_chunks[0]);
    app.panel_areas
        .insert(crate::app::FocusedPanel::Logs, dash_chunks[1]);

    render_zoomed(frame, app);
    if app.no_popup_open() {
        let hints = panel_hint_buttons(frame, app);
        app.buttons.extend(hints);
    }
    render_overlays(frame, app);
}

/// Keys a panel shows are buttons too: its `[f]`, where `border_hint` draws
/// it, and the `[i]` of an empty dashboard. The press focuses the panel and
/// the release presses the key.
fn panel_hint_buttons(frame: &mut Frame, app: &App) -> Buttons {
    let buffer: &ratatui::buffer::Buffer = frame.buffer_mut();
    let drawn =
        |place: Rect| -> String { place.positions().map(|at| buffer[at].symbol()).collect() };
    let flips = [
        constants::FLIP_WHY_HINT,
        constants::FLIP_APPS_HINT,
        constants::FLIP_ROUTES_HINT,
        constants::FLIP_BACK_HINT,
    ];
    let mut buttons = Vec::new();
    for area in app.panel_areas.values() {
        let flip = flips.iter().find_map(|hint| {
            let width = u16::try_from(hint.width()).ok()?;
            let place = Rect::new(
                area.right().checked_sub(width + 1)?,
                area.bottom().checked_sub(1)?,
                width,
                1,
            );
            (drawn(place) == *hint).then_some(place)
        });
        buttons.extend(flip.zip(crate::ui::helpers::key_event("f")));
        if app.runtime.profiles.is_empty() {
            let add = area
                .rows()
                .flat_map(Rect::positions)
                .filter(|&at| buffer[at].symbol() == "[")
                .map(|at| Rect::new(at.x, at.y, 3, 1).intersection(*area))
                .find(|&place| drawn(place) == "[i]");
            buttons.extend(add.zip(crate::ui::helpers::key_event("i")));
        }
    }
    buttons
}

/// The zoomed panel, drawn over the dashboard.
fn render_zoomed(frame: &mut Frame, app: &mut App) {
    let Some(panel) = app.zoomed_panel.clone() else {
        return;
    };
    let zoom_area = centered_rect(90, 90, frame.area());
    crate::ui::helpers::clear_area(frame, zoom_area);
    // Clicks reach only the zoomed panel.
    app.panel_areas.clear();
    app.panel_areas.insert(panel.clone(), zoom_area);

    match panel {
        FocusedPanel::Sidebar => sidebar::render(frame, app, zoom_area),
        FocusedPanel::ConnectionDetails => {
            render_animated_panel(frame, app, &panel, zoom_area, connection_details::render);
        }
        FocusedPanel::Chart => {
            render_animated_panel(frame, app, &panel, zoom_area, chart::render);
        }
        FocusedPanel::Security => {
            render_animated_panel(frame, app, &panel, zoom_area, security::render);
        }
        FocusedPanel::Logs => logs::render(frame, app, zoom_area),
    }
}

/// Compute a horizontally-narrowed rect for the card-flip animation.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn animated_rect(area: Rect, width_ratio: f32) -> Rect {
    if area.width == 0 || area.height == 0 {
        return area;
    }
    let mut new_width = (f32::from(area.width) * width_ratio).max(1.0) as u16;
    if new_width > area.width {
        new_width = area.width;
    }
    let x_offset = (area.width.saturating_sub(new_width)) / 2;
    Rect::new(area.x + x_offset, area.y, new_width, area.height)
}

/// Render a panel with optional flip animation (horizontal card-flip effect).
fn render_animated_panel(
    frame: &mut Frame,
    app: &App,
    panel: &FocusedPanel,
    area: Rect,
    render_fn: impl FnOnce(&mut Frame, &App, Rect),
) {
    if let Some(state) = app.flip_states.get(panel) {
        if state.is_animating() {
            crate::ui::helpers::clear_area(frame, area);
            let narrow = animated_rect(area, state.width_ratio());
            if narrow.width >= constants::FLIP_ANIMATION_MIN_WIDTH {
                render_fn(frame, app, narrow);
            } else {
                let edge = Paragraph::new(Line::from(Span::raw("│"))).alignment(Alignment::Center);
                frame.render_widget(edge, narrow);
            }
            return;
        }
    }
    render_fn(frame, app, area);
}

fn render_overlays(frame: &mut Frame, app: &mut App) {
    // An open popup takes the clicks: only its own buttons stay.
    if app.input_mode != InputMode::Normal {
        app.buttons.clear();
    }
    match &app.input_mode {
        InputMode::Import { path, cursor } => {
            app.buttons = super::overlays::import::render(frame, path, *cursor);
        }
        InputMode::ConfirmDelete {
            name,
            confirm_selected,
            ..
        } => app.buttons = render_delete_confirm(frame, name, *confirm_selected),
        InputMode::AuthPrompt {
            profile_name,
            username,
            username_cursor,
            password,
            password_cursor,
            otp,
            otp_cursor,
            focused_field,
            save_credentials,
            connect_after,
            reveal_secrets,
            static_challenge_prompt,
            ..
        } => {
            app.buttons = super::overlays::auth::render(
                frame,
                profile_name,
                username,
                *username_cursor,
                password,
                *password_cursor,
                otp,
                *otp_cursor,
                focused_field,
                *save_credentials,
                *connect_after,
                static_challenge_prompt.as_deref(),
                *reveal_secrets,
            );
        }
        InputMode::Rename {
            new_name, cursor, ..
        } => app.buttons = super::overlays::rename::render(frame, new_name, *cursor),
        InputMode::Help { scroll, tab } => {
            app.buttons = super::overlays::help::render(frame, *scroll, *tab);
        }
        InputMode::Search { query, cursor, .. } => {
            super::overlays::search::render(frame, app, query, *cursor, app.runtime.profiles.len());
        }
        InputMode::ConfirmSwitch {
            current_id,
            to_name,
            shared,
            confirm_selected,
            ..
        } => {
            app.buttons =
                render_switch_confirm(frame, app, current_id, shared, to_name, *confirm_selected);
        }
        InputMode::ConfirmDisconnectAll {
            count,
            confirm_selected,
        } => app.buttons = render_disconnect_all_confirm(frame, *count, *confirm_selected),
        InputMode::Action { text, .. } => {
            app.buttons = super::overlays::action::render(frame, text);
        }
        InputMode::ConfirmTakeover {
            driver,
            confirm_selected,
        } => app.buttons = render_takeover_confirm(frame, *driver, *confirm_selected),
        InputMode::WhatsNew { from, scroll } => {
            app.buttons = super::overlays::whats_new::render(frame, from, *scroll);
        }
        InputMode::Normal => {}
    }

    if app.show_config {
        let buttons = super::overlays::config_viewer::render(frame, app);
        app.buttons.extend(buttons);
    }

    if app.show_action_menu || app.show_bulk_menu {
        let (actions, title) = if app.show_bulk_menu {
            (message::get_bulk_actions(), "Bulk Actions")
        } else {
            (message::get_single_actions(&app.focused_panel), "Actions")
        };

        app.buttons = super::overlays::action_menu::render(
            frame,
            &actions,
            &mut app.action_menu_state,
            title,
        );
    }
}

/// The overlay confirming a profile deletion.
fn render_delete_confirm(frame: &mut Frame, name: &str, confirm_selected: bool) -> Buttons {
    use super::overlays::confirm_dialog::{self, ConfirmDialogConfig};

    let dialog_w: u16 = 50;
    let prefix = "Are you sure you want to delete ";
    let name_budget = confirm_dialog::text_width(frame.area().width, dialog_w)
        .saturating_sub(prefix.len() + 1)
        .max(3);
    let truncated = crate::ui::helpers::truncate_to_width(name, name_budget);

    confirm_dialog::render(
        frame,
        ConfirmDialogConfig {
            title: " Confirm Deletion ",
            body: vec![
                Line::from(""),
                Line::from(vec![
                    Span::raw(prefix),
                    Span::styled(
                        truncated,
                        Style::default()
                            .fg(theme::current().accent_primary)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw("?"),
                ]),
            ],
            border_color: theme::current().error,
            confirm_selected,
            choices: confirm_dialog::yes_no("Delete"),
            width: dialog_w,
            height: 7,
        },
    )
}

/// The overlay offering to stop a mesh vendor's own app so Vortix runs it.
fn render_takeover_confirm(
    frame: &mut Frame,
    driver: crate::mesh::MeshDriver,
    confirm_selected: bool,
) -> Buttons {
    use super::overlays::confirm_dialog::{self, ConfirmDialogConfig};
    let text = |line: String| Line::from(Span::raw(line));
    let [install, start] = crate::mesh::restore_commands(driver);
    let title = format!(" The {driver} app is running ");
    confirm_dialog::render(
        frame,
        ConfirmDialogConfig {
            title: &title,
            body: vec![
                Line::from(""),
                text(format!("Only one {driver} can run at a time.")),
                text(format!("Vortix will turn off the app's {driver} and run")),
                text("your network itself.".into()),
                Line::from(""),
                text("To use the app again later: disconnect here, then".into()),
                text(format!("{install} &&")),
                text(start),
            ],
            border_color: theme::current().warning,
            confirm_selected,
            choices: confirm_dialog::yes_no("Turn off the app"),
            width: 56,
            height: 14,
        },
    )
}

/// The overlay confirming that every active tunnel should come down.
fn render_disconnect_all_confirm(
    frame: &mut Frame,
    count: usize,
    confirm_selected: bool,
) -> Buttons {
    use super::overlays::confirm_dialog::{self, ConfirmDialogConfig};

    // Shift+D from the sidebar
    // with N>1 active tunnels opens this confirm dialog before
    // tearing them all down.
    confirm_dialog::render(
        frame,
        ConfirmDialogConfig {
            title: " Disconnect All ",
            body: vec![
                Line::from(""),
                Line::from(vec![
                    Span::styled(
                        "Disconnect all ",
                        Style::default().fg(theme::current().text_secondary),
                    ),
                    Span::styled(
                        count.to_string(),
                        Style::default()
                            .fg(theme::current().warning)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        " tunnels?",
                        Style::default().fg(theme::current().text_secondary),
                    ),
                ]),
            ],
            border_color: theme::current().warning,
            confirm_selected,
            choices: confirm_dialog::yes_no("Disconnect all"),
            width: 50,
            height: 7,
        },
    )
}

/// The dialog offering to switch to a profile that conflicts with a running
/// tunnel: both want all traffic, or both want the same networks.
fn render_switch_confirm(
    frame: &mut Frame,
    app: &App,
    current_id: &crate::profile::ProfileId,
    shared: &[crate::cidr::Cidr],
    to_name: &str,
    confirm_selected: bool,
) -> Buttons {
    use super::overlays::confirm_dialog::{self, ConfirmDialogConfig};

    let inner_width = confirm_dialog::text_width(frame.area().width, 64);
    let current = app.profile_display_name(current_id);
    let fit = |text: &str, prefix: &str| {
        crate::ui::helpers::truncate_to_width(text, inner_width.saturating_sub(prefix.width()))
    };
    let muted = Style::default().fg(theme::current().text_secondary);
    // Up to two networks inline; the rest collapse into "+N more".
    let what = if shared.is_empty() {
        "all your internet traffic.".to_owned()
    } else {
        let head = shared
            .iter()
            .take(2)
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let tail = if shared.len() > 2 {
            format!(", +{} more", shared.len() - 2)
        } else {
            String::new()
        };
        format!("{}{tail}", fit(&head, &tail))
    };
    let to_line = if shared.is_empty() {
        " also wants to handle"
    } else {
        " also wants to carry"
    };
    confirm_dialog::render(
        frame,
        ConfirmDialogConfig {
            title: " Already connected ",
            body: vec![
                Line::from(vec![
                    Span::styled(
                        fit(to_name, to_line),
                        Style::default().fg(theme::current().success),
                    ),
                    Span::styled(to_line, muted),
                ]),
                Line::from(Span::styled(
                    what,
                    if shared.is_empty() {
                        muted
                    } else {
                        Style::default().fg(theme::current().warning)
                    },
                )),
                Line::from(""),
                Line::from(vec![
                    Span::styled(
                        "[Y] Switch — disconnect ",
                        Style::default()
                            .fg(theme::current().warning)
                            .add_modifier(ratatui::style::Modifier::BOLD),
                    ),
                    Span::styled(
                        fit(&current, "[Y] Switch — disconnect "),
                        Style::default().fg(theme::current().accent_primary),
                    ),
                ]),
                Line::from(vec![
                    Span::styled("[Esc] Cancel — keep ", muted),
                    Span::styled(
                        fit(&current, "[Esc] Cancel — keep "),
                        Style::default().fg(theme::current().accent_primary),
                    ),
                ]),
            ],
            border_color: theme::current().warning,
            confirm_selected,
            choices: confirm_dialog::yes_no("Switch"),
            width: 64,
            height: 10,
        },
    )
}

/// A panel drawn into a `width`×`height` test terminal, one text line per row.
#[cfg(test)]
pub(super) fn render_to_string(
    width: u16,
    height: u16,
    draw: impl FnOnce(&mut Frame, Rect),
) -> String {
    let mut terminal = ratatui::Terminal::new(ratatui::backend::TestBackend::new(width, height))
        .expect("terminal");
    terminal
        .draw(|frame| draw(frame, Rect::new(0, 0, width, height)))
        .expect("draw");
    let buffer = terminal.backend().buffer();
    (0..height)
        .map(|y| {
            (0..width)
                .map(|x| buffer[(x, y)].symbol())
                .collect::<String>()
                + "\n"
        })
        .collect()
}

#[cfg(test)]
mod overlay_tests {
    use super::*;
    use ratatui::{backend::TestBackend, Terminal};

    fn render(app: &mut App) -> String {
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        terminal.draw(|frame| render_overlays(frame, app)).unwrap();
        terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect()
    }

    /// The offer to turn off the vendor's app names it, says how to bring it
    /// back, and fits at 80×24.
    #[test]
    fn the_take_over_offer_is_whole() {
        let mut app = App::new_test();
        app.input_mode = InputMode::ConfirmTakeover {
            driver: crate::mesh::MeshDriver::NetBird,
            confirm_selected: true,
        };
        let screen = render(&mut app);
        for text in [
            "The NetBird app is running",
            "Only one NetBird can run at a time.",
            "sudo netbird service install &&",
            "sudo netbird service start",
            "Turn off the app",
        ] {
            assert!(screen.contains(text), "{text}: {screen}");
        }
    }

    /// A click on the shortened link in the sign-in dialog finds the whole
    /// link; a click beside it finds none.
    #[test]
    fn a_click_on_a_shortened_link_finds_the_whole_link() {
        let mut app = App::new_test();
        let link = format!(
            "https://spider.example.com/oauth2/auth?state={}",
            "x".repeat(250)
        );
        app.input_mode = InputMode::Action {
            profile_id: crate::profile::ProfileId::new("work"),
            text: format!("Sign in to 'work' (within 5 min).\n\n{link}"),
        };
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        let frame = terminal
            .draw(|frame| render_overlays(frame, &mut app))
            .unwrap();
        let buffer = frame.buffer.clone();
        let (x, y) = (0..24u16)
            .flat_map(|y| (0..80u16).map(move |x| (x, y)))
            .find(|&(x, y)| buffer[(x, y)].symbol() == "h" && buffer[(x + 1, y)].symbol() == "t")
            .expect("the link is on screen");
        let on_link = ratatui::layout::Position::new(x + 10, y);
        assert_eq!(app.link_at(&buffer, on_link), Some(link));
        assert!(buffer[(x + 10, y)]
            .modifier
            .contains(ratatui::style::Modifier::UNDERLINED));
        assert_eq!(
            app.link_at(&buffer, ratatui::layout::Position::new(x, y + 2)),
            None
        );
    }

    /// A link in text loses trailing punctuation; one that runs into a
    /// panel's edge may wrap, so a click on it opens nothing.
    #[test]
    fn a_clicked_link_is_trimmed_and_never_guessed() {
        let app = App::new_test();
        let row = |text: &str| {
            let mut buffer =
                ratatui::buffer::Buffer::empty(ratatui::layout::Rect::new(0, 0, 40, 1));
            buffer.set_string(0, 0, text, ratatui::style::Style::default());
            buffer
        };
        let at = ratatui::layout::Position::new(10, 0);
        assert_eq!(
            app.link_at(&row("see (https://x.io/a). ok"), at),
            Some("https://x.io/a".into())
        );
        assert_eq!(app.link_at(&row("go https://x.io/a/b/c│"), at), None);
        assert_eq!(
            app.link_at(&row("go https://x.io/abcdefghijklmnopqrstuvwxyz0"), at),
            None
        );
    }

    /// The sign-in wait is the standard dialog at 80×24: a long link shows on
    /// one shortened line, a code after it in full, and `c` copies the link
    /// while the dialog stays.
    #[test]
    fn a_sign_in_wait_is_a_normal_dialog_that_copies_its_link() {
        let mut app = App::new_test();
        let link = format!(
            "https://spider.example.com/oauth2/auth?state={}",
            "x".repeat(250)
        );
        let text = format!(
            "Sign in to 'work': open this link in a browser on this computer (within 5 min).\n\n{link} and enter the code AB12"
        );
        app.input_mode = InputMode::Action {
            profile_id: crate::profile::ProfileId::new("work"),
            text: text.clone(),
        };
        let screen = render(&mut app);
        for shown in [
            "Waiting for you",
            "https://spider.example.com/oauth2",
            "…",
            "enter the code AB12",
            "[C] Copy link",
            "[Esc] Hide",
            "keeps waiting",
        ] {
            assert!(screen.contains(shown), "{shown}: {screen}");
        }
        let rows: Vec<String> = screen
            .chars()
            .collect::<Vec<_>>()
            .chunks(80)
            .map(|row| row.iter().collect())
            .collect();
        assert!(
            rows.iter().all(|row| !row.starts_with("https://")),
            "not full width"
        );
        assert!(screen.matches('x').count() < 250, "the link is shortened");

        let narrow = crate::ui::dashboard::render_to_string(60, 24, |frame, _| {
            crate::ui::overlays::action::render(frame, &text);
        });
        assert!(
            narrow.contains("enter the code AB12"),
            "wraps to a narrow terminal: {narrow}"
        );

        app.handle_key(crossterm::event::KeyEvent::from(
            crossterm::event::KeyCode::Char('c'),
        ));
        assert!(
            matches!(app.input_mode, InputMode::Action { .. }),
            "the dialog stays"
        );
        assert!(app
            .toast
            .as_ref()
            .is_some_and(|toast| toast.message.contains("sign-in link")));
    }

    /// Every action label shows whole, also when no key is three characters.
    #[test]
    fn the_action_menus_show_every_label_whole() {
        let mut app = App::new_test();
        app.handle_message(crate::message::Message::OpenBulkMenu);
        let screen = render(&mut app);
        assert!(
            screen.contains("Disconnect All │"),
            "off the border: {screen}"
        );
        assert!(
            screen.contains("┌ Bulk Actions ─"),
            "padded like every title: {screen}"
        );
        for panel in [
            FocusedPanel::Logs,
            FocusedPanel::ConnectionDetails,
            FocusedPanel::Sidebar,
        ] {
            app.show_bulk_menu = false;
            app.focused_panel = panel.clone();
            app.handle_message(crate::message::Message::OpenActionMenu);
            let screen = render(&mut app);
            for item in crate::message::get_single_actions(&panel) {
                assert!(screen.contains(item.label), "{}: {screen}", item.label);
            }
        }
    }

    /// A long profile name in the sign-in form is shortened inside its border
    /// and still says which protocol is asking.
    #[test]
    fn a_long_name_in_the_sign_in_form_stays_inside_it() {
        let mut app = App::new_test();
        app.input_mode = InputMode::AuthPrompt {
            profile_id: crate::profile::ProfileId::new("p"),
            profile_name: "us-east-corporate-gateway-with-a-very-long-profile-name".into(),
            username: crate::app::state::SecretText::default(),
            username_cursor: 0,
            password: crate::app::state::SecretText::default(),
            password_cursor: 0,
            otp: crate::app::state::SecretText::default(),
            otp_cursor: 0,
            focused_field: crate::app::AuthField::Username,
            save_credentials: true,
            connect_after: true,
            static_challenge_prompt: None,
            reveal_secrets: false,
        };
        let screen = render(&mut app);
        assert!(screen.contains("us-east-corporate"), "{screen}");
        assert!(screen.contains("·  OpenVPN"), "{screen}");
    }

    /// No dialog's text touches its side borders, at 80 columns or 60.
    #[test]
    fn dialog_text_keeps_off_the_borders() {
        let long = "a-profile-name-far-too-long-for-any-dialog-to-show-whole";
        let modes = [
            InputMode::ConfirmDelete {
                profile_id: crate::profile::ProfileId::new("p"),
                name: long.into(),
                confirm_selected: true,
            },
            switch(long, long, vec!["10.250.0.0/24".parse().unwrap()]),
            InputMode::Action {
                profile_id: crate::profile::ProfileId::new("work"),
                text: format!("Sign in to '{long}' (within 5 min).\n\nhttps://example.com/{long}"),
            },
            InputMode::ConfirmDisconnectAll {
                count: 3,
                confirm_selected: true,
            },
        ];
        for mode in modes {
            for width in [80, 60] {
                let mut app = App::new_test();
                app.input_mode = mode.clone();
                let screen =
                    render_to_string(width, 24, |frame, _| render_overlays(frame, &mut app));
                for row in screen.lines().filter(|row| row.matches('│').count() == 2) {
                    let inside = row.trim().trim_matches('│');
                    assert!(
                        inside.starts_with(' ') && inside.ends_with(' '),
                        "{width}: {row}\n{screen}"
                    );
                }
            }
        }
    }

    /// The sign-in form drops its last key hints whole in a narrow terminal,
    /// never cutting one, and keeps Enter and Esc.
    #[test]
    fn the_sign_in_hints_drop_whole_when_narrow() {
        let mut app = App::new_test();
        app.input_mode = InputMode::AuthPrompt {
            profile_id: crate::profile::ProfileId::new("p"),
            profile_name: "work".into(),
            username: crate::app::state::SecretText::default(),
            username_cursor: 0,
            password: crate::app::state::SecretText::default(),
            password_cursor: 0,
            otp: crate::app::state::SecretText::default(),
            otp_cursor: 0,
            focused_field: crate::app::AuthField::Username,
            save_credentials: true,
            connect_after: true,
            static_challenge_prompt: None,
            reveal_secrets: false,
        };
        for width in 40..=80 {
            let screen = render_to_string(width, 24, |frame, _| render_overlays(frame, &mut app));
            for hint in crate::constants::TITLE_AUTH_FOOTER.trim().split("  ") {
                let key = hint.split(']').next().unwrap();
                assert_eq!(
                    screen.contains(key),
                    screen.contains(hint),
                    "{width}: {screen}"
                );
            }
            assert!(screen.contains("[Esc] Cancel"), "{width}: {screen}");
        }
    }

    /// Scrolling the upgrade notes stops at their last line, so the popup
    /// never scrolls into blank space and `k` answers at once.
    #[test]
    fn the_upgrade_notes_stop_scrolling_at_their_end() {
        let mut app = App::new_test();
        app.terminal_size = (80, 24);
        app.input_mode = InputMode::WhatsNew {
            from: "0.4.3".into(),
            scroll: 0,
        };
        for _ in 0..200 {
            app.handle_key(crossterm::event::KeyEvent::from(
                crossterm::event::KeyCode::Char('j'),
            ));
        }
        let screen = render_to_string(80, 24, |frame, _| render_overlays(frame, &mut app));
        assert!(screen.contains("Full changelog"), "{screen}");
        let InputMode::WhatsNew { scroll, .. } = app.input_mode else {
            panic!("closed");
        };
        assert!(scroll < 200, "{scroll}");
    }

    /// Every dialog writes its keys as `[Key] Action`.
    #[test]
    fn dialog_key_hints_share_one_style() {
        let mut app = App::new_test();
        app.input_mode = InputMode::Rename {
            profile_id: crate::profile::ProfileId::new("p"),
            new_name: "work".into(),
            cursor: 4,
        };
        let screen = render(&mut app);
        assert!(screen.contains("[Enter] Rename  [Esc] Cancel"), "{screen}");
        app.input_mode = InputMode::Normal;
        app.show_toast("Saved".into(), crate::app::state::ToastType::Info);
        let screen = crate::ui::dashboard::render_to_string(80, 24, |frame, _| {
            crate::ui::overlays::toast::render(frame, &app);
        });
        assert!(screen.contains("[Esc] Dismiss"), "{screen}");
    }

    fn switch(current: &str, to: &str, shared: Vec<crate::cidr::Cidr>) -> InputMode {
        InputMode::ConfirmSwitch {
            current_id: crate::profile::ProfileId::new(current),
            to_profile_id: crate::profile::ProfileId::new(to),
            to_name: to.to_string(),
            shared,
            confirm_selected: true,
        }
    }

    #[test]
    fn a_full_tunnel_conflict_offers_only_switch_or_cancel() {
        let mut app = App::new_test();
        app.input_mode = switch(
            "existing-primary-profile-with-a-deliberately-long-name",
            "incoming-primary-profile-with-a-deliberately-long-name",
            Vec::new(),
        );
        let output = render(&mut app);
        assert!(output.contains("existing-primary"), "{output}");
        assert!(output.contains("incoming-primary"), "{output}");
        assert!(output.contains("all your internet traffic"), "{output}");
        assert!(output.contains("[Y] Switch — disconnect"), "{output}");
        assert!(output.contains("[Esc] Cancel — keep"), "{output}");
        assert!(!output.contains("Keep both"), "{output}");
    }

    /// Both conflicts are the same choice, so they share one dialog; only the
    /// line saying what is contended differs.
    #[test]
    fn a_network_conflict_names_the_networks_in_the_same_dialog() {
        let mut app = App::new_test();
        app.input_mode = switch("held", "wg07", vec!["10.250.0.0/24".parse().unwrap()]);
        let output = render(&mut app);
        assert!(output.contains("also wants to carry"), "{output}");
        assert!(output.contains("10.250.0.0/24"), "{output}");
        assert!(output.contains("[Y] Switch — disconnect"), "{output}");
        assert!(output.contains("[Esc] Cancel — keep"), "{output}");
        assert!(!output.contains("Route Overlap"), "{output}");
    }

    #[test]
    fn long_names_and_many_networks_stay_within_the_dialog() {
        let mut app = App::new_test();
        app.input_mode = switch(
            "existing-profile-with-a-name-that-is-far-too-long-for-the-dialog",
            "incoming-profile-with-an-equally-long-human-readable-name",
            [
                "2001:db8:1234:5678:90ab:cdef:1234:5678/128",
                "2001:db8:ffff:eeee:dddd:cccc:bbbb:aaaa/128",
                "2001:db8:1::/64",
                "2001:db8:2::/64",
                "2001:db8:3::/64",
            ]
            .iter()
            .map(|cidr| cidr.parse().unwrap())
            .collect(),
        );
        let output = render(&mut app);
        assert!(output.contains("…"), "{output}");
        assert!(output.contains("+3 more"), "{output}");
        assert!(output.contains("[Y] Switch"), "{output}");
        assert!(output.contains("[N] Cancel"), "{output}");
    }
}
