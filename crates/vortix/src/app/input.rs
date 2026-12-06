//! Keyboard and mouse event handling for the TUI.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::{App, AuthField, FocusedPanel, InputMode, Selection, ToastType};
use crate::app::state::help_max_scroll_for_terminal_height;
use crate::constants;
use crate::control::Phase;
use crate::message::{self, Message, ScrollMove, SelectionMove};

enum ConfirmAction {
    Confirmed,
    Cancelled,
    None,
}

/// The lifecycle action that profile-scoped shortcuts apply to the focused
/// sidebar row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FocusedTunnelAction {
    Connect,
    Cancel,
    Disconnect,
    /// Already stopping; a stuck process is killed without being asked.
    Stopping,
}

/// Classify one focused tunnel without falling back to another active tunnel.
pub(crate) const fn focused_tunnel_action(phase: Option<Phase>) -> FocusedTunnelAction {
    match phase {
        Some(Phase::Stopping) => FocusedTunnelAction::Stopping,
        Some(Phase::Starting | Phase::Waiting { .. } | Phase::AwaitingCredentials) => {
            FocusedTunnelAction::Cancel
        }
        Some(Phase::Up) => FocusedTunnelAction::Disconnect,
        None => FocusedTunnelAction::Connect,
    }
}

/// Shared logic for all Yes/No confirmation dialogs.
fn handle_confirm_keys(key: KeyEvent, confirm_selected: &mut bool) -> ConfirmAction {
    match key.code {
        KeyCode::Tab => {
            *confirm_selected = !*confirm_selected;
            ConfirmAction::None
        }
        KeyCode::Left | KeyCode::Char('h') => {
            *confirm_selected = true;
            ConfirmAction::None
        }
        KeyCode::Right | KeyCode::Char('l') => {
            *confirm_selected = false;
            ConfirmAction::None
        }
        KeyCode::Char('y' | 'Y') => ConfirmAction::Confirmed,
        KeyCode::Char('n' | 'N') | KeyCode::Esc => ConfirmAction::Cancelled,
        KeyCode::Enter => {
            if *confirm_selected {
                ConfirmAction::Confirmed
            } else {
                ConfirmAction::Cancelled
            }
        }
        _ => ConfirmAction::None,
    }
}

impl App {
    /// What a lifecycle shortcut does to the profile at `idx`.
    fn tunnel_action_at(&self, idx: usize) -> FocusedTunnelAction {
        focused_tunnel_action(
            self.runtime
                .profiles
                .get(idx)
                .and_then(|profile| self.tunnel(&profile.id).map(|tunnel| tunnel.phase)),
        )
    }

    /// Apply the sidebar disconnect shortcut to the focused profile only.
    ///
    /// An inactive row is deliberately a no-op: falling back to the engine snapshot
    /// primary here would disconnect a different profile than the one the user
    /// selected.
    fn handle_focused_profile_disconnect(&mut self) {
        let Some(idx) = self.profile_list_state.selected() else {
            return;
        };
        match self.tunnel_action_at(idx) {
            FocusedTunnelAction::Disconnect => {
                self.handle_message(Message::DisconnectProfile { idx });
            }
            FocusedTunnelAction::Cancel => self.handle_message(Message::CancelConnect { idx }),
            FocusedTunnelAction::Connect | FocusedTunnelAction::Stopping => {}
        }
    }

    #[allow(clippy::too_many_lines)]
    pub fn handle_key(&mut self, key: KeyEvent) {
        // 1. Global: Quit
        // Ctrl+C always force-quits.
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            self.handle_message(Message::Quit);
            return;
        }
        // 'q' in normal mode: exit immediately. Active VPN sessions persist.
        if key.code == KeyCode::Char('q')
            && self.input_mode == InputMode::Normal
            && !self.show_config
            && !self.show_action_menu
            && !self.show_bulk_menu
        {
            self.handle_message(Message::Quit);
            return;
        }

        // 2. Dismiss a dashboard toast on Esc. Active overlays own Esc so one
        // keypress always closes the interaction the user is looking at.
        if key.code == KeyCode::Esc
            && self.toast.is_some()
            && self.input_mode == InputMode::Normal
            && !self.show_config
            && !self.show_action_menu
            && !self.show_bulk_menu
        {
            self.toast = None;
            return;
        }

        // 3. Global: Handle Config View - scroll or close
        if self.show_config {
            match key.code {
                KeyCode::Esc | KeyCode::Char('v') => {
                    self.handle_message(Message::CloseOverlay);
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.handle_message(Message::Scroll(ScrollMove::Up));
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.handle_message(Message::Scroll(ScrollMove::Down));
                }
                KeyCode::Home | KeyCode::Char('g') => {
                    self.handle_message(Message::Scroll(ScrollMove::Top));
                }
                KeyCode::End | KeyCode::Char('G') => {
                    self.handle_message(Message::Scroll(ScrollMove::Bottom));
                }
                _ => {} // Ignore other keys
            }
            return;
        }

        // 4. Global: Handle Action Menu
        if self.show_action_menu || self.show_bulk_menu {
            self.handle_action_menu_keys(key);
            return;
        }

        // Handle based on Input Mode
        let input_mode = self.input_mode.clone();
        match input_mode {
            InputMode::Import {
                mut path,
                mut cursor,
            } => {
                self.handle_input_import(key, &mut path, &mut cursor);
                if let InputMode::Import { .. } = self.input_mode {
                    self.input_mode = InputMode::Import { path, cursor };
                }
            }
            InputMode::AuthPrompt {
                profile_id,
                profile_name,
                mut username,
                mut username_cursor,
                mut password,
                mut password_cursor,
                mut otp,
                mut otp_cursor,
                mut focused_field,
                mut save_credentials,
                connect_after,
                static_challenge_prompt,
                mut reveal_secrets,
            } => {
                self.handle_input_auth(
                    key,
                    &profile_id,
                    &profile_name,
                    &mut username,
                    &mut username_cursor,
                    &mut password,
                    &mut password_cursor,
                    &mut otp,
                    &mut otp_cursor,
                    &mut focused_field,
                    &mut save_credentials,
                    connect_after,
                    static_challenge_prompt.as_deref(),
                    &mut reveal_secrets,
                );
                // Update state if still in AuthPrompt mode
                if let InputMode::AuthPrompt { .. } = self.input_mode {
                    self.input_mode = InputMode::AuthPrompt {
                        profile_id,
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
                        static_challenge_prompt,
                        reveal_secrets,
                    };
                }
            }
            InputMode::Help {
                mut scroll,
                mut tab,
            } => {
                let max_scroll = help_max_scroll_for_terminal_height(
                    self.terminal_size.1,
                    crate::ui::help_total_lines(tab, self.terminal_size.0),
                );
                scroll = scroll.min(max_scroll);
                match key.code {
                    KeyCode::Esc | KeyCode::Char('?' | 'q') => {
                        self.handle_message(Message::CloseOverlay);
                    }
                    KeyCode::Tab | KeyCode::BackTab => {
                        // Tab → next, Shift+Tab → previous. Switching
                        // tabs resets scroll because (a) tab content
                        // varies in length and a carried-over scroll
                        // could land outside the new tab's bounds, and
                        // (b) users expect "switching to a new view
                        // shows the top of it." No per-tab scroll
                        // memory.
                        tab = if matches!(key.code, KeyCode::BackTab) {
                            tab.prev()
                        } else {
                            tab.next()
                        };
                        scroll = 0;
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        scroll = scroll.saturating_add(1).min(max_scroll);
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        scroll = scroll.saturating_sub(1);
                    }
                    KeyCode::Char('g') | KeyCode::Home => {
                        scroll = 0;
                    }
                    KeyCode::Char('G') | KeyCode::End => {
                        scroll = max_scroll;
                    }
                    _ => {}
                }
                if let InputMode::Help { .. } = self.input_mode {
                    self.input_mode = InputMode::Help { scroll, tab };
                }
            }
            InputMode::Rename {
                profile_id,
                mut new_name,
                mut cursor,
            } => {
                self.handle_rename_keys(key, &profile_id, &mut new_name, &mut cursor);
                if let InputMode::Rename { .. } = self.input_mode {
                    self.input_mode = InputMode::Rename {
                        profile_id,
                        new_name,
                        cursor,
                    };
                }
            }
            InputMode::ServerPicker {
                profile_id,
                driver,
                mut filter,
                mut cursor,
                mut selected,
            } => {
                let shown = crate::provider::filtered(&self.server_places, &filter).len();
                match key.code {
                    KeyCode::Esc => self.input_mode = InputMode::Normal,
                    KeyCode::Up => selected = selected.saturating_sub(1),
                    KeyCode::Down => selected = (selected + 1).min(shown.saturating_sub(1)),
                    KeyCode::Enter => {
                        let place = crate::provider::filtered(&self.server_places, &filter)
                            .get(selected)
                            .map(|place| place.query.clone());
                        if let Some(place) = place {
                            self.choose_server(profile_id.clone(), &place);
                        }
                    }
                    _ => {
                        Self::handle_text_field_input(key, &mut filter, &mut cursor);
                        selected = 0;
                    }
                }
                if let InputMode::ServerPicker { .. } = self.input_mode {
                    self.input_mode = InputMode::ServerPicker {
                        profile_id,
                        driver,
                        filter,
                        cursor,
                        selected,
                    };
                }
            }
            InputMode::Search {
                mut query,
                mut cursor,
                before,
            } => {
                self.handle_search_keys(key, &mut query, &mut cursor, before.as_ref());
                if let InputMode::Search { .. } = self.input_mode {
                    self.input_mode = InputMode::Search {
                        query,
                        cursor,
                        before,
                    };
                }
            }
            InputMode::ConfirmDelete {
                mut confirm_selected,
                ..
            } => match handle_confirm_keys(key, &mut confirm_selected) {
                ConfirmAction::Confirmed => self.handle_message(Message::ConfirmDelete),
                ConfirmAction::Cancelled => self.handle_message(Message::CloseOverlay),
                ConfirmAction::None => {
                    if let InputMode::ConfirmDelete {
                        confirm_selected: cs,
                        ..
                    } = &mut self.input_mode
                    {
                        *cs = confirm_selected;
                    }
                }
            },
            InputMode::ConfirmSwitch {
                to_profile_id,
                mut confirm_selected,
                ..
            } => match handle_confirm_keys(key, &mut confirm_selected) {
                ConfirmAction::Confirmed => {
                    let idx = self
                        .runtime
                        .profiles
                        .iter()
                        .position(|p| p.id == to_profile_id);
                    if let Some(i) = idx {
                        self.handle_message(Message::SwitchExclusiveAndConnect { idx: i });
                    } else {
                        self.handle_message(Message::CloseOverlay);
                    }
                }
                ConfirmAction::Cancelled => {
                    // A server can push its routes after the tunnel is up;
                    // declining the switch then means taking it down, or it
                    // keeps carrying the traffic.
                    if self.tunnel(&to_profile_id).is_some() {
                        let name = self.profile_display_name(&to_profile_id);
                        self.log(&format!("ACTION: Switch declined; disconnecting '{name}'"));
                        self.send(crate::control::Command::Disconnect(to_profile_id));
                    }
                    self.handle_message(Message::CloseOverlay);
                }
                ConfirmAction::None => {
                    if let InputMode::ConfirmSwitch {
                        confirm_selected: cs,
                        ..
                    } = &mut self.input_mode
                    {
                        *cs = confirm_selected;
                    }
                }
            },
            InputMode::ConfirmDisconnectAll {
                mut confirm_selected,
                ..
            } => match handle_confirm_keys(key, &mut confirm_selected) {
                ConfirmAction::Confirmed => self.handle_message(Message::ConfirmDisconnectAll),
                ConfirmAction::Cancelled => self.handle_message(Message::CloseOverlay),
                ConfirmAction::None => {
                    if let InputMode::ConfirmDisconnectAll {
                        confirm_selected: cs,
                        ..
                    } = &mut self.input_mode
                    {
                        *cs = confirm_selected;
                    }
                }
            },
            InputMode::ConfirmTakeover {
                driver,
                mut confirm_selected,
            } => match handle_confirm_keys(key, &mut confirm_selected) {
                ConfirmAction::Confirmed => {
                    self.input_mode = InputMode::Normal;
                    self.take_over_app(driver);
                }
                ConfirmAction::Cancelled => {
                    self.input_mode = InputMode::Normal;
                    let [stop, uninstall] = crate::mesh::stop_commands(driver);
                    self.show_toast(
                        format!("{driver} can't connect while its app runs. To turn the app off: {stop} && {uninstall}"),
                        ToastType::Info,
                    );
                }
                ConfirmAction::None => {
                    self.input_mode = InputMode::ConfirmTakeover {
                        driver,
                        confirm_selected,
                    };
                }
            },
            InputMode::Action { text, .. } => {
                match key.code {
                    KeyCode::Char('c' | 'C') => {
                        if let Some(link) = crate::ui::overlays::action::link(&text) {
                            self.copy_text(link, "Copied the sign-in link".into());
                        }
                        return;
                    }
                    KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => {
                        self.hidden_action = Some(text);
                    }
                    _ => return,
                }
                self.input_mode = InputMode::Normal;
            }
            InputMode::WhatsNew { from, mut scroll } => {
                let version = crate::constants::APP_VERSION;
                let must_ack = crate::whats_new::needs_action(&from, version);
                match key.code {
                    KeyCode::Down | KeyCode::Char('j') => {
                        let max = crate::ui::overlays::whats_new::max_scroll(
                            &from,
                            self.terminal_size,
                        );
                        scroll = scroll.saturating_add(1).min(max);
                    }
                    KeyCode::Up | KeyCode::Char('k') => scroll = scroll.saturating_sub(1),
                    KeyCode::Char('y' | 'Y') if must_ack => {
                        self.close_whats_new();
                        return;
                    }
                    KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') if !must_ack => {
                        self.close_whats_new();
                        return;
                    }
                    _ if must_ack => self.show_toast(
                        "Do the steps above, then press y. They show again next start until you do.".into(),
                        ToastType::Warning,
                    ),
                    _ => {}
                }
                self.input_mode = InputMode::WhatsNew { from, scroll };
            }
            InputMode::Normal => self.handle_normal_keys(key),
        }
    }

    /// Close the upgrade notes and record that this version has run here.
    fn close_whats_new(&mut self) {
        if let Err(error) =
            crate::whats_new::record(&self.runtime.config_dir, crate::constants::APP_VERSION)
        {
            self.log(&format!(
                "WARN: Could not record the Vortix version: {error}"
            ));
        }
        self.handle_message(Message::CloseOverlay);
    }

    /// Drag selects text, as in a terminal; returns whether the event is used up.
    fn select_with_mouse(&mut self, mouse: crossterm::event::MouseEvent) -> bool {
        use crossterm::event::{MouseButton, MouseEventKind};

        let at = ratatui::layout::Position::new(mouse.column, mouse.row);
        match mouse.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                self.selection = Some(Selection {
                    from: at,
                    to: at,
                    released: false,
                });
                false
            }
            MouseEventKind::Drag(MouseButton::Left) => {
                if let Some(selection) = &mut self.selection {
                    selection.to = at;
                }
                true
            }
            MouseEventKind::Up(MouseButton::Left) => {
                // A click, not a drag: open the link under it, if any.
                if self
                    .selection
                    .is_some_and(|selection| selection.from == selection.to)
                {
                    self.click = Some(at);
                }
                self.selection = self
                    .selection
                    .filter(|selection| selection.from != selection.to)
                    .map(|selection| Selection {
                        released: true,
                        ..selection
                    });
                true
            }
            _ => false,
        }
    }

    pub fn handle_mouse(&mut self, mouse: crossterm::event::MouseEvent) {
        use crossterm::event::{MouseButton, MouseEventKind};

        if self.select_with_mouse(mouse) {
            return;
        }

        // When an overlay is active, only route scroll to the overlay — don't
        // let mouse events pass through to panels behind it.
        if self.input_mode != InputMode::Normal {
            match (&mut self.input_mode, mouse.kind) {
                (InputMode::Help { scroll, tab }, MouseEventKind::ScrollDown) => {
                    let max_scroll = help_max_scroll_for_terminal_height(
                        self.terminal_size.1,
                        crate::ui::help_total_lines(*tab, self.terminal_size.0),
                    );
                    *scroll = (*scroll).min(max_scroll);
                    *scroll = scroll.saturating_add(3).min(max_scroll);
                }
                (InputMode::Help { scroll, tab }, MouseEventKind::ScrollUp) => {
                    let max_scroll = help_max_scroll_for_terminal_height(
                        self.terminal_size.1,
                        crate::ui::help_total_lines(*tab, self.terminal_size.0),
                    );
                    *scroll = (*scroll).min(max_scroll);
                    *scroll = scroll.saturating_sub(3);
                }
                _ => {}
            }
            return;
        }

        if self.show_config {
            match mouse.kind {
                MouseEventKind::ScrollDown => self.scroll_down(),
                MouseEventKind::ScrollUp => self.scroll_up(),
                _ => {}
            }
            return;
        }

        if self.show_action_menu || self.show_bulk_menu {
            return;
        }

        match mouse.kind {
            MouseEventKind::ScrollDown | MouseEventKind::ScrollUp => {
                let hovered = self.panel_at(mouse.column, mouse.row);
                let original = self.focused_panel.clone();
                if let Some(panel) = hovered {
                    self.focused_panel = panel;
                }
                match mouse.kind {
                    MouseEventKind::ScrollDown => {
                        self.handle_message(Message::Scroll(ScrollMove::Down));
                    }
                    MouseEventKind::ScrollUp => {
                        self.handle_message(Message::Scroll(ScrollMove::Up));
                    }
                    _ => unreachable!(),
                }
                self.focused_panel = original;
            }
            MouseEventKind::Down(MouseButton::Left) => {
                if let Some(panel) = self.panel_at(mouse.column, mouse.row) {
                    self.handle_message(Message::FocusPanel(panel.clone()));

                    if matches!(panel, crate::app::FocusedPanel::Sidebar)
                        && !self.runtime.profiles.is_empty()
                    {
                        if let Some(area) = self.panel_areas.get(&crate::app::FocusedPanel::Sidebar)
                        {
                            let inner_y = area.y + 1; // skip top border
                            let inner_h = area.height.saturating_sub(2);
                            if mouse.row >= inner_y && mouse.row < inner_y + inner_h {
                                let row_in_view = (mouse.row - inner_y) as usize;
                                let scroll_offset = self.profile_list_state.offset();
                                let idx = scroll_offset + row_in_view;
                                if idx < self.runtime.profiles.len() {
                                    self.select_profile(idx);
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn handle_input_import(&mut self, key: KeyEvent, path: &mut String, cursor: &mut usize) {
        match key.code {
            KeyCode::Esc => self.handle_message(Message::CloseOverlay),
            KeyCode::Enter => {
                let path_clone = path.clone();
                self.handle_message(Message::Import(path_clone));
            }
            _ => Self::handle_text_field_input(key, path, cursor),
        }
    }
}

/// Compute the next focused field in the auth overlay's tab cycle.
///
/// With `has_otp_field = false` the cycle is Username → Password → `SaveCheckbox` →
/// Username (today's three-control behaviour). With `has_otp_field = true`
/// the cycle is Username → Password → Otp → `SaveCheckbox` → Username.
/// .
fn next_auth_field(
    current: &AuthField,
    key: crossterm::event::KeyCode,
    has_otp_field: bool,
) -> AuthField {
    use crossterm::event::KeyCode;
    let order: &[AuthField] = if has_otp_field {
        &[
            AuthField::Username,
            AuthField::Password,
            AuthField::Otp,
            AuthField::SaveCheckbox,
        ]
    } else {
        &[
            AuthField::Username,
            AuthField::Password,
            AuthField::SaveCheckbox,
        ]
    };
    let Some(idx) = order.iter().position(|f| f == current) else {
        return AuthField::Username;
    };
    let next_idx = match key {
        // Tab / Down advance to the next field (vertical-stack
        // navigation: form rows are stacked top-to-bottom).
        KeyCode::Tab | KeyCode::Down => (idx + 1) % order.len(),
        // Shift+Tab / Up go to the previous field.
        KeyCode::BackTab | KeyCode::Up => (idx + order.len() - 1) % order.len(),
        _ => idx,
    };
    order[next_idx].clone()
}

impl crate::app::App {
    /// Handle keyboard input for the auth credentials overlay.
    ///
    /// When `static_challenge_prompt` is `Some`, the overlay carries a third
    /// (OTP) field bound to `otp` / `otp_cursor` and Tab cycles through four
    /// fields instead of three.
    #[allow(clippy::too_many_arguments)]
    fn handle_input_auth(
        &mut self,
        key: KeyEvent,
        profile_id: &crate::profile::ProfileId,
        _profile_name: &str,
        username: &mut crate::app::state::SecretText,
        username_cursor: &mut usize,
        password: &mut crate::app::state::SecretText,
        password_cursor: &mut usize,
        otp: &mut crate::app::state::SecretText,
        otp_cursor: &mut usize,
        focused_field: &mut AuthField,
        save_credentials: &mut bool,
        connect_after: bool,
        static_challenge_prompt: Option<&str>,
        reveal_secrets: &mut bool,
    ) {
        let has_otp_field = static_challenge_prompt.is_some();
        // Ctrl+R before the character arms: a bare 'r' is a password
        // character and must keep reaching the field.
        if key.code == KeyCode::Char('r') && key.modifiers.contains(KeyModifiers::CONTROL) {
            *reveal_secrets = !*reveal_secrets;
            return;
        }
        match key.code {
            KeyCode::Esc => self.handle_message(Message::CloseOverlay),
            KeyCode::Tab | KeyCode::BackTab | KeyCode::Down | KeyCode::Up => {
                // Vertical-stack navigation: rows are stacked top-to-
                // bottom, so Down/Up move between them; Tab/Shift+Tab
                // mirror that for users with Tab muscle memory. All
                // four wrap around the same Username -> Password ->
                // [Otp ->] SaveCheckbox cycle.
                *focused_field = next_auth_field(focused_field, key.code, has_otp_field);
            }
            KeyCode::Enter => {
                // On SaveCheckbox, toggle the checkbox instead of submitting
                if *focused_field == AuthField::SaveCheckbox {
                    *save_credentials = !*save_credentials;
                    return;
                }
                // Require username/password non-empty.
                if username.is_empty() || password.is_empty() {
                    self.show_toast(
                        "Both username and password are required".to_string(),
                        ToastType::Warning,
                    );
                    return;
                }
                // When this profile declares static-challenge, require OTP.
                // Trim the OTP at submit (covers paste-with-newline).
                let trimmed_otp = crate::app::state::SecretText::from(otp.trim());
                if has_otp_field && trimmed_otp.is_empty() {
                    self.show_toast("OTP required".to_string(), ToastType::Warning);
                    return;
                }
                self.handle_message(Message::AuthSubmit {
                    profile_id: profile_id.clone(),
                    username: username.clone(),
                    password: password.clone(),
                    otp: if has_otp_field {
                        Some(trimmed_otp)
                    } else {
                        None
                    },
                    save: *save_credentials,
                    connect_after,
                });
            }
            KeyCode::Char(' ') if *focused_field == AuthField::SaveCheckbox => {
                *save_credentials = !*save_credentials;
            }
            _ => {
                // Route text editing to the focused field
                let (text, cursor) = match focused_field {
                    AuthField::Username => (username.expose_mut(), username_cursor),
                    AuthField::Password => (password.expose_mut(), password_cursor),
                    AuthField::Otp => (otp.expose_mut(), otp_cursor),
                    AuthField::SaveCheckbox => return, // No text editing on checkbox
                };
                Self::handle_text_field_input(key, text, cursor);
            }
        }
    }

    /// Generic text field input handler for cursor movement and editing.
    ///
    /// `cursor` tracks the **character position** (not byte offset) so that
    /// multi-byte UTF-8 characters (é, ñ, 日本語, emoji) work correctly.
    pub(super) fn handle_text_field_input(key: KeyEvent, text: &mut String, cursor: &mut usize) {
        let char_count = text.chars().count();

        match key.code {
            KeyCode::Left => {
                *cursor = cursor.saturating_sub(1);
            }
            KeyCode::Right => {
                if *cursor < char_count {
                    *cursor += 1;
                }
            }
            KeyCode::Home => {
                *cursor = 0;
            }
            KeyCode::End => {
                *cursor = char_count;
            }
            KeyCode::Backspace => {
                if *cursor > 0 {
                    let byte_idx = text.char_indices().nth(*cursor - 1).map_or(0, |(i, _)| i);
                    text.remove(byte_idx);
                    *cursor -= 1;
                }
            }
            KeyCode::Delete => {
                if *cursor < char_count {
                    let byte_idx = text
                        .char_indices()
                        .nth(*cursor)
                        .map_or(text.len(), |(i, _)| i);
                    text.remove(byte_idx);
                }
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                text.clear();
                *cursor = 0;
            }
            // Ctrl/Alt chords are shortcuts, never text.
            KeyCode::Char(_)
                if key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) => {}
            KeyCode::Char(c) => {
                let byte_idx = text
                    .char_indices()
                    .nth(*cursor)
                    .map_or(text.len(), |(i, _)| i);
                text.insert(byte_idx, c);
                *cursor += 1;
            }
            _ => {}
        }
    }

    fn handle_normal_keys(&mut self, key: KeyEvent) {
        // Tab is reserved for panel navigation (always advances to the
        // next UI panel). Connection Details mirrors the sidebar's
        // current selection — switching which tunnel's details are
        // shown happens via sidebar j/k navigation, not via a hidden
        // Tab interception that swallowed panel-cycle behaviour when
        // 2+ tunnels were active. (Earlier multi-tunnel iteration
        // tried Tab-to-cycle-tunnels-in-Details; that broke panel
        // navigation, so the binding was removed.)

        // `c` on a Connecting row's
        // Connection Details cancels the in-flight connect. Routed before
        // the global `Ctrl+C` handler (Ctrl+C already short-circuited at
        // the top of handle_key) and the panel-specific keys.
        if key.code == KeyCode::Char('c') && self.focused_panel == FocusedPanel::ConnectionDetails {
            if let Some(idx) = self.connection_details_focused_idx() {
                if self.tunnel_action_at(idx) == FocusedTunnelAction::Cancel {
                    self.handle_message(Message::CancelConnect { idx });
                    return;
                }
            }
        }

        match key.code {
            // Global Toggles
            KeyCode::Tab | KeyCode::Char('l') => {
                if self.zoomed_panel.is_none() {
                    self.handle_message(Message::NextPanel);
                }
            }
            KeyCode::BackTab | KeyCode::Char('h') => {
                if self.zoomed_panel.is_none() {
                    self.handle_message(Message::PreviousPanel);
                }
            }

            // Expert Mode: Zoom / Flip
            KeyCode::Char('z') => self.handle_message(Message::ToggleZoom),
            KeyCode::Char('f')
                if matches!(
                    self.focused_panel,
                    FocusedPanel::Chart | FocusedPanel::ConnectionDetails | FocusedPanel::Security
                ) =>
            {
                self.handle_message(Message::ToggleFlip);
            }
            KeyCode::Char('x') => self.handle_message(Message::OpenActionMenu),
            KeyCode::Char('b') => self.handle_message(Message::OpenBulkMenu),
            KeyCode::Char('p') => self.handle_message(Message::ToggleTheme),
            KeyCode::Esc => {
                if self.zoomed_panel.is_some() {
                    self.zoomed_panel = None;
                }
            }

            // Selection keys act only where the selection is shown.
            KeyCode::Home | KeyCode::Char('g') if self.focused_panel == FocusedPanel::Sidebar => {
                self.handle_message(Message::ProfileMove(SelectionMove::First));
            }
            KeyCode::End | KeyCode::Char('G') if self.focused_panel == FocusedPanel::Sidebar => {
                self.handle_message(Message::ProfileMove(SelectionMove::Last));
            }
            KeyCode::PageUp if self.focused_panel == FocusedPanel::Sidebar => {
                let current = self.profile_list_state.selected().unwrap_or(0);
                self.select_profile(current.saturating_sub(constants::PROFILE_LIST_PAGE_SIZE));
            }
            KeyCode::PageDown if self.focused_panel == FocusedPanel::Sidebar => {
                let current = self.profile_list_state.selected().unwrap_or(0);
                self.select_profile(current + constants::PROFILE_LIST_PAGE_SIZE);
            }

            // Quick Actions (always available)
            KeyCode::Char('1') => self.handle_message(Message::QuickConnect(0)),
            KeyCode::Char('2') => self.handle_message(Message::QuickConnect(1)),
            KeyCode::Char('3') => self.handle_message(Message::QuickConnect(2)),
            KeyCode::Char('4') => self.handle_message(Message::QuickConnect(3)),
            KeyCode::Char('5') => self.handle_message(Message::QuickConnect(4)),
            KeyCode::Char('6') => self.handle_message(Message::QuickConnect(5)),
            KeyCode::Char('7') => self.handle_message(Message::QuickConnect(6)),
            KeyCode::Char('8') => self.handle_message(Message::QuickConnect(7)),
            KeyCode::Char('9') => self.handle_message(Message::QuickConnect(8)),
            // On the sidebar, `d` always applies to the focused row. It must
            // never fall through and disconnect a different primary tunnel.
            // Other panels retain the primary/global shortcut.
            KeyCode::Char('d') => {
                if self.focused_panel == FocusedPanel::Sidebar {
                    self.handle_focused_profile_disconnect();
                    return;
                }
                self.handle_message(Message::Disconnect);
            }
            // Uppercase `D` disconnects every tunnel from the sidebar and the
            // primary elsewhere; the message layer asks only when 2+ are up.
            KeyCode::Char('D') => {
                if self.focused_panel == FocusedPanel::Sidebar {
                    self.handle_message(Message::RequestDisconnectAll);
                    return;
                }
                self.handle_message(Message::Disconnect);
            }
            KeyCode::Char('r') => {
                if self.focused_panel == FocusedPanel::Sidebar {
                    self.handle_message(Message::ConnectSelected);
                } else {
                    self.handle_message(Message::Reconnect);
                }
            }
            KeyCode::Char('i') => self.handle_message(Message::OpenImport),
            KeyCode::Char('y') => self.handle_message(Message::CopyIp),

            KeyCode::F(1) => self.handle_message(Message::FocusPanel(FocusedPanel::Sidebar)),
            KeyCode::F(2) => {
                self.handle_message(Message::FocusPanel(FocusedPanel::ConnectionDetails));
            }
            KeyCode::F(3) => self.handle_message(Message::FocusPanel(FocusedPanel::Chart)),
            KeyCode::F(4) => self.handle_message(Message::FocusPanel(FocusedPanel::Security)),
            KeyCode::F(5) => self.handle_message(Message::FocusPanel(FocusedPanel::Logs)),

            KeyCode::Char('K') => self.handle_message(Message::ToggleKillSwitch),
            KeyCode::Char('?') => self.handle_message(Message::OpenHelp),
            KeyCode::Char('/') => self.handle_message(Message::OpenSearch),

            _ => self.handle_panel_keys(key),
        }
    }

    fn handle_panel_keys(&mut self, key: KeyEvent) {
        match self.focused_panel {
            FocusedPanel::Sidebar => match key.code {
                KeyCode::Char('j') | KeyCode::Down => {
                    self.handle_message(Message::ProfileMove(SelectionMove::Next));
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    self.handle_message(Message::ProfileMove(SelectionMove::Prev));
                }
                KeyCode::Delete | KeyCode::Backspace => {
                    self.handle_message(Message::OpenDelete(None));
                }
                KeyCode::Char('c') | KeyCode::Enter => {
                    let Some(idx) = self.profile_list_state.selected() else {
                        return;
                    };
                    match self.tunnel_action_at(idx) {
                        FocusedTunnelAction::Connect => {
                            self.handle_message(Message::ToggleConnect(Some(idx)));
                        }
                        FocusedTunnelAction::Cancel => {
                            self.handle_message(Message::CancelConnect { idx });
                        }
                        FocusedTunnelAction::Disconnect => {
                            self.handle_message(Message::DisconnectProfile { idx });
                        }
                        FocusedTunnelAction::Stopping => {}
                    }
                }
                KeyCode::Char('v') => {
                    if self.profile_list_state.selected().is_some() {
                        self.handle_message(Message::OpenConfig);
                    } else {
                        self.show_toast(
                            "Select a profile to view its config".to_string(),
                            ToastType::Info,
                        );
                    }
                }
                KeyCode::Char('s') => self.handle_message(Message::CycleSortOrder),
                KeyCode::Char('a') => self.handle_message(Message::ManageAuth),
                KeyCode::Char('A') => self.handle_message(Message::ClearAuth),
                KeyCode::Char('R') => self.handle_message(Message::OpenRename),
                KeyCode::Char('S') => self.handle_message(Message::OpenServerPicker),
                _ => {}
            },
            FocusedPanel::Logs => {
                // Activity Log navigation (scroll through log history)
                match key.code {
                    KeyCode::Up | KeyCode::Char('k') => {
                        self.scroll_logs_up();
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        self.scroll_logs_down();
                    }
                    KeyCode::End | KeyCode::Char('G') => {
                        // Jump to end and re-enable auto-scroll
                        self.logs_auto_scroll = true;
                    }
                    KeyCode::Home | KeyCode::Char('g') => {
                        // Jump to start
                        self.logs_auto_scroll = false;
                        self.logs_scroll = 0;
                    }
                    KeyCode::Char('f') => self.handle_message(Message::CycleLogFilter),
                    KeyCode::Char('L') => self.handle_message(Message::ClearLogs),
                    _ => {}
                }
            }
            // The routes and peers on its back side scroll.
            FocusedPanel::ConnectionDetails => match key.code {
                KeyCode::Down | KeyCode::Char('j') => {
                    self.handle_message(Message::Scroll(ScrollMove::Down));
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.handle_message(Message::Scroll(ScrollMove::Up));
                }
                _ => {}
            },
            FocusedPanel::Chart | FocusedPanel::Security => {}
        }
    }

    /// Handle keys when the action menu is open
    fn handle_action_menu_keys(&mut self, key: KeyEvent) {
        let actions = if self.show_bulk_menu {
            message::get_bulk_actions()
        } else {
            message::get_single_actions(&self.focused_panel)
        };
        let action_count = actions.len();

        match key.code {
            KeyCode::Esc | KeyCode::Char('q' | 'x' | 'b') => {
                self.handle_message(Message::CloseOverlay);
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if let Some(current) = self.action_menu_state.selected() {
                    if current > 0 {
                        self.action_menu_state.select(Some(current - 1));
                    } else {
                        self.action_menu_state.select(Some(action_count - 1));
                    }
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if let Some(current) = self.action_menu_state.selected() {
                    if current < action_count - 1 {
                        self.action_menu_state.select(Some(current + 1));
                    } else {
                        self.action_menu_state.select(Some(0));
                    }
                }
            }
            KeyCode::Enter => {
                if let Some(selected) = self.action_menu_state.selected() {
                    if let Some(item) = actions.get(selected) {
                        let msg = item.message.clone();
                        self.show_action_menu = false;
                        self.show_bulk_menu = false;
                        self.handle_message(msg);
                    }
                }
            }
            KeyCode::Char(c) => {
                // Try exact (case-sensitive) match first, fall back to case-insensitive.
                // This allows a/A to be distinct keys while keeping i/I convenience.
                let item = actions
                    .iter()
                    .find(|a| a.key.len() == 1 && a.key.starts_with(c))
                    .or_else(|| {
                        actions.iter().find(|a| {
                            a.key.len() == 1
                                && a.key
                                    .chars()
                                    .next()
                                    .is_some_and(|kc| kc.eq_ignore_ascii_case(&c))
                        })
                    });
                if let Some(item) = item {
                    let msg = item.message.clone();
                    self.show_action_menu = false;
                    self.show_bulk_menu = false;
                    self.handle_message(msg);
                }
            }
            KeyCode::Delete | KeyCode::Backspace => {
                if let Some(item) = actions.iter().find(|a| a.key == "Del") {
                    let msg = item.message.clone();
                    self.show_action_menu = false;
                    self.show_bulk_menu = false;
                    self.handle_message(msg);
                }
            }
            _ => {}
        }
    }

    fn handle_rename_keys(
        &mut self,
        key: KeyEvent,
        profile_id: &crate::profile::ProfileId,
        new_name: &mut String,
        cursor: &mut usize,
    ) {
        match key.code {
            KeyCode::Esc => {
                self.input_mode = InputMode::Normal;
            }
            KeyCode::Enter => {
                let trimmed = new_name.trim().to_string();
                if trimmed.is_empty() {
                    self.show_toast("Type a name first.".to_string(), ToastType::Warning);
                    return;
                }
                self.rename_profile_by_id(profile_id, &trimmed);
                self.input_mode = InputMode::Normal;
            }
            _ => Self::handle_text_field_input(key, new_name, cursor),
        }
    }

    fn handle_search_keys(
        &mut self,
        key: KeyEvent,
        query: &mut String,
        cursor: &mut usize,
        before: Option<&crate::profile::ProfileId>,
    ) {
        match key.code {
            KeyCode::Esc => {
                self.apply_search_filter("", before);
                self.input_mode = InputMode::Normal;
            }
            KeyCode::Enter => self.input_mode = InputMode::Normal,
            KeyCode::Backspace | KeyCode::Delete | KeyCode::Char(_) => {
                Self::handle_text_field_input(key, query, cursor);
                self.apply_search_filter(query, before);
            }
            _ => Self::handle_text_field_input(key, query, cursor),
        }
    }

    /// Select the first profile matching `query`; an empty query goes back to
    /// the selection from `before` the search.
    pub(crate) fn apply_search_filter(
        &mut self,
        query: &str,
        before: Option<&crate::profile::ProfileId>,
    ) {
        if query.is_empty() {
            self.search_match_count = self.runtime.profiles.len();
            if let Some(index) = before.and_then(|id| self.profile_index(id)) {
                self.select_profile(index);
            }
            return;
        }
        let lower = query.to_lowercase();
        let matches: Vec<usize> = self
            .runtime
            .profiles
            .iter()
            .enumerate()
            .filter(|(_, p)| p.name.to_lowercase().contains(&lower))
            .map(|(i, _)| i)
            .collect();
        self.search_match_count = matches.len();
        if let Some(&first) = matches.first() {
            self.select_profile(first);
        }
    }
}
