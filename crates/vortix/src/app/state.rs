//! TUI state: focus, input modes, toasts.

use crate::cidr::Cidr;
use crate::profile::ProfileId;
use std::fmt;
use std::ops::Deref;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Duration for toast notifications to remain visible.
pub const DISMISS_DURATION: Duration = Duration::from_secs(4);
const WARNING_DISMISS_DURATION: Duration = Duration::from_secs(6);
const ERROR_DISMISS_DURATION: Duration = Duration::from_secs(8);
pub const HELP_OVERLAY_MAX_HEIGHT: u16 = 40;

/// Currently focused UI panel for keyboard navigation.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Default)]
pub enum FocusedPanel {
    /// VPN profiles sidebar.
    #[default]
    Sidebar,
    /// Connection details panel (bottom left).
    ConnectionDetails,
    /// Throughput chart (top right).
    Chart,
    /// Security guard panel (bottom right -> left).
    Security,
    /// Activity log panel (bottom right -> right).
    Logs,
}

impl FocusedPanel {
    /// Whether `f` flips this panel to its back face.
    #[must_use]
    pub fn flips(&self) -> bool {
        matches!(self, Self::ConnectionDetails | Self::Security | Self::Chart)
    }

    /// What its back shows, for the footer and the action menu.
    #[must_use]
    pub const fn flip_label(&self) -> &'static str {
        match self {
            Self::ConnectionDetails => "Routes",
            Self::Chart => "Apps",
            _ => "Why",
        }
    }
}

/// Active tab in the Help overlay. `?` opens the overlay on
/// [`HelpTab::Keys`] by default; `Tab` / `Shift+Tab` cycle through
/// the tabs. Each tab renders its own content with an appropriate
/// layout (compact two-column for Keys; card-style with multi-line
/// prose for the glossary tabs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum HelpTab {
    /// Keybindings reference — `?`'s historic content.
    #[default]
    Keys,
    /// Role label glossary for the Connection Details panel.
    Roles,
    /// Sigil reference for the Security Guard panel and sidebar.
    Sigils,
    /// Security Guard panel reference: what each row checks, what the
    /// headline states (EXPOSED / PARTIAL / PROTECTED) mean, when to
    /// worry vs ignore.
    Guard,
}

impl HelpTab {
    /// Tabs in cycle order — used by `Tab` / `Shift+Tab` navigation
    /// in the Help overlay.
    pub const ALL: &'static [HelpTab] = &[
        HelpTab::Keys,
        HelpTab::Roles,
        HelpTab::Sigils,
        HelpTab::Guard,
    ];

    /// Title shown in the tab strip at the top of the overlay.
    #[must_use]
    pub fn title(self) -> &'static str {
        match self {
            HelpTab::Keys => "Keys",
            HelpTab::Roles => "Roles",
            HelpTab::Sigils => "Sigils",
            HelpTab::Guard => "Guard",
        }
    }

    /// Next tab in [`HelpTab::ALL`] (wraps).
    #[must_use]
    pub fn next(self) -> HelpTab {
        let idx = Self::ALL.iter().position(|t| *t == self).unwrap_or(0);
        Self::ALL[(idx + 1) % Self::ALL.len()]
    }

    /// Previous tab in [`HelpTab::ALL`] (wraps).
    #[must_use]
    pub fn prev(self) -> HelpTab {
        let idx = Self::ALL.iter().position(|t| *t == self).unwrap_or(0);
        Self::ALL[(idx + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

/// Which field is focused in the auth credentials overlay.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum AuthField {
    /// Username text input.
    Username,
    /// Password text input (masked).
    Password,
    /// OTP / 2FA code text input (always masked). Only rendered when the
    /// profile declares an `OpenVPN` `static-challenge` directive.
    Otp,
    /// "Save credentials" checkbox.
    SaveCheckbox,
}

/// Editable credential text whose allocation is cleared on drop and never
/// exposed through debug output.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretText(Zeroizing<String>);

impl SecretText {
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }

    pub fn expose_mut(&mut self) -> &mut String {
        &mut self.0
    }
}

impl From<String> for SecretText {
    fn from(value: String) -> Self {
        Self(Zeroizing::new(value))
    }
}

impl From<&str> for SecretText {
    fn from(value: &str) -> Self {
        value.to_owned().into()
    }
}

impl Deref for SecretText {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.expose()
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

/// Current input mode determining keyboard behavior.
#[derive(Clone, Debug, PartialEq, Default)]
pub enum InputMode {
    /// Normal navigation mode.
    #[default]
    Normal,
    /// File path import dialog is active.
    Import {
        /// Current input path string.
        path: String,
        /// Current cursor position in the path string.
        cursor: usize,
    },
    /// Delete confirmation dialog.
    ConfirmDelete {
        /// Stable identity of the profile to delete. The visible list may
        /// reorder while this confirmation is open.
        profile_id: ProfileId,
        /// Name of the profile to delete.
        name: String,
        /// Is "Yes" selected?
        confirm_selected: bool,
    },
    /// A mesh vendor's own app has its service running: stop it so Vortix can
    /// run that network?
    ConfirmTakeover {
        driver: crate::mesh::MeshDriver,
        confirm_selected: bool,
    },
    /// What a connect in progress waits for the user to do, such as a login link.
    Action { profile_id: ProfileId, text: String },
    /// What changed since the version that last ran here, shown once after
    /// an upgrade.
    WhatsNew {
        /// The version that last ran here.
        from: String,
        scroll: u16,
    },
    /// Help overlay showing all keybindings + glossaries.
    Help {
        /// Vertical scroll offset within the active tab. Reset to 0
        /// on tab switch — no per-tab scroll memory (simplifies the
        /// state and matches user expectation of "switching gives a
        /// fresh page").
        scroll: u16,
        /// Currently active tab. `?` opens on [`HelpTab::Keys`];
        /// `Tab` / `Shift+Tab` cycle.
        tab: HelpTab,
    },
    /// Profile rename dialog.
    Rename {
        /// Stable identity of the profile being renamed. The visible list may
        /// reorder while this dialog is open.
        profile_id: ProfileId,
        /// New name being typed.
        new_name: String,
        /// Cursor position.
        cursor: usize,
    },
    /// Choose a provider profile's server: Fastest, recent places, then
    /// countries and their cities; typing filters the list.
    ServerPicker {
        profile_id: ProfileId,
        driver: crate::provider::ProviderDriver,
        filter: String,
        cursor: usize,
        selected: usize,
    },
    /// Profile search/filter mode.
    Search {
        /// Current search query string.
        query: String,
        /// Cursor position in the query.
        cursor: usize,
        /// The selection before the search, restored by Esc.
        before: Option<crate::profile::ProfileId>,
    },
    /// Confirm switching to a profile that conflicts with a running tunnel:
    /// both want all traffic, or both want the same networks.
    ConfirmSwitch {
        /// The running tunnel a switch disconnects.
        current_id: ProfileId,
        /// The profile being connected.
        to_profile_id: ProfileId,
        to_name: String,
        /// The networks both want; empty when both want all traffic.
        shared: Vec<Cidr>,
        /// "Yes" button currently selected?
        confirm_selected: bool,
    },
    /// Confirmation dialog for "Disconnect all N tunnels?" (multi-tunnel
    /// work). Fired by Shift+`D` from the sidebar when more than one
    /// active tunnel exists; with N≤1 the shortcut acts identically to plain
    /// `d` and this overlay is skipped (backwards-compatible single-tunnel
    /// behavior).
    ConfirmDisconnectAll {
        /// Number of currently active tunnels (for display).
        count: usize,
        /// "Yes" button currently selected?
        confirm_selected: bool,
    },
    /// `OpenVPN` authentication credentials dialog.
    AuthPrompt {
        /// Stable identity of the profile requiring auth.
        profile_id: ProfileId,
        /// Name of the profile (for display).
        profile_name: String,
        /// Username input.
        username: SecretText,
        /// Cursor position in the username field.
        username_cursor: usize,
        /// Password input.
        password: SecretText,
        /// Cursor position in the password field.
        password_cursor: usize,
        /// OTP / 2FA code input (always initialized empty when the overlay
        /// opens so the field cannot inherit prior state). Only used when
        /// `static_challenge_prompt.is_some()`.
        otp: SecretText,
        /// Cursor position in the OTP field.
        otp_cursor: usize,
        /// Which field is currently focused.
        focused_field: AuthField,
        /// Whether to persist credentials for future sessions.
        save_credentials: bool,
        /// Whether to auto-connect after submitting (false = save-only mode).
        connect_after: bool,
        /// Prompt text from the .ovpn's `static-challenge` directive. When
        /// `Some`, the overlay renders a third (OTP) field labelled with
        /// this text and the connect answers it as the static challenge.
        /// When `None`, the
        /// overlay renders the two-field layout unchanged.
        static_challenge_prompt: Option<String>,
        /// Show the password and OTP in the clear. Off by default and never
        /// persisted: a rejected password is indistinguishable from a typo
        /// while the field is dots, so the user needs a way to look.
        reveal_secrets: bool,
    },
}

/// Number of rows the tabbed help-overlay's chrome eats from the
/// inner area (tab strip + divider). The actual content paragraph
/// gets `inner_height - HELP_OVERLAY_CHROME_ROWS`.
pub const HELP_OVERLAY_CHROME_ROWS: u16 = 3;

#[must_use]
pub fn help_max_scroll_for_terminal_height(terminal_height: u16, total_lines: u16) -> u16 {
    if terminal_height == 0 {
        return 0;
    }

    let overlay_height = terminal_height
        .saturating_sub(2)
        .min(HELP_OVERLAY_MAX_HEIGHT);
    // Subtract 2 for the Block border (top+bottom), then 3 more for
    // the tab strip + divider that `render` inserts at the top of the
    // inner area. Without the chrome subtraction, the bottom 3 lines
    // of each tab would be unreachable via scroll.
    let inner_height = overlay_height.saturating_sub(2);
    let content_height = inner_height.saturating_sub(HELP_OVERLAY_CHROME_ROWS);
    total_lines.saturating_sub(content_height)
}

pub use ratatui_flip_panel::FlipState;

/// What the Logs panel shows. `Tunnel(None)` is the step shown before any
/// profile with its own log has connected.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum LogsSource {
    #[default]
    Events,
    /// The own log of a tunnel that writes one (`OpenVPN`, a mesh daemon).
    Tunnel(Option<ProfileId>),
}

/// The tail of one tunnel's log, re-read only when the file changes.
#[derive(Debug)]
pub struct TunnelLogFile {
    pub path: std::path::PathBuf,
    pub modified: Option<std::time::SystemTime>,
    pub len: u64,
    pub lines: Vec<String>,
}

/// Profile list sort ordering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ProfileSortOrder {
    /// Alphabetical A → Z (default).
    #[default]
    NameAsc,
    /// Alphabetical Z → A.
    NameDesc,
    /// Most recently used first.
    LastUsed,
    /// Group by protocol (`WireGuard` first, then `OpenVPN`).
    Protocol,
}

impl ProfileSortOrder {
    /// Cycle to the next sort order.
    #[must_use]
    pub fn next(self) -> Self {
        match self {
            Self::NameAsc => Self::NameDesc,
            Self::NameDesc => Self::LastUsed,
            Self::LastUsed => Self::Protocol,
            Self::Protocol => Self::NameAsc,
        }
    }

    /// Short label for display in the sidebar title.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::NameAsc => "A→Z",
            Self::NameDesc => "Z→A",
            Self::LastUsed => "Recent",
            Self::Protocol => "Proto",
        }
    }
}

/// Types of toast notifications for color coding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ToastType {
    /// Informational message (Blue)
    #[default]
    Info,
    /// Success message (Green)
    Success,
    /// Warning message (Yellow)
    Warning,
    /// Error message (Red)
    Error,
}

impl ToastType {
    /// How long this notification remains visible without user dismissal.
    #[must_use]
    pub const fn dismiss_duration(self) -> Duration {
        match self {
            Self::Info | Self::Success => DISMISS_DURATION,
            Self::Warning => WARNING_DISMISS_DURATION,
            Self::Error => ERROR_DISMISS_DURATION,
        }
    }
}

/// Toast notification for temporary messages.
#[derive(Clone)]
pub struct Toast {
    /// Message to display.
    pub message: String,
    /// Type of toast for styling.
    pub toast_type: ToastType,
    /// When the toast should disappear.
    pub expires: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum QualityLevel {
    #[default]
    Unknown,
    Excellent,
    Fair,
    Poor,
}

impl QualityLevel {
    #[must_use]
    pub fn from_metrics(latency_ms: u64, packet_loss: f32, jitter_ms: u64) -> Self {
        if latency_ms == 0 && packet_loss == 0.0 && jitter_ms == 0 {
            return Self::Unknown;
        }
        if packet_loss >= 5.0 || jitter_ms >= 15 || latency_ms >= 300 {
            Self::Poor
        } else if packet_loss >= 1.0 || jitter_ms >= 5 || latency_ms >= 100 {
            Self::Fair
        } else {
            Self::Excellent
        }
    }
}

impl Toast {
    /// Check if the toast notification has expired
    #[must_use]
    pub fn is_expired(&self) -> bool {
        Instant::now() > self.expires
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quality_unknown_when_all_zero() {
        assert_eq!(QualityLevel::from_metrics(0, 0.0, 0), QualityLevel::Unknown);
    }

    #[test]
    fn actionable_toasts_stay_longer_but_every_type_expires() {
        assert_eq!(ToastType::Info.dismiss_duration(), Duration::from_secs(4));
        assert_eq!(
            ToastType::Success.dismiss_duration(),
            Duration::from_secs(4)
        );
        assert_eq!(
            ToastType::Warning.dismiss_duration(),
            Duration::from_secs(6)
        );
        assert_eq!(ToastType::Error.dismiss_duration(), Duration::from_secs(8));
    }

    #[test]
    fn quality_excellent_low_metrics() {
        assert_eq!(
            QualityLevel::from_metrics(30, 0.0, 2),
            QualityLevel::Excellent
        );
    }

    #[test]
    fn quality_fair_moderate_latency() {
        assert_eq!(QualityLevel::from_metrics(150, 0.0, 0), QualityLevel::Fair);
    }

    #[test]
    fn quality_poor_high_latency() {
        assert_eq!(QualityLevel::from_metrics(400, 0.0, 0), QualityLevel::Poor);
    }

    #[test]
    fn quality_poor_high_packet_loss() {
        assert_eq!(QualityLevel::from_metrics(20, 6.0, 1), QualityLevel::Poor);
    }

    #[test]
    fn quality_fair_moderate_jitter() {
        assert_eq!(QualityLevel::from_metrics(20, 0.0, 8), QualityLevel::Fair);
    }

    #[test]
    fn help_scroll_is_zero_when_terminal_height_unknown() {
        assert_eq!(help_max_scroll_for_terminal_height(0, 44), 0);
    }

    #[test]
    fn secret_text_debug_never_exposes_credential_material() {
        let secret = SecretText::from("credential-marker");
        assert_eq!(secret.expose(), "credential-marker");
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert!(!format!("{:?}", secret.clone()).contains("credential-marker"));
    }

    // FlipState behavior is tested in the `ratatui-flip-panel` crate.
}
