use crate::app::App;
use crate::control::killswitch::{KillSwitchMode, KillSwitchState};
use crate::control::{Phase, TunnelView};
use crate::{constants, ui::theme};
use ratatui::{
    layout::Rect,
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Padding, Paragraph},
    Frame,
};
use std::time::Duration;
use unicode_width::UnicodeWidthStr;

// ── Layout primitives ───────────────────────────────────────────────────────
//
// The panel reads like a form: each row is `<indent> <label> <value> <…> <sigil>`
// with the sigil right-aligned in a fixed 3-cell column. Visual hierarchy
// comes from `Sigil` variants (muted-by-default for OK rows, bright for
// alarms) and from a single dim accent on the section words. Theme constants
// only — no new colours. The polish principles apply uniformly to all three
// render branches (`PROTECTED` / `PARTIAL` / `EXPOSED`) so the panel feels
// the same regardless of posture.

/// Width threshold below which section words drop and the panel renders as
/// a flat list. Picked against the panel's actual budget at 80×24 — the
/// Security panel gets ~40% of the dash row's width, which lands around
/// 24 cells of inner content on a typical terminal.
const SECTION_HEADER_MIN_INNER_WIDTH: u16 = 24;

/// Total width of the label column: 10-char label slot + `: ` separator
/// (2 chars). Mirrors `connection_details.rs`'s `<label>: <value>` style
/// so the two side-by-side panels read with the same tabular rhythm.
/// The block itself already adds 1 cell of horizontal padding.
///
/// 10 chars accommodates the longest Identity/Defense row labels
/// without truncation: `Killswitch` (10), `Encryption` (10),
/// `Real IPv4` / `Real IPv6` / `Exit IPv4` / `Exit IPv6` (9), and
/// the v4-only fallbacks `Real IP` / `Exit IP` (≤8).
const LABEL_COLUMN_WIDTH: usize = 12;

/// Below this inner width a full label leaves no room for an IPv4 address
/// (12 + 15 + sigil), so rows switch to [`short_label`] in a 6-cell column.
const FULL_LABELS_MIN_INNER_WIDTH: usize = 29;
const SHORT_LABEL_COLUMN_WIDTH: usize = 6;

fn label_width(inner_width: usize) -> usize {
    if inner_width < FULL_LABELS_MIN_INNER_WIDTH {
        SHORT_LABEL_COLUMN_WIDTH
    } else {
        LABEL_COLUMN_WIDTH
    }
}

/// A row label that fits [`SHORT_LABEL_COLUMN_WIDTH`].
fn short_label(label: &str) -> &str {
    match label {
        "Real IP" | "Real IPv4" => "Real",
        "Real IPv6" => "Real6",
        "Exit IP" | "Exit IPv4" => "Exit",
        "Exit IPv6" => "Exit6",
        "Location" => "Loc",
        "Killswitch" => "KS",
        "Encryption" => "Enc",
        other => other,
    }
}

/// Total width of the right-pinned sigil column: 1-char sigil + 1-space pad.
const SIGIL_COLUMN_WIDTH: usize = 2;

/// Status sigil with its rendering rules.
///
/// - `OkMuted` — the row is fine; sigil sits in the right column in the
///   theme's success colour, no bold modifier. Recedes visually.
/// - `NotApplicable` — the row is reporting a dimension the current
///   platform doesn't enforce (e.g. IPv6 on a v4-only killswitch). Greys
///   out so it doesn't read as a fixable warning.
/// - `AlarmWarn` / `AlarmError` — the row needs attention. Bold modifier
///   pulls the eye; these are the only bolded sigils on screen in the
///   all-OK state.
#[derive(Clone, Copy)]
enum Sigil {
    OkMuted,
    NotApplicable,
    AlarmWarn,
    AlarmError,
}

impl Sigil {
    /// Map this panel-local sigil onto its [`SigilId`] in the shared
    /// catalog. The mapping is intentionally explicit so any new SG
    /// sigil added here forces a catalog entry too.
    fn id(self) -> crate::ui::sigils::SigilId {
        use crate::ui::sigils::SigilId;
        match self {
            Self::OkMuted => SigilId::SgOk,
            Self::NotApplicable => SigilId::SgNotApplicable,
            Self::AlarmWarn => SigilId::SgAlarmWarn,
            Self::AlarmError => SigilId::SgAlarmError,
        }
    }

    fn glyph(self) -> &'static str {
        crate::ui::sigils::sigil(self.id()).glyph
    }

    fn style(self) -> Style {
        crate::ui::sigils::sigil(self.id()).style()
    }

    fn value_color(self) -> Color {
        crate::ui::sigils::sigil(self.id()).color()
    }
}

// ── Cipher strength classification ──────────────────────────────────────────
//
// The Encryption row used to render the cipher name with the same green
// `✓` regardless of whether the cipher was modern AEAD or 1990s broken
// crypto (BF-CBC etc. still ship in legacy OpenVPN profiles). The
// classification below turns the raw cipher string into a security-grade
// verdict so the panel actually surfaces the strength, not just the name.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CipherStrength {
    /// Modern AEAD (ChaCha20-Poly1305, AES-GCM family). The right
    /// default for any new VPN deployment.
    Modern,
    /// Non-AEAD but cryptographically strong (AES-256 in CBC/CTR mode,
    /// AES-192). Acceptable but worth upgrading.
    Strong,
    /// Deprecated — still functional crypto but vulnerable to known
    /// attacks (Sweet32 on 64-bit-block ciphers, 3DES brute-force window,
    /// AES-128-CBC padding-oracle exposure in some protocols). Should be
    /// replaced.
    Deprecated,
    /// Broken or null. Active compromise: BF-CBC (Sweet32 + small block),
    /// DES / RC4 / RC2 / NULL / CAST5 / IDEA — the wire is effectively
    /// plaintext to a motivated adversary.
    Insecure,
}

impl CipherStrength {
    fn label(self) -> &'static str {
        match self {
            Self::Modern => "modern AEAD",
            Self::Strong => "strong",
            Self::Deprecated => "deprecated",
            Self::Insecure => "INSECURE",
        }
    }

    fn sigil(self) -> Sigil {
        match self {
            Self::Modern | Self::Strong => Sigil::OkMuted,
            Self::Deprecated => Sigil::AlarmWarn,
            Self::Insecure => Sigil::AlarmError,
        }
    }

    /// Sub-line copy shown under an alarming Encryption row. None for
    /// `Modern` / `Strong` — those rows stay silent.
    fn alarm_subline(self) -> Option<&'static str> {
        match self {
            Self::Insecure => Some("broken cipher — switch to AES-GCM or ChaCha20"),
            Self::Deprecated => Some("upgrade to AES-GCM or ChaCha20-Poly1305"),
            Self::Modern | Self::Strong => None,
        }
    }
}

/// Classify a cipher string into a security-grade verdict. Accepts the
/// common `OpenVPN` / `WireGuard` cipher names (case-insensitive; tolerates
/// whitespace and embedded protocol metadata).
fn classify_cipher(cipher: &str) -> CipherStrength {
    let c = cipher.to_uppercase();

    // Order matters: check the BROKEN family first so a name like
    // `DES-EDE3-CBC` doesn't slip through a generic `AES-` test below.

    // Broken — wire is effectively plaintext.
    // BF/Blowfish — Sweet32 (CVE-2016-2183).
    if c.contains("BF-") || c.contains("BLOWFISH") {
        return CipherStrength::Insecure;
    }
    // DES (single) — 56-bit key, brute-forceable.
    if c == "DES" || c.contains("DES-CBC") && !c.contains("3DES") && !c.contains("DES-EDE") {
        return CipherStrength::Insecure;
    }
    // RC4 / RC2 — broken stream ciphers (CVE-2015-2808).
    if c.contains("RC4") || c.contains("RC2") {
        return CipherStrength::Insecure;
    }
    // NULL cipher — no encryption.
    if c.contains("NULL") {
        return CipherStrength::Insecure;
    }
    // CAST5 / IDEA — small block, known attacks.
    if c.contains("CAST5") || c.contains("IDEA") {
        return CipherStrength::Insecure;
    }

    // Modern AEAD — preferred default.
    if c.contains("CHACHA20-POLY1305")
        || c.contains("XCHACHA20")
        || c.contains("AES-256-GCM")
        || c.contains("AES-192-GCM")
        || c.contains("AES-128-GCM")
    {
        return CipherStrength::Modern;
    }

    // Deprecated — still secret today but plan to migrate.
    // 3DES (DES-EDE3) — brute-force window narrowing; deprecated by NIST.
    if c.contains("3DES") || c.contains("DES-EDE3") || c.contains("DES-EDE") {
        return CipherStrength::Deprecated;
    }
    // AES-128 in CBC — Sweet32 + padding-oracle exposure depending on
    // surrounding protocol. Still strong primitive but worth upgrading.
    if c.contains("AES-128-CBC") {
        return CipherStrength::Deprecated;
    }

    // Strong — AES-256 in CBC/CTR, AES-192 non-GCM. Acceptable.
    if c.contains("AES-256-CBC") || c.contains("AES-256-CTR") || c.contains("AES-192") {
        return CipherStrength::Strong;
    }

    // Anything we don't recognise — be cautious. Better to flag a
    // false-positive deprecated label than to mark unknown crypto as
    // Modern.
    CipherStrength::Deprecated
}

/// Section word rendered above its rows. Uses the theme's primary accent in
/// non-bold form so it reads as a structural marker, not an alarm. Mirrors
/// how other dashboard panels (Sidebar, Connection Details) treat their
/// section labels for cross-panel coherence.
fn section_header(name: &'static str) -> Line<'static> {
    Line::from(Span::styled(
        name.to_string(),
        Style::default().fg(theme::current().accent_primary),
    ))
}

/// Tag on a value that Vortix remembers but has not re-observed this session.
const REMEMBERED_TAG: &str = "last known";

/// A real (pre-VPN) address, together with how Vortix came to know it.
///
/// The provenance travels with the address rather than in a parallel flag,
/// because the two are only ever meaningful together: an address restored
/// from the cache and an address just observed unprotected are different
/// claims, and the panel renders them differently.
#[derive(Clone, PartialEq, Eq)]
enum RealAddress {
    /// Nothing observed this session and nothing recent remembered.
    Unknown,
    /// Seen with no tunnel in the path — a current fact.
    Observed(String),
    /// Restored from the cache and not yet re-confirmed this session.
    Remembered(String),
}

impl RealAddress {
    /// Build from a stored address plus whether it came from the cache.
    fn new(address: Option<String>, from_cache: bool) -> Self {
        match address {
            Some(address) if address.is_empty() => Self::Unknown,
            Some(address) if from_cache => Self::Remembered(address),
            Some(address) => Self::Observed(address),
            None => Self::Unknown,
        }
    }

    fn address(&self) -> Option<&str> {
        match self {
            Self::Unknown => None,
            Self::Observed(address) | Self::Remembered(address) => Some(address),
        }
    }
}

/// How much room a row has for its value at this panel width.
fn value_budget(inner_width: usize) -> usize {
    inner_width
        .saturating_sub(label_width(inner_width))
        .saturating_sub(SIGIL_COLUMN_WIDTH)
}

/// Append `tag` only when the row can show it whole. A half-truncated tag
/// reads as corruption, and the row's sigil already carries the signal — the
/// tag is the spelled-out version for the widths that can afford it.
fn tagged_if_it_fits(value: &str, tag: &str, inner_width: usize) -> String {
    let tagged = format!("{value} · {tag}");
    if tagged.width() <= value_budget(inner_width) {
        tagged
    } else {
        value.to_string()
    }
}

/// Value color is derived from the sigil so each row reads as one unit.
fn audit_row(label: &str, value: &str, sigil: Sigil, inner_width: usize) -> Line<'static> {
    // A success mark belongs to a value, never to one still being looked up or not found.
    let sigil = match sigil {
        Sigil::OkMuted if constants::is_unknown(value) || value == constants::MSG_UNAVAILABLE => {
            Sigil::NotApplicable
        }
        sigil => sigil,
    };
    let value = if constants::is_pending(value) {
        "checking…"
    } else {
        value
    };
    let label_col = if label_width(inner_width) == LABEL_COLUMN_WIDTH {
        format!("{label:<10}: ")
    } else {
        format!("{:<5} ", short_label(label))
    };
    let value_budget = value_budget(inner_width);
    // A shortened value keeps a space before the sigil so the two do not merge.
    let value_truncated = if value.width() > value_budget {
        crate::ui::helpers::truncate_to_width(value, value_budget.saturating_sub(1))
    } else {
        value.to_string()
    };
    let padding = " ".repeat(value_budget.saturating_sub(value_truncated.width()));

    let sigil_col = format!("{} ", sigil.glyph());

    Line::from(vec![
        Span::styled(
            label_col,
            Style::default().fg(theme::current().text_secondary),
        ),
        Span::styled(value_truncated, Style::default().fg(sigil.value_color())),
        Span::raw(padding),
        Span::styled(sigil_col, sigil.style()),
    ])
}

fn push_dns_rows(lines: &mut Vec<Line<'static>>, s: &PanelState, w: usize) {
    use crate::control::DnsSecurityStatus;
    // Only an observed resolver can go stale; the VPN's own is policy.
    if s.dns_is_stale() {
        lines.push(audit_row(
            "DNS",
            constants::MSG_UNAVAILABLE,
            Sigil::AlarmWarn,
            w,
        ));
        return;
    }
    let dns_value = format_value_with_tag(&s.dns_server, s.dns_provider, w);
    let dns_value = match s.dns_status {
        DnsSecurityStatus::Unverified => format!("Unverified · {dns_value}"),
        DnsSecurityStatus::NotRequested => format!("Not provided · {dns_value}"),
        DnsSecurityStatus::NotActive | DnsSecurityStatus::Protected => dns_value,
    };
    let sigil = match s.dns_status {
        DnsSecurityStatus::Protected => Sigil::OkMuted,
        DnsSecurityStatus::Unverified | DnsSecurityStatus::NotRequested => Sigil::AlarmWarn,
        DnsSecurityStatus::NotActive => Sigil::NotApplicable,
    };
    lines.push(audit_row("DNS", &dns_value, sigil, w));
}

fn has_v6_signal(s: &PanelState) -> bool {
    s.real_ipv6.address().is_some() || s.public_ipv6.is_some()
}

/// A real-address row. An address carried over from a previous session is
/// what Vortix last saw unprotected, not something it can vouch for now, so
/// it renders greyed and tagged rather than ticked.
fn real_ip_row(label: &str, address: &RealAddress, pending: &str, w: usize) -> Line<'static> {
    match address {
        RealAddress::Observed(ip) => audit_row(label, ip, Sigil::OkMuted, w),
        RealAddress::Remembered(ip) => audit_row(
            label,
            &tagged_if_it_fits(ip, REMEMBERED_TAG, w),
            Sigil::NotApplicable,
            w,
        ),
        RealAddress::Unknown => audit_row(label, pending, Sigil::NotApplicable, w),
    }
}

fn push_real_ip_rows(lines: &mut Vec<Line<'static>>, s: &PanelState, w: usize) {
    let v6 = has_v6_signal(s);
    let v4_label = if v6 { "Real IPv4" } else { "Real IP" };
    lines.push(real_ip_row(v4_label, &s.real_ip, "detecting…", w));
    if v6 {
        lines.push(real_ip_row("Real IPv6", &s.real_ipv6, "checking…", w));
    }
}

fn push_exit_ip_rows(lines: &mut Vec<Line<'static>>, s: &PanelState, w: usize) {
    let v6 = has_v6_signal(s);
    let v4_label = if v6 { "Exit IPv4" } else { "Exit IP" };
    // A reading this old supports no value and no verdict drawn from one.
    if s.egress_is_stale() {
        lines.push(audit_row(
            v4_label,
            constants::MSG_UNAVAILABLE,
            Sigil::AlarmWarn,
            w,
        ));
    } else {
        let v4_sigil = match s.ip_status {
            IpStatus::Masked => Sigil::OkMuted,
            IpStatus::Leaking => Sigil::AlarmError,
            IpStatus::Pending => Sigil::NotApplicable,
        };
        lines.push(audit_row(v4_label, &s.public_ip, v4_sigil, w));
        if s.ip_status == IpStatus::Leaking {
            lines.extend(alarm_subline("real IPv4 exposed", w));
        }
    }
    if v6 {
        push_exit_ipv6_row(lines, s, w);
    }
}

fn push_exit_ipv6_row(lines: &mut Vec<Line<'static>>, s: &PanelState, w: usize) {
    if s.ipv6_is_stale() {
        lines.push(audit_row(
            "Exit IPv6",
            constants::MSG_UNAVAILABLE,
            Sigil::AlarmWarn,
            w,
        ));
        return;
    }
    let (v6_value, v6_sigil, leak_subline) = match s.ipv6_status {
        // A success mark belongs to an address, never to the absence of one.
        Ipv6RowStatus::Masked => match s.public_ipv6.as_deref() {
            Some(ip) => (ip.to_string(), Sigil::OkMuted, false),
            None => ("checking…".to_string(), Sigil::NotApplicable, false),
        },
        Ipv6RowStatus::Leaking => (
            s.public_ipv6.clone().unwrap_or_default(),
            Sigil::AlarmError,
            true,
        ),
        Ipv6RowStatus::Unavailable => ("not detected".to_string(), Sigil::NotApplicable, false),
        Ipv6RowStatus::Pending | Ipv6RowStatus::Absent => (
            s.public_ipv6.clone().unwrap_or_else(|| "checking…".into()),
            Sigil::NotApplicable,
            false,
        ),
    };
    lines.push(audit_row("Exit IPv6", &v6_value, v6_sigil, w));
    if leak_subline {
        lines.extend(alarm_subline("v6 exposed — matches real IPv6", w));
    }
}

/// The Location row. Location arrives with the public address, so it shares
/// that observation's age.
fn location_row(s: &PanelState, w: usize) -> Line<'static> {
    if s.egress_is_stale() {
        return audit_row("Location", constants::MSG_UNAVAILABLE, Sigil::AlarmWarn, w);
    }
    match s.location.as_deref() {
        Some(loc) if !loc.is_empty() => audit_row("Location", loc, Sigil::OkMuted, w),
        _ => audit_row("Location", "detecting…", Sigil::NotApplicable, w),
    }
}

/// Human-readable explainer under an alarming row, wrapped in the value
/// column so it lines up with its parent row.
fn alarm_subline(text: &str, inner_width: usize) -> Vec<Line<'static>> {
    crate::ui::helpers::wrapped_lines(
        text,
        inner_width,
        label_width(inner_width),
        Style::default().fg(theme::current().text_secondary),
    )
}

/// Footer line: `Updated Ns ago` / `Updated Nm ago` / pending placeholder.
///
/// The figure is the age of the **oldest** reading on display, so it cannot
/// be read as a promise about a field that has quietly stopped refreshing.
fn footer_line(age: Option<Duration>) -> Line<'static> {
    Line::from(Span::styled(
        format!("Updated {}", ago(age)),
        Style::default().fg(theme::current().key_hint_desc),
    ))
}

/// How old a reading is: `just now`, `12s ago`, `3m ago`, or `pending…` before the first one.
fn ago(age: Option<Duration>) -> String {
    match age.map(|age| age.as_secs()) {
        Some(s) if s < 5 => "just now".to_string(),
        Some(s) if s < 60 => format!("{s}s ago"),
        Some(s) => format!("{}m ago", s / 60),
        None => "pending…".to_string(),
    }
}

// ── PanelState: the polished panel's read-only input ────────────────────────

/// Compact data the layout builders read from. Lifting this off `App`
/// makes the builders pure functions, which lets us unit-test the
/// `PROTECTED` branch without driving the engine into
/// an up tunnel (currently requires private test helpers).
#[derive(Clone)]
struct PanelState {
    inner_width: u16,
    /// Always-true for `build_protected_audit`; always-false for
    /// `build_exposed_audit`; data-dependent for `build_partial_audit`.
    show_section_headers: bool,

    // Identity
    real_ip: RealAddress,
    public_ip: String,
    real_ipv6: RealAddress,
    public_ipv6: Option<String>,
    location: Option<String>,
    /// A tunnel owns the kernel default route. Without this, an exit
    /// address that has not arrived yet is indistinguishable from a
    /// split-only topology that has no exit at all.
    has_primary: bool,
    ip_status: IpStatus,
    ipv6_status: Ipv6RowStatus,
    dns_server: String,
    dns_provider: Option<&'static str>,
    dns_status: crate::control::DnsSecurityStatus,

    // Per-observation ages. Each probe runs on its own schedule, so one
    // panel-wide stamp would let a fresh field vouch for a stalled one.
    // `None` means the observation has not landed yet — which is "waiting",
    // not "stale".
    egress_age: Option<Duration>,
    dns_age: Option<Duration>,
    ipv6_age: Option<Duration>,
    /// True when the DNS row is showing an observed resolver rather than the
    /// VPN's intended one. Only an observation can go stale.
    dns_observed: bool,
    /// How long an observation may go unrefreshed before its value stops
    /// standing for the present.
    stale_after: Duration,

    // Defense
    killswitch_mode: KillSwitchMode,
    killswitch_state: KillSwitchState,
    encryption: String,
    /// The last app check; `None` until one lands while a tunnel is up.
    apps: Option<AppsSummary>,
}

/// Apps by what their connections do; an app with several statuses counts
/// under its worst one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct AppsSummary {
    leaking: Vec<String>,
    blocked: usize,
    in_vpn: usize,
    /// Packets the kill switch stopped per program, most first (Linux).
    stopped: Vec<(String, u64)>,
}

impl AppsSummary {
    fn of(app: &App) -> Option<Self> {
        use crate::platform::SocketStatus;
        if !app.runtime.apps_known {
            return None;
        }
        let mut worst: std::collections::BTreeMap<&str, SocketStatus> =
            std::collections::BTreeMap::new();
        for s in &app.runtime.apps {
            let Some(status) = s.status else { continue };
            let name = if s.command.is_empty() {
                "-"
            } else {
                s.command.as_str()
            };
            worst
                .entry(name)
                .and_modify(|w| *w = (*w).min(status))
                .or_insert(status);
        }
        let mut summary = Self {
            stopped: app.runtime.apps_stopped.clone(),
            ..Self::default()
        };
        for (name, status) in worst {
            match status {
                SocketStatus::Leak => summary.leaking.push(name.to_string()),
                SocketStatus::Blocked => summary.blocked += 1,
                SocketStatus::InTunnel => summary.in_vpn += 1,
                _ => {}
            }
        }
        Some(summary)
    }

    /// "It stopped 52 packets from 3 apps: dropbox 37, chrome 12, curl 3."
    fn stops(&self) -> Option<String> {
        let total: u64 = self.stopped.iter().map(|(_, packets)| packets).sum();
        match self.stopped.as_slice() {
            [] => None,
            [(one, _)] => Some(format!("It stopped {total} packets from {one}.")),
            many => Some(format!(
                "It stopped {total} packets from {} apps: {}.",
                many.len(),
                many.iter()
                    .map(|(name, packets)| format!("{name} {packets}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
    }

    fn value(&self) -> String {
        match self.leaking.as_slice() {
            [] if self.blocked > 0 => format!("{} blocked", self.blocked),
            [] => format!("{} in VPN", self.in_vpn),
            [one] => format!("{one} leaks"),
            many => format!("{} apps leak", many.len()),
        }
    }
}

fn push_apps_row(lines: &mut Vec<Line<'static>>, apps: Option<&AppsSummary>, w: usize) {
    let Some(apps) = apps else { return };
    if apps.leaking.is_empty() {
        lines.push(audit_row("Apps", &apps.value(), Sigil::OkMuted, w));
    } else {
        lines.push(audit_row("Apps", &apps.value(), Sigil::AlarmError, w));
        lines.extend(alarm_subline(APPS_LEAK_HINT, w));
    }
}

/// Where to look and what to do about a leaking app.
const APPS_LEAK_HINT: &str = "flip Throughput (f) to see them";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum IpStatus {
    Masked,
    Leaking,
    Pending,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ipv6RowStatus {
    Absent,
    Masked,
    Leaking,
    Pending,
    Unavailable,
}

impl PanelState {
    fn show_headers(&self) -> bool {
        self.show_section_headers && self.inner_width >= SECTION_HEADER_MIN_INNER_WIDTH
    }

    fn is_stale(&self, age: Option<Duration>) -> bool {
        age.is_some_and(|age| age > self.stale_after)
    }

    fn egress_is_stale(&self) -> bool {
        self.is_stale(self.egress_age)
    }

    fn dns_is_stale(&self) -> bool {
        self.dns_observed && self.is_stale(self.dns_age)
    }

    fn ipv6_is_stale(&self) -> bool {
        self.is_stale(self.ipv6_age)
    }

    /// The age the footer reports: the oldest observation this panel is
    /// actually showing. Reporting the newest would let one healthy probe
    /// stamp "just now" over fields that stopped refreshing minutes ago.
    fn oldest_shown_age(&self) -> Option<Duration> {
        let mut ages = vec![self.egress_age];
        if self.dns_observed {
            ages.push(self.dns_age);
        }
        if has_v6_signal(self) {
            ages.push(self.ipv6_age);
        }
        // A never-landed observation has no age but is the oldest thing here,
        // so the footer stays on its pending reading until all of them land.
        if ages.iter().any(Option::is_none) {
            return None;
        }
        ages.into_iter().flatten().max()
    }
}

// ── Render entry point ──────────────────────────────────────────────────────

/// Top-level safety verdict — the answer to "how safe am I right now?".
/// Rendered as a prominent banner at the top of the panel: bold + colour,
/// and a bg-bar with black text for `Exposed` (the eye-catcher because no
/// VPN is the genuine alarm).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Protected,
    Partial,
    /// No tunnel, and the kill switch drops internet traffic.
    Blocked,
    /// No Vortix tunnel, but a VPN started outside Vortix owns the default route.
    OtherVpn,
    Exposed,
}

impl Verdict {
    fn banner(self) -> Line<'static> {
        let theme = theme::current();
        let (text, style) = match self {
            Self::Protected => ("  PROTECTED", Style::default().fg(theme.success)),
            Self::Partial => ("  PARTIAL", Style::default().fg(theme.warning)),
            Self::Blocked => ("  BLOCKED", Style::default().fg(theme.warning)),
            Self::OtherVpn => ("  OTHER VPN", Style::default().fg(theme.warning)),
            Self::Exposed => (
                " ⚠ EXPOSED ",
                Style::default().bg(theme.warning).fg(theme.text_dark),
            ),
        };
        Line::from(Span::styled(text, style.add_modifier(Modifier::BOLD)))
    }
}

pub(super) fn render(frame: &mut Frame, app: &App, area: Rect) {
    let is_focused = app.should_draw_focus(&crate::app::FocusedPanel::Security);
    let border_style = if is_focused {
        Style::default().fg(theme::current().border_focused)
    } else {
        Style::default().fg(theme::current().border_default)
    };

    if app.is_flipped(&crate::app::FocusedPanel::Security) {
        render_back(frame, app, area, border_style);
        return;
    }

    let primary_snap = app.primary_id().and_then(|id| app.tunnel(id));
    let primary_connected = primary_snap.is_some_and(|tunnel| tunnel.phase == Phase::Up);
    let any_tunnels = app.tunnel_count() > 0;

    let verdict = if primary_connected {
        verdict_for_protected(app, primary_snap)
    } else if any_tunnels {
        Verdict::Partial
    } else if app.control_snapshot.kill_switch_state.is_blocking() {
        Verdict::Blocked
    } else if app.default_route_is_tunnel() {
        Verdict::OtherVpn
    } else {
        Verdict::Exposed
    };

    let mut block = Block::default()
        .borders(Borders::ALL)
        .border_style(border_style)
        .padding(Padding::horizontal(1))
        .title(" Security Guard ");
    if verdict != Verdict::Protected {
        block = block.title_bottom(crate::ui::helpers::border_hint(
            constants::FLIP_WHY_HINT,
            area.width,
        ));
    }

    let inner = block.inner(area);
    frame.render_widget(block, area);

    let body = match verdict {
        Verdict::Protected => {
            let state = collect_state(app, primary_snap, inner.width);
            build_protected_audit(&state)
        }
        Verdict::Partial => {
            let state = collect_state(app, primary_snap, inner.width);
            build_partial_audit(&state)
        }
        Verdict::Blocked | Verdict::OtherVpn | Verdict::Exposed => {
            build_exposed_audit(app, verdict, inner.width)
        }
    };

    // Banner sits above body content with a single blank between for breath.
    let mut audit = Vec::with_capacity(body.len() + 2);
    audit.push(verdict.banner());
    audit.push(Line::from(""));
    audit.extend(body);

    let final_audit = compact_to_fit(audit, inner.height as usize);
    frame.render_widget(Paragraph::new(final_audit), inner);
}

/// Refines the headline verdict for the connected-primary case. Even with
/// a primary up, the panel demotes to `Partial` when IP/DNS posture is
/// degraded so the title doesn't claim full protection while a row is red.
fn verdict_for_protected(app: &App, primary_snap: Option<&TunnelView>) -> Verdict {
    let ip_leaking = matches!(&app.runtime.real_ip, Some(real) if &app.runtime.public_ip == real);
    let dns_unverified =
        app.control_snapshot.dns.status != crate::control::DnsSecurityStatus::Protected;
    let ks_alarm = kill_switch_alarm(app);
    // Insecure cipher = effective wire plaintext. Demote to Partial so
    // the title doesn't claim full protection while crypto is broken.
    let cipher_insecure = matches!(
        classify_cipher(&derive_encryption(primary_snap)),
        CipherStrength::Insecure
    );

    // The audit rows below already say "v6 exposed — matches real IPv6" in
    // this state. A headline of PROTECTED over that line tells the user the
    // opposite of what the panel found: with an IPv4-only tunnel every
    // IPv6-reachable site still sees their real address.
    let v6_leaking = derive_ipv6_row_status(app) == Ipv6RowStatus::Leaking;
    let apps_leaking = AppsSummary::of(app).is_some_and(|apps| !apps.leaking.is_empty());

    if ip_leaking || v6_leaking || dns_unverified || ks_alarm || cipher_insecure || apps_leaking {
        Verdict::Partial
    } else {
        Verdict::Protected
    }
}

/// The kill switch is off, blocking after a drop, or its rules could not be verified.
fn kill_switch_alarm(app: &App) -> bool {
    use crate::control::killswitch::{KillSwitchMode, KillSwitchState};
    matches!(
        (
            app.control_snapshot.kill_switch,
            app.control_snapshot.kill_switch_state
        ),
        (KillSwitchMode::Auto, KillSwitchState::Blocking)
            | (_, KillSwitchState::Degraded)
            | (KillSwitchMode::Off, _)
    )
}

/// The exposed panel's closing advice.
const CONNECT_HINT: &str = "Connect to a profile to protect this traffic.";

/// Drop blank lines first, then truncate. Same shape as the prior
/// implementation — preserves headline + status rows on tight terminals.
/// In the new layout the audit list is sized to fit at 80×24, so this is
/// the safety net for smaller-than-baseline windows, not the default path.
/// Rows this panel can lose, least useful first. Truncating from the
/// bottom instead dropped whichever rows happened to be last — at 80x24
/// that was `Killswitch`, the one row stating whether anything is being
/// protected at all. Spacing and decoration go before any verdict does.
const SHEDDABLE_ROWS: [&str; 8] = [
    // The EXPOSED banner already says it.
    CONNECT_HINT,
    "Identity",
    "Defense",
    "Location",
    "Encryption",
    // The reader's own address is context; whether the exit is masked and
    // whether the kill switch is engaged are the safety facts. Give these
    // up before either of those.
    "Real IPv6",
    "Real IPv4",
    "Real IP",
];

/// The label a row leads with, for [`SHEDDABLE_ROWS`] matching.
fn row_label(line: &Line<'static>) -> String {
    // `audit_row` writes its first span as `"{label:<10}: "`, so the colon
    // and the padding around it both have to come off before comparing.
    line.spans
        .first()
        .map(|span| {
            span.content
                .split(':')
                .next()
                .unwrap_or_default()
                .trim()
                .to_string()
        })
        .unwrap_or_default()
}

fn is_blank_line(line: &Line<'static>) -> bool {
    line.spans.is_empty() || line.spans.iter().all(|s| s.content.trim().is_empty())
}

fn compact_to_fit(audit: Vec<Line<'static>>, available_height: usize) -> Vec<Line<'static>> {
    if available_height == 0 || audit.len() <= available_height {
        return audit;
    }
    let mut lines = audit;

    // Shed spacing first, then decoration, then the rows a reader can do
    // without, then the explainers under alarms (the ✗ stays, and the flip
    // side explains it) — never a verdict row, while anything cheaper remains.
    let is_explainer = |line: &Line<'static>| !is_blank_line(line) && row_label(line).is_empty();
    let mut excess = lines.len().saturating_sub(available_height);
    while excess > 0 {
        let victim = lines
            .iter()
            .position(is_blank_line)
            .or_else(|| {
                SHEDDABLE_ROWS.iter().find_map(|label| {
                    lines.iter().position(|line| {
                        let shown = row_label(line);
                        shown == *label || shown == short_label(label)
                    })
                })
            })
            .map(|index| index..=index)
            .or_else(|| {
                // A whole explainer goes at once: half a sentence reads as a different one.
                let end = lines.iter().rposition(is_explainer)?;
                let start = lines[..end]
                    .iter()
                    .rposition(|line| !is_explainer(line))
                    .map_or(0, |index| index + 1);
                Some(start..=end)
            });
        match victim {
            Some(range) => {
                let removed = lines.drain(range).count();
                excess = excess.saturating_sub(removed);
            }
            None => break,
        }
    }

    // Anything still over budget falls back to a plain truncation.
    lines.truncate(available_height);
    while lines.last().is_some_and(is_blank_line) {
        lines.pop();
    }
    lines
}

// ── State collection ────────────────────────────────────────────────────────

/// Whether `value` is an address rather than one of the pipeline's
/// placeholders.
///
/// Parsing is the whole test, and deliberately so: `detecting…`,
/// `unavailable`, `Fetching…`, an error string and the empty string all
/// fail it, so no list of placeholder spellings has to be kept in sync here.
/// Before this, a probe that had given up stored the word `unavailable` in
/// the exit-address field and the row compared that word against the real
/// address, found them different, and ticked the exit as masked.
fn is_address(value: &str) -> bool {
    value.parse::<std::net::IpAddr>().is_ok()
}

/// Compare the exit address against the real one, but only when both are
/// addresses. Anything else is an unknown, not a verdict.
fn derive_ip_status(app: &App) -> IpStatus {
    match &app.runtime.real_ip {
        Some(real) if is_address(&app.runtime.public_ip) && is_address(real) => {
            if &app.runtime.public_ip == real {
                IpStatus::Leaking
            } else {
                IpStatus::Masked
            }
        }
        _ => IpStatus::Pending,
    }
}

fn derive_ipv6_row_status(app: &App) -> Ipv6RowStatus {
    let public = app.runtime.public_ipv6.as_deref();
    let real = app.runtime.real_ipv6.as_deref();
    if public.is_none() && real.is_none() {
        return Ipv6RowStatus::Absent;
    }
    if app.primary_id().is_none() {
        return Ipv6RowStatus::Masked;
    }
    match (public, real) {
        (Some(p), Some(r)) if p == r => Ipv6RowStatus::Leaking,
        (Some(_), Some(_)) => Ipv6RowStatus::Masked,
        (None, Some(_)) if app.runtime.last_ipv6_check.is_some() => Ipv6RowStatus::Unavailable,
        _ => Ipv6RowStatus::Pending,
    }
}

/// Protected and Partial share one state; only the primary decides the exit rows.
fn collect_state(app: &App, primary_snap: Option<&TunnelView>, inner_width: u16) -> PanelState {
    // Cipher source: prefer the primary (when verdict is Partial because
    // of degraded defense), otherwise pick the first Connected tunnel
    // from the snapshot (split-only topology). Ciphers are usually
    // homogeneous in practice (all WG or all OpenVPN); if they diverge,
    // surfacing the first one is still strictly more useful than `N/A`.
    let encryption = if let Some(snap) = primary_snap {
        derive_encryption(Some(snap))
    } else {
        app.tunnels()
            .into_iter()
            .find(|tunnel| tunnel.phase == Phase::Up)
            .map_or_else(
                || "N/A".to_string(),
                |tunnel| derive_encryption(Some(tunnel)),
            )
    };

    // When a primary IS present (Partial fired from a degraded-defense
    // signal — killswitch off, weak cipher, IP leak, or unverified DNS), the IP row
    // should reflect the real exit IP, just like Protected does. Only
    // when no primary owns the default route does "split-route — no
    // exit" become the truthful rendering.
    let has_primary = primary_snap.is_some();
    // With no exit, internet traffic leaves from the real address, so its location stands too.
    let location =
        (!constants::is_pending(&app.runtime.location)).then(|| app.runtime.location.clone());
    let (public_ip, ip_status) = if has_primary {
        (app.runtime.public_ip.clone(), derive_ip_status(app))
    } else {
        (String::new(), IpStatus::Pending)
    };

    let dns_server = dns_display_value(app);
    let dns_observed = app.control_snapshot.dns.intended_servers.is_empty();
    PanelState {
        inner_width,
        show_section_headers: true,
        real_ip: RealAddress::new(app.runtime.real_ip.clone(), app.runtime.real_ip_from_cache),
        has_primary,
        public_ip,
        real_ipv6: RealAddress::new(
            app.runtime.real_ipv6.clone(),
            app.runtime.real_ipv6_from_cache,
        ),
        public_ipv6: app.runtime.public_ipv6.clone(),
        location,
        ip_status,
        ipv6_status: derive_ipv6_row_status(app),
        dns_provider: dns_provider_label(&dns_server),
        dns_server,
        dns_status: app.control_snapshot.dns.status,
        egress_age: app.runtime.last_egress_check.map(|at| at.elapsed()),
        dns_age: app.runtime.last_dns_check.map(|at| at.elapsed()),
        ipv6_age: app.runtime.last_ipv6_check.map(|at| at.elapsed()),
        dns_observed,
        stale_after: app.telemetry_stale_after(),
        killswitch_mode: app.control_snapshot.kill_switch,
        killswitch_state: app.control_snapshot.kill_switch_state,
        encryption,
        apps: AppsSummary::of(app),
    }
}

/// Pull the active cipher name out of the primary tunnel snapshot.
/// `WireGuard` always uses `ChaCha20-Poly1305` by spec; `OpenVPN` reports
/// its cipher in `details.latest_handshake` prefixed with `Cipher:` (an
/// existing convention from the `OpenVPN` parser). Returns `"N/A"` when
/// no primary is connected — callers should treat unrecognised strings
/// the same as `classify_cipher` would (downgrades unknown to
/// `Deprecated`).
fn derive_encryption(primary_snap: Option<&TunnelView>) -> String {
    match primary_snap {
        Some(TunnelView {
            phase: Phase::Up,
            protocol,
            details,
            ..
        }) => {
            if *protocol == crate::profile::ProtocolKind::OpenVpn {
                if details.latest_handshake.starts_with("Cipher:") {
                    details.latest_handshake.replace("Cipher: ", "")
                } else {
                    "AES-256-GCM".to_string()
                }
            } else {
                "ChaCha20-Poly1305".to_string()
            }
        }
        _ => "N/A".to_string(),
    }
}

fn dns_provider_label(dns_server: &str) -> Option<&'static str> {
    if dns_server.contains("1.1.1.1") {
        Some("Cloudflare")
    } else if dns_server.contains("8.8.8.8") || dns_server.contains("8.8.4.4") {
        Some("Google")
    } else if dns_server.contains("9.9.9.9") {
        Some("Quad9")
    } else {
        None
    }
}

fn dns_display_value(app: &App) -> String {
    if app.control_snapshot.dns.intended_servers.is_empty() {
        return app.runtime.dns_server.clone();
    }
    app.control_snapshot
        .dns
        .intended_servers
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

// ── Builders (pure) ─────────────────────────────────────────────────────────

fn build_protected_audit(s: &PanelState) -> Vec<Line<'static>> {
    let mut lines = Vec::with_capacity(20);
    let w = s.inner_width as usize;
    let show_headers = s.show_headers();

    if show_headers {
        lines.push(section_header("Identity"));
    }

    push_real_ip_rows(&mut lines, s, w);
    push_exit_ip_rows(&mut lines, s, w);

    lines.push(location_row(s, w));

    push_dns_rows(&mut lines, s, w);

    lines.push(Line::from(""));

    if show_headers {
        lines.push(section_header("Defense"));
    }

    push_killswitch_row(&mut lines, s.killswitch_mode, s.killswitch_state, w);
    push_apps_row(&mut lines, s.apps.as_ref(), w);

    let cipher_strength = classify_cipher(&s.encryption);
    let encryption_value = format!("{} · {}", s.encryption, cipher_strength.label());
    lines.push(audit_row(
        "Encryption",
        &encryption_value,
        cipher_strength.sigil(),
        w,
    ));
    if let Some(why) = cipher_strength.alarm_subline() {
        lines.extend(alarm_subline(why, w));
    }

    lines.push(Line::from(""));
    lines.push(footer_line(s.oldest_shown_age()));

    lines
}

fn build_partial_audit(s: &PanelState) -> Vec<Line<'static>> {
    let mut lines = Vec::with_capacity(16);
    let w = s.inner_width as usize;
    let show_headers = s.show_headers();

    if show_headers {
        lines.push(section_header("Identity"));
    }

    push_real_ip_rows(&mut lines, s, w);
    let v6 = has_v6_signal(s);
    if s.public_ip.is_empty() {
        // A primary owns the default route, so traffic *does* have an
        // exit — the address just has not been probed yet. Saying
        // "no exit" here claims a split-only topology that isn't there.
        let pending = s.has_primary;
        let text = if pending {
            "checking…"
        } else {
            "split-route — no exit"
        };
        let v4_label = if v6 { "Exit IPv4" } else { "Exit IP" };
        lines.push(audit_row(v4_label, text, Sigil::NotApplicable, w));
        if v6 {
            lines.push(audit_row("Exit IPv6", text, Sigil::NotApplicable, w));
        }
    } else {
        push_exit_ip_rows(&mut lines, s, w);
    }

    lines.push(location_row(s, w));

    push_dns_rows(&mut lines, s, w);

    lines.push(Line::from(""));

    if show_headers {
        lines.push(section_header("Defense"));
    }

    push_killswitch_row(&mut lines, s.killswitch_mode, s.killswitch_state, w);
    push_apps_row(&mut lines, s.apps.as_ref(), w);

    if s.encryption != "N/A" {
        let cipher_strength = classify_cipher(&s.encryption);
        let encryption_value = format!("{} · {}", s.encryption, cipher_strength.label());
        lines.push(audit_row(
            "Encryption",
            &encryption_value,
            cipher_strength.sigil(),
            w,
        ));
        if let Some(why) = cipher_strength.alarm_subline() {
            lines.extend(alarm_subline(why, w));
        }
    }

    lines.push(Line::from(""));
    lines.push(footer_line(s.oldest_shown_age()));

    lines
}

fn build_exposed_audit(app: &App, verdict: Verdict, inner_width: u16) -> Vec<Line<'static>> {
    let mut lines = Vec::with_capacity(14);
    let w = inner_width as usize;

    match verdict {
        // Nothing reaches the internet, so no address is visible to anyone.
        Verdict::Blocked => {
            lines.push(audit_row("Exit IP", "blocked", Sigil::OkMuted, w));
            lines.extend(alarm_subline(
                "no VPN — the kill switch blocks internet traffic",
                w,
            ));
        }
        // Sites see that VPN's exit; the reader's own address is not known here.
        Verdict::OtherVpn => {
            let exit_v6 = app.runtime.public_ipv6.as_deref();
            let label = if exit_v6.is_some() {
                "Exit IPv4"
            } else {
                "Exit IP"
            };
            lines.push(audit_row(
                label,
                &app.runtime.public_ip,
                Sigil::NotApplicable,
                w,
            ));
            if let Some(ip6) = exit_v6 {
                lines.push(audit_row("Exit IPv6", ip6, Sigil::NotApplicable, w));
            }
            let vpn = app
                .control_snapshot
                .default_route
                .as_deref()
                .unwrap_or_default();
            lines.extend(alarm_subline(
                &format!("{vpn} carries your traffic; Vortix does not manage it"),
                w,
            ));
        }
        _ => lines.extend(unmasked_rows(app, w)),
    }

    let location = if constants::is_pending(&app.runtime.location) {
        "detecting…".to_string()
    } else {
        app.runtime.location.clone()
    };
    let loc_sigil = if location == "detecting…" {
        Sigil::NotApplicable
    } else {
        Sigil::OkMuted
    };
    lines.push(audit_row("Location", &location, loc_sigil, w));

    let dns_value = format_value_with_tag(
        &app.runtime.dns_server,
        dns_provider_label(&app.runtime.dns_server),
        w,
    );
    lines.push(audit_row("DNS", &dns_value, Sigil::OkMuted, w));

    lines.push(Line::from(""));

    push_killswitch_row(
        &mut lines,
        app.control_snapshot.kill_switch,
        app.control_snapshot.kill_switch_state,
        w,
    );
    // Only when nothing covers the traffic, and only where it fits whole.
    if verdict == Verdict::Exposed && CONNECT_HINT.chars().count() <= w {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            CONNECT_HINT,
            Style::default().fg(theme::current().text_secondary),
        )));
    }

    lines
}

fn unmasked_rows(app: &App, w: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::with_capacity(5);
    // In EXPOSED both Real IP and Exit IP resolve to the same value
    // (no tunnel masking anything). Showing both rows side-by-side
    // with the same IP IS the alarm visualization: "your exit IP IS
    // your real IP".
    let exposed_ip = &app.runtime.public_ip;
    let v6_ip = app
        .runtime
        .real_ipv6
        .as_deref()
        .or(app.runtime.public_ipv6.as_deref());
    let real_label = if v6_ip.is_some() {
        "Real IPv4"
    } else {
        "Real IP"
    };
    let exit_label = if v6_ip.is_some() {
        "Exit IPv4"
    } else {
        "Exit IP"
    };

    lines.push(audit_row(real_label, exposed_ip, Sigil::OkMuted, w));
    if let Some(ip6) = v6_ip {
        lines.push(audit_row("Real IPv6", ip6, Sigil::OkMuted, w));
    }
    lines.push(audit_row(exit_label, exposed_ip, Sigil::AlarmWarn, w));
    if let Some(ip6) = v6_ip {
        lines.push(audit_row("Exit IPv6", ip6, Sigil::AlarmWarn, w));
    }
    let alarm = if v6_ip.is_some() {
        "no VPN — your real IPv4 and IPv6 are visible"
    } else {
        "no VPN — your real IPv4 is visible"
    };
    lines.extend(alarm_subline(alarm, w));
    lines
}

// ── Killswitch row helpers ──────────────────────────────────────────────────

fn push_killswitch_row(
    lines: &mut Vec<Line<'static>>,
    mode: KillSwitchMode,
    state: KillSwitchState,
    w: usize,
) {
    let (sigil, why) = killswitch_visuals(mode, state);
    lines.push(audit_row(
        "Killswitch",
        &killswitch_value(mode, state),
        sigil,
        w,
    ));
    if let Some(why) = why {
        lines.extend(alarm_subline(why, w));
    }
}

fn killswitch_value(mode: KillSwitchMode, state: KillSwitchState) -> String {
    // Auto + Blocking is the alarm state — value names the situation,
    // not the mode label. The mode is implied by the rest of the panel.
    if state == KillSwitchState::Degraded {
        state.display_status().to_string()
    } else if matches!(
        (mode, state),
        (KillSwitchMode::Auto, KillSwitchState::Blocking)
    ) {
        "VPN dropped".to_string()
    } else {
        mode.display_name().to_string()
    }
}

fn killswitch_visuals(
    mode: KillSwitchMode,
    state: KillSwitchState,
) -> (Sigil, Option<&'static str>) {
    use KillSwitchMode::{AlwaysOn, Auto, Off};
    use KillSwitchState::{Blocking, Degraded};
    match (mode, state) {
        (_, Degraded) => (Sigil::AlarmError, Degraded.status_detail()),
        (Off, _) => (Sigil::AlarmError, Some("off — not protecting")),
        (Auto, Blocking) => (Sigil::AlarmWarn, Some("press r to reconnect")),
        (AlwaysOn | Auto, _) => (Sigil::OkMuted, None),
    }
}

#[cfg(test)]
mod killswitch_degraded_tests {
    use super::*;

    #[test]
    fn degraded_state_is_loud_and_never_renders_the_requested_mode_as_effective() {
        assert_eq!(
            killswitch_value(KillSwitchMode::AlwaysOn, KillSwitchState::Degraded),
            "Degraded"
        );
        let (sigil, detail) =
            killswitch_visuals(KillSwitchMode::AlwaysOn, KillSwitchState::Degraded);
        assert!(matches!(sigil, Sigil::AlarmError));
        assert_eq!(detail, Some("firewall policy unverified"));
    }
}

/// `value · tag` when `tag` is present, otherwise just `value`. Used for
/// inlining a provider name with a DNS server, or a country/city with an IP.
fn format_value_with_tag(value: &str, tag: Option<&str>, inner_width: usize) -> String {
    match tag {
        Some(t) if !t.is_empty() => tagged_if_it_fits(value, t, inner_width),
        _ => value.to_string(),
    }
}

// ── Flip-side view (unchanged — placeholder for issue #168) ────────────────

fn render_back(frame: &mut Frame, app: &App, area: Rect, border_style: Style) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(border_style)
        .padding(Padding::horizontal(1))
        .title(constants::TITLE_FLIP_EVIDENCE)
        .title_bottom(crate::ui::helpers::border_hint(
            constants::FLIP_BACK_HINT,
            area.width,
        ));

    let inner = block.inner(area);
    frame.render_widget(block, area);

    let state = collect_state(
        app,
        app.primary_id().and_then(|id| app.tunnel(id)),
        inner.width,
    );
    let text = fit_evidence(build_evidence(app, &state), inner.height as usize);
    frame.render_widget(Paragraph::new(text), inner);
}

/// Spacing goes first; if the readings still overflow, the last row says there is more.
fn fit_evidence(mut lines: Vec<Line<'static>>, height: usize) -> Vec<Line<'static>> {
    if lines.len() > height {
        lines.retain(|line| line.width() > 0);
    }
    if lines.len() > height && height > 0 {
        lines.truncate(height - 1);
        lines.push(Line::from(Span::styled(
            "… z shows all",
            Style::default().fg(theme::current().key_hint_desc),
        )));
    }
    lines
}

/// The flip side: what each verdict on the front was drawn from, and how old it is. The
/// checks that failed come first, so a small panel still shows why.
fn build_evidence(app: &App, s: &PanelState) -> Vec<Line<'static>> {
    let w = s.inner_width as usize;
    let mode = s.killswitch_mode;
    let value = format!(
        "{} · {}",
        mode.display_name(),
        s.killswitch_state.display_status()
    );
    let mut kill_switch = reading("Kill switch", &value, None, w);
    kill_switch.extend(explain(mode.one_liner(), w));
    if let Some(stops) = s.apps.as_ref().and_then(AppsSummary::stops) {
        kill_switch.extend(explain(&stops, w));
    }
    let mut sections = vec![
        (
            derive_ip_status(app) != IpStatus::Masked || s.ipv6_status == Ipv6RowStatus::Leaking,
            address_evidence(app, s, w),
        ),
        (
            s.dns_status != crate::control::DnsSecurityStatus::Protected,
            dns_evidence(app, s, w),
        ),
        (kill_switch_alarm(app), kill_switch),
    ];
    if let Some(apps) = &s.apps {
        let mut lines = reading("Apps", &apps.value(), None, w);
        if !apps.leaking.is_empty() {
            let advice = format!(
                "{} {} outside the VPN. Set the kill switch to {} (K) to block it.",
                apps.leaking.join(", "),
                if apps.leaking.len() == 1 {
                    "sends"
                } else {
                    "send"
                },
                KillSwitchMode::AlwaysOn.display_name()
            );
            lines.extend(explain(&advice, w));
        }
        sections.push((!apps.leaking.is_empty(), lines));
    }
    if s.encryption != "N/A" {
        let strength = classify_cipher(&s.encryption);
        let value = format!("{} · {}", s.encryption, strength.label());
        sections.push((
            strength == CipherStrength::Insecure,
            reading("Encryption", &value, None, w),
        ));
    }
    sections.sort_by_key(|(failed, _)| !failed);
    let mut lines = Vec::new();
    for (_, section) in sections {
        if !lines.is_empty() {
            lines.push(Line::from(""));
        }
        lines.extend(section);
    }
    lines
}

fn reading(label: &str, value: &str, age: Option<String>, w: usize) -> Vec<Line<'static>> {
    crate::ui::helpers::reading_rows(label, 11, value, age, w)
}

fn explain(text: &str, w: usize) -> Vec<Line<'static>> {
    let dim = Style::default().fg(theme::current().text_secondary);
    crate::ui::helpers::wrapped_lines(text, w, 2, dim)
}

/// A reading older than the staleness window stands for nothing now; its age says why.
fn fresh(stale: bool, value: &str) -> String {
    if stale {
        constants::MSG_UNAVAILABLE.to_string()
    } else {
        value.to_string()
    }
}

fn address_evidence(app: &App, s: &PanelState, w: usize) -> Vec<Line<'static>> {
    let real = |address: &RealAddress| match address {
        RealAddress::Observed(ip) => ip.clone(),
        RealAddress::Remembered(ip) => format!("{ip} (last session)"),
        RealAddress::Unknown => "not known yet".to_string(),
    };
    // The front leaves the exit blank with no tunnel up; the evidence is the same either way.
    let exit4 = fresh(s.egress_is_stale(), &app.runtime.public_ip);
    let mut lines = reading("Exit IPv4", &exit4, Some(ago(s.egress_age)), w);
    lines.extend(reading("Real IPv4", &real(&s.real_ip), None, w));
    lines.extend(explain(
        match derive_ip_status(app) {
            IpStatus::Masked => "They differ: sites see the VPN's address.",
            IpStatus::Leaking => "They match: sites see your real address.",
            IpStatus::Pending => "Not compared yet.",
        },
        w,
    ));
    if has_v6_signal(s) {
        let exit6 = fresh(
            s.ipv6_is_stale(),
            s.public_ipv6.as_deref().unwrap_or("none seen"),
        );
        lines.extend(reading("Exit IPv6", &exit6, Some(ago(s.ipv6_age)), w));
        lines.extend(reading("Real IPv6", &real(&s.real_ipv6), None, w));
        lines.extend(explain(
            match s.ipv6_status {
                Ipv6RowStatus::Masked => "They differ: IPv6 sites see the VPN's address.",
                Ipv6RowStatus::Leaking => "They match: IPv6 sites see your real address.",
                Ipv6RowStatus::Unavailable => {
                    "No IPv6 exit was found: IPv6 traffic has no way out."
                }
                Ipv6RowStatus::Pending | Ipv6RowStatus::Absent => "Not compared yet.",
            },
            w,
        ));
    }
    lines
}

/// The tunnel carrying the internet is a mesh network, whose daemon owns DNS.
fn primary_is_mesh(app: &App) -> bool {
    app.primary_id()
        .and_then(|id| app.tunnel(id))
        .is_some_and(|tunnel| matches!(tunnel.protocol, crate::profile::ProtocolKind::Mesh(_)))
}

fn dns_evidence(app: &App, s: &PanelState, w: usize) -> Vec<Line<'static>> {
    use crate::control::DnsSecurityStatus;
    let asked = crate::ui::helpers::list_or_none(&app.control_snapshot.dns.intended_servers);
    let in_use = fresh(s.dns_is_stale(), &app.runtime.dns_server);
    let mut lines = reading(
        "DNS in use",
        &in_use,
        s.dns_observed.then(|| ago(s.dns_age)),
        w,
    );
    lines.extend(reading("DNS asked", &asked, None, w));
    lines.extend(explain(
        match s.dns_status {
            DnsSecurityStatus::Protected => "Queries go to the tunnel's resolvers.",
            DnsSecurityStatus::Unverified => {
                "The tunnel's resolvers could not be applied: queries may use your normal ones."
            }
            DnsSecurityStatus::NotRequested if primary_is_mesh(app) => {
                "The network's own client sets DNS; Vortix does not check it."
            }
            DnsSecurityStatus::NotRequested => {
                "The profile sets no DNS, so queries use your normal resolver."
            }
            DnsSecurityStatus::NotActive => {
                "No tunnel carries your internet: queries use your normal resolver."
            }
        },
        w,
    ));
    lines
}

#[cfg(test)]
mod tests {
    //! The polish redesign keeps the existing `TestBackend`-based pattern
    //! for `PARTIAL` and `EXPOSED` (the branches reachable from
    //! `App::new_test()`) and adds pure-function tests against
    //! `build_protected_audit` for the `PROTECTED` branch (which still
    //! can't be driven into an up tunnel without private
    //! snapshot test helpers).
    use super::*;
    use crate::app::App;
    use crate::control::killswitch::KillSwitchMode;
    use crate::profile::ProfileId;
    use std::time::Instant;

    fn insert_idle_tunnel(app: &mut App, name: &str) {
        std::sync::Arc::make_mut(&mut app.control_snapshot)
            .tunnels
            .push(crate::app::connection::test_view(
                name,
                crate::control::Phase::Starting,
            ));
    }

    fn render_to_string(app: &App, width: u16, height: u16) -> String {
        crate::ui::dashboard::render_to_string(width, height, |frame, area| {
            render(frame, app, area);
        })
    }

    fn line_text(line: &Line<'static>) -> String {
        line.spans.iter().map(|s| s.content.as_ref()).collect()
    }

    fn baseline_protected_state(inner_width: u16) -> PanelState {
        PanelState {
            has_primary: true,
            inner_width,
            show_section_headers: true,
            real_ip: RealAddress::Observed("203.0.113.5".to_string()),
            public_ip: "1.2.3.4".to_string(),
            real_ipv6: RealAddress::Unknown,
            public_ipv6: None,
            location: Some("US-East".to_string()),
            ip_status: IpStatus::Masked,
            ipv6_status: Ipv6RowStatus::Absent,
            dns_server: "1.1.1.1".to_string(),
            dns_provider: Some("Cloudflare"),
            dns_status: crate::control::DnsSecurityStatus::Protected,
            killswitch_mode: KillSwitchMode::AlwaysOn,
            killswitch_state: KillSwitchState::Blocking,
            encryption: "ChaCha20-Poly1305".to_string(),
            apps: None,
            egress_age: Some(Duration::from_secs(3)),
            dns_age: Some(Duration::from_secs(3)),
            ipv6_age: Some(Duration::from_secs(3)),
            dns_observed: true,
            stale_after: Duration::from_secs(90),
        }
    }

    // ── Observation freshness ─────────────────────────────────────────────

    fn row_named(lines: &[Line<'static>], label: &str) -> String {
        lines
            .iter()
            .map(line_text)
            .find(|text| text.starts_with(label))
            .unwrap_or_else(|| panic!("`{label}` row missing"))
    }

    fn sigil_of(lines: &[Line<'static>], label: &str) -> String {
        lines
            .iter()
            .find(|line| line_text(line).starts_with(label))
            .unwrap_or_else(|| panic!("`{label}` row missing"))
            .spans
            .last()
            .expect("row sigil")
            .content
            .trim()
            .to_string()
    }

    /// A value still being looked up reads `checking…` and never carries a
    /// success mark, in every verdict.
    #[test]
    fn a_pending_value_reads_checking_without_a_tick() {
        let detecting = constants::MSG_DETECTING.to_string();
        let mut s = baseline_protected_state(40);
        s.public_ip.clone_from(&detecting);
        s.ip_status = IpStatus::Pending;
        s.dns_server.clone_from(&detecting);
        s.dns_provider = None;
        let lines = build_partial_audit(&s);
        for label in ["Exit IP", "DNS"] {
            assert!(row_named(&lines, label).contains("checking…"), "{label}");
            assert_ne!(sigil_of(&lines, label), "✓", "{label}");
        }

        let mut app = App::new_test();
        app.runtime.public_ip.clone_from(&detecting);
        app.runtime.dns_server = detecting;
        let lines = build_exposed_audit(&app, Verdict::Exposed, 40);
        for label in ["Real IP", "DNS"] {
            assert!(row_named(&lines, label).contains("checking…"), "{label}");
            assert_ne!(sigil_of(&lines, label), "✓", "{label}");
        }
    }

    /// A lookup that found nothing is not a fine value either.
    #[test]
    fn a_value_not_found_has_no_tick() {
        let mut app = App::new_test();
        app.runtime.public_ip = constants::MSG_UNAVAILABLE.to_string();
        app.runtime.location = constants::MSG_UNKNOWN.to_string();
        let lines = build_exposed_audit(&app, Verdict::Exposed, 40);
        for label in ["Real IP", "Location"] {
            assert_eq!(
                sigil_of(&lines, label),
                Sigil::NotApplicable.glyph(),
                "{label}"
            );
        }
    }

    /// With no VPN up the kill switch row still reports its state, as the
    /// header does: a failed firewall is not shown as a working mode.
    #[test]
    fn the_exposed_kill_switch_row_reports_its_state() {
        for (mode, state, value) in [
            (
                KillSwitchMode::AlwaysOn,
                KillSwitchState::Degraded,
                "Degraded",
            ),
            (
                KillSwitchMode::Auto,
                KillSwitchState::Blocking,
                "VPN dropped",
            ),
            (
                KillSwitchMode::AlwaysOn,
                KillSwitchState::Blocking,
                "VPN-only",
            ),
        ] {
            let mut app = App::new_test();
            let snapshot = std::sync::Arc::make_mut(&mut app.control_snapshot);
            snapshot.kill_switch = mode;
            snapshot.kill_switch_state = state;
            let lines = build_exposed_audit(&app, Verdict::Exposed, 40);
            let row = row_named(&lines, "Killswitch");
            assert!(row.contains(value), "{row}");
            let (sigil, _) = killswitch_visuals(mode, state);
            assert_eq!(sigil_of(&lines, "Killswitch"), sigil.glyph(), "{row}");
        }
    }

    /// With no tunnel and the kill switch blocking, nothing reaches the internet: the Guard
    /// must not say the real address is visible. A failed firewall blocks nothing.
    #[test]
    fn a_blocking_kill_switch_without_a_vpn_reads_blocked() {
        let mut app = App::new_test();
        app.runtime.public_ipv6 = Some("2001:db8::1".to_string());
        for (state, banner) in [
            (KillSwitchState::Blocking, "BLOCKED"),
            (KillSwitchState::Degraded, "EXPOSED"),
        ] {
            let snapshot = std::sync::Arc::make_mut(&mut app.control_snapshot);
            snapshot.kill_switch = KillSwitchMode::AlwaysOn;
            snapshot.kill_switch_state = state;
            let out = render_to_string(&app, 80, 24);
            let blocked = banner == "BLOCKED";
            assert!(out.contains(banner), "{out}");
            assert_eq!(out.contains("blocks internet traffic"), blocked, "{out}");
            assert_eq!(out.contains("visible"), !blocked, "{out}");
            assert_eq!(out.contains("2001:db8::1"), !blocked, "{out}");
        }
        let blocked = build_exposed_audit(&app, Verdict::Blocked, 60);
        assert!(!blocked
            .iter()
            .map(line_text)
            .any(|text| text.contains("Connect")));
    }

    /// The address the probe last returned is not a statement about now.
    /// Once its observation ages out, the row must say so rather than keep
    /// displaying a value the reader would take as live.
    #[test]
    fn a_stale_public_address_renders_unavailable_not_the_last_value() {
        let mut s = baseline_protected_state(52);
        s.egress_age = Some(Duration::from_secs(600));

        let lines = build_protected_audit(&s);

        let exit = row_named(&lines, "Exit IP");
        assert!(
            exit.contains(constants::MSG_UNAVAILABLE),
            "a stale exit address must read as unavailable: {exit:?}"
        );
        assert!(
            !exit.contains("1.2.3.4"),
            "a stale exit address must not still be displayed: {exit:?}"
        );
        assert_ne!(
            sigil_of(&lines, "Exit IP"),
            "✓",
            "an unconfirmable exit address must never carry a success mark"
        );

        let location = row_named(&lines, "Location");
        assert!(
            location.contains(constants::MSG_UNAVAILABLE) && !location.contains("US-East"),
            "location shares the public-address observation: {location:?}"
        );
    }

    /// The same value stays on screen while its observation is fresh — the
    /// rule is about age, not about hiding data.
    #[test]
    fn a_fresh_public_address_still_renders_its_value() {
        let s = baseline_protected_state(52);
        let lines = build_protected_audit(&s);

        assert!(row_named(&lines, "Exit IP").contains("1.2.3.4"));
        assert_eq!(sigil_of(&lines, "Exit IP"), "✓");
    }

    /// A real address carried over from a previous session is what Vortix
    /// remembers, not what it has just seen. It may be shown, but not as a
    /// verified present-tense fact.
    #[test]
    fn a_remembered_real_address_is_not_ticked_as_current() {
        let mut s = baseline_protected_state(60);
        s.real_ip = RealAddress::Remembered("203.0.113.5".to_string());

        let lines = build_protected_audit(&s);
        let real = row_named(&lines, "Real IP");

        assert!(real.contains("203.0.113.5"), "{real:?}");
        assert!(
            real.contains(REMEMBERED_TAG),
            "a remembered address must be labelled as such: {real:?}"
        );
        assert_ne!(
            sigil_of(&lines, "Real IP"),
            "✓",
            "a remembered address must not carry a success mark"
        );
    }

    /// The tag is dropped rather than truncated at widths that cannot show
    /// it; the sigil still carries the signal.
    #[test]
    fn a_narrow_panel_drops_the_tag_but_keeps_the_signal() {
        let mut s = baseline_protected_state(22);
        s.real_ip = RealAddress::Remembered("203.0.113.5".to_string());

        let lines = build_protected_audit(&s);
        let real = row_named(&lines, "Real");

        assert!(
            !real.contains('·'),
            "a tag that cannot fit must be dropped whole, not truncated: {real:?}"
        );
        assert_ne!(sigil_of(&lines, "Real"), "✓");
    }

    /// 23 cells is the Guard's inner width in an 80-column terminal.
    #[test]
    fn a_full_ipv4_address_fits_at_80_columns() {
        let mut s = baseline_protected_state(23);
        s.public_ip = "203.113.200.100".to_string();
        let lines = build_protected_audit(&s);
        assert!(
            row_named(&lines, "Exit").contains("203.113.200.100"),
            "{:?}",
            lines.iter().map(line_text).collect::<Vec<_>>()
        );
    }

    #[test]
    fn the_exposed_explanations_wrap_and_the_advice_shows_only_whole() {
        let text = |width: u16| {
            let lines = build_exposed_audit(&App::new_test(), Verdict::Exposed, width);
            assert!(lines.iter().all(|line| line.width() <= usize::from(width)));
            lines
                .iter()
                .map(|line| line_text(line).trim().to_string())
                .collect::<Vec<_>>()
                .join(" ")
        };
        let narrow = text(23);
        assert!(narrow.contains("your real IPv4 is visible"), "{narrow}");
        assert!(!narrow.contains("Connect"), "{narrow}");
        let wide = text(60);
        assert!(
            wide.contains("Connect to a profile to protect this traffic."),
            "{wide}"
        );
    }

    /// With no Vortix tunnel but a VPN on the default route, the addresses seen are that
    /// VPN's exit: the Guard names that VPN and never shows an address as the reader's own.
    #[test]
    fn an_outside_vpn_is_named_and_its_exit_not_shown_as_the_real_address() {
        let mut app = App::new_test();
        std::sync::Arc::make_mut(&mut app.control_snapshot).default_route = Some("wg0".into());
        app.runtime.public_ipv6 = Some("2001:db8::2".to_string());
        app.runtime.real_ipv6 = Some("2001:db8::1".to_string());
        let out = render_to_string(&app, 80, 24);
        assert!(
            out.contains("OTHER VPN") && out.contains("wg0 carries your traffic"),
            "{out}"
        );
        assert!(
            out.contains("2001:db8::2") && !out.contains("2001:db8::1"),
            "{out}"
        );
        assert!(!out.contains("Real") && !out.contains("visible"), "{out}");
    }

    /// Two alarms at 80×24 (an IPv4-only tunnel on an IPv6 network, kill switch off) overflowed
    /// the Guard: the footer went and the last sentence stopped at "off — not".
    #[test]
    fn two_alarms_at_80_columns_keep_the_footer_and_whole_sentences() {
        let mut app = App::new_test();
        let view = crate::app::connection::test_view("alpha", Phase::Up);
        let id = view.profile_id.clone();
        app.set_tunnels_for_test(vec![view], Some(id));
        std::sync::Arc::make_mut(&mut app.control_snapshot)
            .dns
            .status = crate::control::DnsSecurityStatus::Protected;
        app.runtime.real_ip = Some("198.51.100.1".into());
        app.runtime.public_ip = "203.0.113.5".into();
        app.runtime.last_egress_check = Some(Instant::now());
        app.runtime.real_ipv6 = Some("2401:4900:89ab::1".to_string());
        app.runtime.public_ipv6 = Some("2401:4900:89ab::1".to_string());
        for height in 9..=14 {
            let out = render_to_string(&app, 27, height);
            let words = out
                .lines()
                .map(|line| line.trim_matches(|c: char| c == '│' || c.is_whitespace()))
                .collect::<Vec<_>>()
                .join(" ");
            for sentence in ["v6 exposed — matches real IPv6", "off — not protecting"] {
                let head = &sentence[..sentence.find(" —").unwrap() + 4];
                assert!(
                    !words.contains(head) || words.contains(sentence),
                    "height {height} cut `{sentence}`:\n{out}"
                );
            }
            if height >= 10 {
                assert!(out.contains("Updated"), "height {height}:\n{out}");
            }
        }
    }

    #[test]
    fn a_leaking_app_takes_protected_down_to_partial_and_is_named() {
        let mut app = App::new_test();
        let view = crate::app::connection::test_view("alpha", Phase::Up);
        let id = view.profile_id.clone();
        app.set_tunnels_for_test(vec![view], Some(id));
        let snapshot = std::sync::Arc::make_mut(&mut app.control_snapshot);
        snapshot.kill_switch = KillSwitchMode::AlwaysOn;
        snapshot.kill_switch_state = KillSwitchState::Blocking;
        snapshot.dns.status = crate::control::DnsSecurityStatus::Protected;
        app.runtime.real_ip = Some("198.51.100.1".into());
        app.runtime.public_ip = "203.0.113.5".into();
        app.runtime.apps_known = true;
        let connection = |command: &str, status| crate::platform::SocketSnapshot {
            pid: 1,
            command: command.into(),
            local: "192.168.1.5:5000".parse().unwrap(),
            remote: Some("1.1.1.1:443".parse().unwrap()),
            protocol: crate::platform::SocketProtocol::Tcp,
            interface: Some("en0".into()),
            status: Some(status),
        };
        app.runtime.apps = vec![connection("curl", crate::platform::SocketStatus::InTunnel)];
        let out = render_to_string(&app, 60, 22);
        assert!(
            out.contains("PROTECTED") && out.contains("1 in VPN"),
            "{out}"
        );

        app.runtime
            .apps
            .push(connection("dropbox", crate::platform::SocketStatus::Leak));
        let out = render_to_string(&app, 60, 22);
        assert!(
            out.contains("PARTIAL") && out.contains("dropbox leaks"),
            "{out}"
        );
        flipped(&mut app);
        let out = render_to_string(&app, 60, 22);
        assert!(out.contains("dropbox sends outside the VPN"), "{out}");
    }

    #[test]
    fn the_evidence_counts_what_the_kill_switch_stopped_per_app() {
        let mut app = App::new_test();
        let view = crate::app::connection::test_view("alpha", Phase::Up);
        let id = view.profile_id.clone();
        app.set_tunnels_for_test(vec![view], Some(id));
        let snapshot = std::sync::Arc::make_mut(&mut app.control_snapshot);
        snapshot.kill_switch = KillSwitchMode::AlwaysOn;
        snapshot.kill_switch_state = KillSwitchState::Blocking;
        app.runtime.apps_known = true;
        flipped(&mut app);
        let out = render_to_string(&app, 60, 40);
        assert!(
            !out.contains("It stopped"),
            "nothing stopped, nothing said: {out}"
        );

        app.runtime.apps_stopped = vec![("dropbox".into(), 37), ("curl".into(), 3)];
        let out = render_to_string(&app, 60, 40);
        assert!(out.contains("It stopped 40 packets from 2 apps"), "{out}");
        assert!(out.contains("dropbox 37, curl 3"), "{out}");
    }

    #[test]
    fn only_a_guard_short_of_protected_points_to_its_evidence() {
        let mut app = App::new_test();
        let view = crate::app::connection::test_view("alpha", Phase::Up);
        let id = view.profile_id.clone();
        app.set_tunnels_for_test(vec![view], Some(id));
        let snapshot = std::sync::Arc::make_mut(&mut app.control_snapshot);
        snapshot.kill_switch = KillSwitchMode::AlwaysOn;
        snapshot.kill_switch_state = KillSwitchState::Blocking;
        snapshot.dns.status = crate::control::DnsSecurityStatus::Protected;
        app.runtime.real_ip = Some("198.51.100.1".into());
        app.runtime.public_ip = "203.0.113.5".into();
        let out = render_to_string(&app, 60, 20);
        assert!(
            out.contains("PROTECTED") && !out.contains("[f] why"),
            "{out}"
        );

        std::sync::Arc::make_mut(&mut app.control_snapshot)
            .dns
            .status = crate::control::DnsSecurityStatus::Unverified;
        let out = render_to_string(&app, 60, 20);
        assert!(out.contains("PARTIAL") && out.contains("[f] why"), "{out}");
    }

    #[test]
    fn an_exposed_guard_points_to_its_evidence() {
        let app = App::new_test();
        let out = render_to_string(&app, 40, 16);
        assert!(out.contains("[f] why"), "{out}");
    }

    fn flipped(app: &mut App) {
        app.flip_state_mut(crate::app::FocusedPanel::Security)
            .set_showing_back(true);
    }

    #[test]
    fn the_evidence_face_shows_each_reading_and_its_age() {
        let mut app = App::new_test();
        app.runtime.public_ip = "203.0.113.5".into();
        app.runtime.real_ip = Some("203.0.113.5".into());
        app.runtime.last_egress_check = Some(Instant::now());
        app.runtime.dns_server = "192.168.1.1".into();
        flipped(&mut app);
        let out = render_to_string(&app, 60, 24);
        assert!(out.contains("Exit IPv4  : 203.0.113.5 · just now"), "{out}");
        assert!(out.contains("Real IPv4  : 203.0.113.5"), "{out}");
        assert!(out.contains("DNS in use : 192.168.1.1"), "{out}");
        assert!(out.contains("DNS asked  : none"), "{out}");
        assert!(out.contains("Kill switch: "), "{out}");
    }

    #[test]
    fn a_stale_reading_says_unavailable_with_its_age() {
        let mut app = App::new_test();
        app.runtime.public_ip = "203.0.113.5".into();
        let long_ago = Instant::now()
            .checked_sub(app.telemetry_stale_after() + Duration::from_secs(120))
            .expect("instant in range");
        app.runtime.last_egress_check = Some(long_ago);
        flipped(&mut app);
        let out = render_to_string(&app, 60, 24);
        let exit = out
            .lines()
            .find(|line| line.contains("Exit IPv4"))
            .expect("exit row");
        assert!(
            exit.contains("unavailable") && exit.contains("m ago"),
            "{out}"
        );
        assert!(!exit.contains("203.0.113.5"), "{out}");
    }

    /// 27×10 is the Guard at 80×24; an address goes on its own line rather than being cut.
    #[test]
    fn the_evidence_face_never_cuts_an_address_at_80_columns() {
        let mut app = App::new_test();
        app.runtime.public_ip = "203.113.200.100".into();
        app.runtime.last_egress_check = Some(Instant::now());
        flipped(&mut app);
        let out = render_to_string(&app, 27, 10);
        assert!(out.contains("Exit IPv4 · just now"), "{out}");
        assert!(out.contains("  203.113.200.100"), "{out}");
        assert!(out.contains("… z shows all"), "{out}");
    }

    /// With the kill switch the only failing check, it leads, so 80×24 still says why.
    #[test]
    fn the_failing_check_leads_the_evidence_at_80_columns() {
        let mut app = App::new_test();
        let view = crate::app::connection::test_view("alpha", Phase::Up);
        let id = view.profile_id.clone();
        app.set_tunnels_for_test(vec![view], Some(id));
        std::sync::Arc::make_mut(&mut app.control_snapshot)
            .dns
            .status = crate::control::DnsSecurityStatus::Protected;
        app.runtime.real_ip = Some("198.51.100.1".into());
        app.runtime.public_ip = "203.0.113.5".into();
        app.runtime.last_egress_check = Some(Instant::now());
        flipped(&mut app);
        let out = render_to_string(&app, 27, 10);
        let first = out.lines().nth(1).unwrap_or_default();
        assert!(first.contains("Kill switch"), "{out}");
    }

    /// A wide Guard in a 24-row terminal has 8 rows: the advice goes before any real row.
    #[test]
    fn a_short_wide_panel_gives_up_the_advice_before_a_row() {
        let mut app = App::new_test();
        app.runtime.public_ipv6 = Some("2001:db8::1".to_string());
        let lines = compact_to_fit(build_exposed_audit(&app, Verdict::Exposed, 60), 8);
        let text = lines.iter().map(line_text).collect::<Vec<_>>().join("\n");
        assert!(!text.contains("Connect"), "{text}");
        assert!(text.contains("Exit IPv6"), "{text}");
        assert!(text.contains("Killswitch"), "{text}");
    }

    /// One healthy probe must not be able to stamp "just now" over readings
    /// that stopped refreshing minutes ago.
    #[test]
    fn the_footer_reports_the_oldest_reading_not_the_newest() {
        let mut s = baseline_protected_state(52);
        s.egress_age = Some(Duration::from_secs(2));
        s.dns_age = Some(Duration::from_secs(240));

        let footer = build_protected_audit(&s)
            .iter()
            .map(line_text)
            .find(|text| text.starts_with("Updated"))
            .expect("footer missing");

        assert_eq!(
            footer, "Updated 4m ago",
            "the footer must age with the stalest reading on display"
        );
    }

    #[test]
    fn the_footer_waits_while_any_shown_reading_has_never_landed() {
        let mut s = baseline_protected_state(52);
        s.dns_age = None;

        let footer = build_protected_audit(&s)
            .iter()
            .map(line_text)
            .find(|text| text.starts_with("Updated"))
            .expect("footer missing");

        assert_eq!(footer, "Updated pending…");
    }

    #[test]
    fn a_stale_resolver_read_renders_unavailable() {
        let mut s = baseline_protected_state(52);
        s.dns_age = Some(Duration::from_secs(600));

        let lines = build_protected_audit(&s);
        let dns = row_named(&lines, "DNS");

        assert!(dns.contains(constants::MSG_UNAVAILABLE), "{dns:?}");
        assert!(!dns.contains("1.1.1.1"), "{dns:?}");
    }

    /// The VPN's intended resolvers are policy Vortix asked for, not a
    /// reading it took, so they have no age to go stale.
    #[test]
    fn the_vpns_intended_resolver_never_goes_stale() {
        let mut s = baseline_protected_state(52);
        s.dns_observed = false;
        s.dns_age = Some(Duration::from_secs(6000));

        let dns = row_named(&build_protected_audit(&s), "DNS");
        assert!(dns.contains("1.1.1.1"), "{dns:?}");
        assert!(!dns.contains(constants::MSG_UNAVAILABLE), "{dns:?}");
    }

    /// A success mark belongs to an address. Without one the row is waiting,
    /// whatever the derived status says.
    #[test]
    fn exit_ipv6_is_never_ticked_without_an_address() {
        let mut s = baseline_protected_state(52);
        s.real_ipv6 = RealAddress::Observed("2401:4900::abcd".to_string());
        s.public_ipv6 = None;
        s.ipv6_status = Ipv6RowStatus::Masked;

        let lines = build_protected_audit(&s);
        assert_ne!(
            sigil_of(&lines, "Exit IPv6"),
            "✓",
            "`checking…` must never render as a confirmed exit address"
        );
    }

    #[test]
    fn a_stale_ipv6_probe_renders_unavailable() {
        let mut s = baseline_protected_state(52);
        s.real_ipv6 = RealAddress::Observed("2401:4900::abcd".to_string());
        s.public_ipv6 = Some("2401:4900::1234".to_string());
        s.ipv6_status = Ipv6RowStatus::Masked;
        s.ipv6_age = Some(Duration::from_secs(600));

        let lines = build_protected_audit(&s);
        let exit_v6 = row_named(&lines, "Exit IPv6");
        assert!(exit_v6.contains(constants::MSG_UNAVAILABLE), "{exit_v6:?}");
        assert!(!exit_v6.contains("2401:4900::1234"), "{exit_v6:?}");
    }

    /// A probe that gave up leaves a placeholder in the exit-address field.
    /// Comparing that placeholder against the real address is not evidence of
    /// masking, so it must not produce a success mark.
    #[test]
    fn a_placeholder_exit_address_is_an_unknown_not_a_masked_exit() {
        let mut app = App::new_test();
        app.runtime.real_ip = Some("171.61.21.20".to_string());

        for placeholder in [
            constants::MSG_UNAVAILABLE,
            constants::MSG_DETECTING,
            constants::MSG_FETCHING,
            "Error: no route to host",
            "",
        ] {
            app.runtime.public_ip = placeholder.to_string();
            assert_eq!(
                derive_ip_status(&app),
                IpStatus::Pending,
                "`{placeholder}` is not an address and must not be judged as one"
            );
        }

        app.runtime.public_ip = "203.0.113.9".to_string();
        assert_eq!(derive_ip_status(&app), IpStatus::Masked);
        app.runtime.public_ip = "171.61.21.20".to_string();
        assert_eq!(derive_ip_status(&app), IpStatus::Leaking);
    }

    // ── Cipher strength classification ────────────────────────────────────

    #[test]
    fn classify_cipher_modern_aead() {
        for name in [
            "ChaCha20-Poly1305",
            "chacha20-poly1305",
            "AES-256-GCM",
            "AES-128-GCM",
            "AES-192-GCM",
            "XChaCha20-Poly1305",
        ] {
            assert_eq!(
                classify_cipher(name),
                CipherStrength::Modern,
                "{name} should be Modern"
            );
        }
    }

    #[test]
    fn classify_cipher_strong_non_aead() {
        for name in ["AES-256-CBC", "AES-256-CTR", "AES-192-CBC"] {
            assert_eq!(
                classify_cipher(name),
                CipherStrength::Strong,
                "{name} should be Strong"
            );
        }
    }

    #[test]
    fn classify_cipher_deprecated() {
        for name in ["3DES-CBC", "DES-EDE3-CBC", "AES-128-CBC"] {
            assert_eq!(
                classify_cipher(name),
                CipherStrength::Deprecated,
                "{name} should be Deprecated"
            );
        }
    }

    #[test]
    fn classify_cipher_insecure() {
        for name in [
            "BF-CBC",
            "blowfish-cbc",
            "DES-CBC",
            "DES",
            "RC4",
            "RC2-CBC",
            "NULL",
            "CAST5-CBC",
            "IDEA-CBC",
        ] {
            assert_eq!(
                classify_cipher(name),
                CipherStrength::Insecure,
                "{name} should be Insecure"
            );
        }
    }

    #[test]
    fn classify_cipher_unknown_is_cautiously_deprecated() {
        // Unknown ciphers must NOT be labelled Modern — that would
        // green-light a string we've never seen.
        assert_eq!(
            classify_cipher("MysteryCipher-256"),
            CipherStrength::Deprecated
        );
        assert_eq!(classify_cipher("N/A"), CipherStrength::Deprecated);
    }

    #[test]
    fn classify_cipher_does_not_misread_3des_as_single_des() {
        // Order-of-checks regression: `3DES-CBC` contains `DES-CBC` as a
        // substring; the single-DES rule must skip it via the `!3DES`
        // guard so it lands in Deprecated, not Insecure.
        assert_eq!(classify_cipher("3DES-CBC"), CipherStrength::Deprecated);
        assert_eq!(classify_cipher("DES-EDE3-CBC"), CipherStrength::Deprecated);
    }

    // ── Encryption row rendering driven by cipher strength ────────────────

    #[test]
    fn protected_encryption_modern_cipher_is_muted_with_strength_inline() {
        let s = baseline_protected_state(48);
        let lines = build_protected_audit(&s);
        let enc_idx = lines
            .iter()
            .position(|l| line_text(l).starts_with("Encryption"))
            .expect("Encryption row missing");
        let text = line_text(&lines[enc_idx]);
        assert!(
            text.contains("modern AEAD"),
            "modern cipher must surface strength label, got {text:?}"
        );
        let sigil = lines[enc_idx].spans.last().unwrap();
        assert!(sigil.content.trim_end() == "✓");
        assert!(!sigil.style.add_modifier.contains(Modifier::BOLD));
        // No alarm sub-line follows a modern cipher.
        let next_text = line_text(&lines[enc_idx + 1]);
        assert!(
            !next_text.contains("AES-GCM") && !next_text.contains("broken"),
            "modern cipher must not have an alarm sub-line, got {next_text:?}"
        );
    }

    #[test]
    fn protected_encryption_insecure_cipher_alarms_with_subline() {
        let mut s = baseline_protected_state(60);
        s.encryption = "BF-CBC".to_string();
        let lines = build_protected_audit(&s);
        let enc_idx = lines
            .iter()
            .position(|l| line_text(l).starts_with("Encryption"))
            .expect("Encryption row missing");
        let text = line_text(&lines[enc_idx]);
        assert!(
            text.contains("INSECURE"),
            "insecure cipher must say INSECURE, got {text:?}"
        );
        let sigil = lines[enc_idx].spans.last().unwrap();
        assert!(sigil.content.trim_end() == "✗");
        assert!(sigil.style.add_modifier.contains(Modifier::BOLD));
        let sub_text = line_text(&lines[enc_idx + 1]);
        assert!(
            sub_text.contains("broken cipher"),
            "alarm sub-line missing for insecure cipher, got {sub_text:?}"
        );
    }

    #[test]
    fn protected_encryption_deprecated_cipher_warns_with_subline() {
        let mut s = baseline_protected_state(60);
        s.encryption = "AES-128-CBC".to_string();
        let lines = build_protected_audit(&s);
        let enc_idx = lines
            .iter()
            .position(|l| line_text(l).starts_with("Encryption"))
            .expect("Encryption row missing");
        let text = line_text(&lines[enc_idx]);
        assert!(text.contains("deprecated"), "got {text:?}");
        let sigil = lines[enc_idx].spans.last().unwrap();
        assert!(sigil.content.trim_end() == "⚠");
        assert!(sigil.style.add_modifier.contains(Modifier::BOLD));
        let sub_text = line_text(&lines[enc_idx + 1]);
        assert!(
            sub_text.contains("upgrade to AES-GCM"),
            "deprecated cipher sub-line missing, got {sub_text:?}"
        );
    }

    // ── PROTECTED branch (pure-function tests against build_protected_audit) ──

    #[test]
    fn protected_renders_section_words_and_no_loud_banner() {
        // section words `Identity` / `Defense` replace the bold
        // `PROTECTED` headline.
        let s = baseline_protected_state(34);
        let lines = build_protected_audit(&s);
        let all_text: String = lines.iter().map(line_text).collect::<Vec<_>>().join("\n");

        assert!(
            all_text.contains("Identity"),
            "section word `Identity` missing:\n{all_text}"
        );
        assert!(
            all_text.contains("Defense"),
            "section word `Defense` missing:\n{all_text}"
        );
        assert!(
            !all_text.contains("PROTECTED"),
            "loud `PROTECTED` banner must be removed:\n{all_text}"
        );
    }

    #[test]
    fn protected_sigils_render_in_right_column() {
        // every row ends in the right-pinned sigil column.
        let s = baseline_protected_state(40);
        let lines = build_protected_audit(&s);
        let exit_line = lines
            .iter()
            .find(|l| line_text(l).starts_with("Exit IP"))
            .expect("Exit IP row missing");
        let dns_line = lines
            .iter()
            .find(|l| line_text(l).starts_with("DNS"))
            .expect("DNS row missing");

        for row in [exit_line, dns_line] {
            let last_span = row.spans.last().expect("non-empty row");
            assert!(
                last_span.content.trim_end() == "✓",
                "sigil must be last span on row (got {:?}):\n{row:?}",
                last_span.content
            );
        }
    }

    #[test]
    fn protected_all_ok_state_has_no_bold_modifiers() {
        // in the all-OK state every sigil renders muted (no BOLD).
        let s = baseline_protected_state(34);
        let lines = build_protected_audit(&s);
        for line in &lines {
            for span in &line.spans {
                assert!(
                    !span.style.add_modifier.contains(Modifier::BOLD),
                    "all-OK state must not bold any span (offender: {:?})",
                    span.content
                );
            }
        }
    }

    #[test]
    fn unverified_dns_policy_warns_without_claiming_a_leak() {
        use crate::control::DnsSecurityStatus;
        let mut s = baseline_protected_state(40);
        s.dns_status = DnsSecurityStatus::Unverified;
        let lines = build_protected_audit(&s);

        let dns_idx = lines
            .iter()
            .position(|l| line_text(l).starts_with("DNS"))
            .expect("DNS row missing");
        let dns_sigil = lines[dns_idx].spans.last().expect("non-empty DNS row");
        assert!(
            dns_sigil.content.trim_end() == "⚠",
            "unverified DNS sigil must be a warning (got {:?})",
            dns_sigil.content
        );
        assert!(
            dns_sigil.style.add_modifier.contains(Modifier::BOLD),
            "unverified DNS sigil must be BOLD"
        );

        let dns_text = line_text(&lines[dns_idx]);
        assert!(
            dns_text.contains("Unverified"),
            "unverified DNS must explain itself on its compact row (got {dns_text:?})"
        );
        assert!(!dns_text.contains("leak"));

        // Exit IP row stays calm.
        let ip_idx = lines
            .iter()
            .position(|l| line_text(l).starts_with("Exit IP"))
            .expect("Exit IP row missing");
        for span in &lines[ip_idx].spans {
            assert!(
                !span.style.add_modifier.contains(Modifier::BOLD),
                "Exit IP row must stay muted while DNS warns: {:?}",
                span.content
            );
        }
    }

    #[test]
    fn protected_killswitch_auto_blocking_is_loud_with_subline() {
        // Auto + Blocking is the alarm state — bright sigil
        // and a "press r to reconnect" sub-line.
        let mut s = baseline_protected_state(40);
        s.killswitch_mode = KillSwitchMode::Auto;
        s.killswitch_state = KillSwitchState::Blocking;
        let lines = build_protected_audit(&s);

        let ks_idx = lines
            .iter()
            .position(|l| line_text(l).starts_with("Killswitch"))
            .expect("Killswitch row missing");
        let ks_row_text = line_text(&lines[ks_idx]);
        assert!(
            ks_row_text.contains("VPN dropped"),
            "Auto+Blocking value must say `VPN dropped`, got {ks_row_text:?}"
        );
        let ks_sigil = lines[ks_idx].spans.last().expect("non-empty row");
        assert!(ks_sigil.content.trim_end() == "⚠");
        assert!(ks_sigil.style.add_modifier.contains(Modifier::BOLD));

        let sub_text = line_text(&lines[ks_idx + 1]);
        assert!(
            sub_text.contains("press r to reconnect"),
            "alarm sub-line missing: {sub_text:?}"
        );
    }

    #[test]
    fn protected_no_v6_connectivity_keeps_legacy_real_ip_and_exit_ip_labels() {
        let s = baseline_protected_state(48);
        let lines = build_protected_audit(&s);
        let all_text: String = lines.iter().map(line_text).collect::<Vec<_>>().join("\n");
        assert!(
            all_text.contains("Real IP   :") && all_text.contains("Exit IP   :"),
            "labels stay as `Real IP` / `Exit IP` when no v6 present: {all_text}"
        );
        assert!(
            !all_text.contains("Real IPv6") && !all_text.contains("Exit IPv6"),
            "no v6 rows when no v6 connectivity: {all_text}"
        );
    }

    #[test]
    fn protected_v6_present_renames_v4_label_and_renders_ok_v6_row() {
        let mut s = baseline_protected_state(60);
        s.real_ipv6 = RealAddress::Observed("2401:4900::abcd".to_string());
        s.public_ipv6 = Some("2001:db8::1".to_string());
        s.ipv6_status = Ipv6RowStatus::Masked;
        let lines = build_protected_audit(&s);
        let all_text: String = lines.iter().map(line_text).collect::<Vec<_>>().join("\n");
        assert!(
            all_text.contains("Real IPv4") && all_text.contains("Exit IPv4"),
            "v4 rows must switch to explicit IPv4 labels when v6 present: {all_text}"
        );
        let exit_v6_idx = lines
            .iter()
            .position(|l| line_text(l).starts_with("Exit IPv6"))
            .expect("Exit IPv6 row missing");
        let v6_line = &lines[exit_v6_idx];
        assert!(line_text(v6_line).contains("2001:db8::1"));
        assert_eq!(v6_line.spans.last().unwrap().content.trim_end(), "✓");
    }

    #[test]
    fn protected_v6_leaking_alarms_exit_ipv6_row() {
        let mut s = baseline_protected_state(60);
        s.real_ipv6 = RealAddress::Observed("2401:4900::abcd".to_string());
        s.public_ipv6 = Some("2401:4900::abcd".to_string());
        s.ipv6_status = Ipv6RowStatus::Leaking;
        let lines = build_protected_audit(&s);
        let exit_v6_idx = lines
            .iter()
            .position(|l| line_text(l).starts_with("Exit IPv6"))
            .expect("Exit IPv6 row missing");
        let v6_line = &lines[exit_v6_idx];
        assert_eq!(v6_line.spans.last().unwrap().content.trim_end(), "✗");
        let sub_text = line_text(&lines[exit_v6_idx + 1]);
        assert!(
            sub_text.contains("v6 exposed"),
            "alarm sub-line: {sub_text:?}"
        );
    }

    #[test]
    fn protected_v6_pending_renders_checking_in_real_ipv6_row() {
        let mut s = baseline_protected_state(60);
        s.real_ipv6 = RealAddress::Unknown;
        s.public_ipv6 = Some("2401:4900::abcd".to_string());
        s.ipv6_status = Ipv6RowStatus::Pending;
        let lines = build_protected_audit(&s);
        let real_v6_idx = lines
            .iter()
            .position(|l| line_text(l).starts_with("Real IPv6"))
            .expect("Real IPv6 row missing");
        let text = line_text(&lines[real_v6_idx]);
        assert!(
            text.contains("checking…"),
            "Real IPv6 must show checking…: {text:?}"
        );
    }

    #[test]
    fn completed_v6_probe_without_exit_renders_not_detected() {
        let mut s = baseline_protected_state(60);
        s.real_ipv6 = RealAddress::Observed("2401:4900::abcd".to_string());
        s.public_ipv6 = None;
        s.ipv6_status = Ipv6RowStatus::Unavailable;

        let lines = build_protected_audit(&s);
        let exit_v6 = lines
            .iter()
            .find(|line| line_text(line).starts_with("Exit IPv6"))
            .expect("Exit IPv6 row missing");

        assert!(line_text(exit_v6).contains("not detected"));
        assert!(!line_text(exit_v6).contains("checking"));
    }

    #[test]
    fn protected_dns_provider_inlines_without_subbullet() {
        // provider collapses inline as `1.1.1.1 · Cloudflare`.
        // No `Provider:` sub-row.
        let s = baseline_protected_state(40);
        let lines = build_protected_audit(&s);
        let all_text: String = lines.iter().map(line_text).collect::<Vec<_>>().join("\n");
        assert!(
            all_text.contains("1.1.1.1 · Cloudflare"),
            "DNS provider must inline: {all_text}"
        );
        assert!(
            !all_text.contains("Provider:"),
            "no `Provider:` sub-bullet allowed: {all_text}"
        );
    }

    #[test]
    fn primary_without_vpn_dns_warns_instead_of_claiming_protection() {
        use crate::control::DnsSecurityStatus;
        let mut s = baseline_protected_state(52);
        s.dns_status = DnsSecurityStatus::NotRequested;

        let lines = build_protected_audit(&s);
        let dns_idx = lines
            .iter()
            .position(|line| line_text(line).starts_with("DNS"))
            .expect("DNS row missing");

        assert_eq!(
            lines[dns_idx]
                .spans
                .last()
                .expect("DNS sigil")
                .content
                .trim(),
            "⚠"
        );
        assert!(line_text(&lines[dns_idx]).contains("Not provided"));
    }

    #[test]
    fn protected_renders_real_ip_and_exit_ip_as_separate_rows() {
        // The split-row redesign: Real IP (your ISP-visible IP) lives
        // in its own row alongside Exit IP (the world-visible IP).
        // Both must appear in the Protected branch with different
        // values when masking works.
        let s = baseline_protected_state(40);
        let lines = build_protected_audit(&s);
        let all_text: String = lines.iter().map(line_text).collect::<Vec<_>>().join("\n");
        assert!(
            all_text.contains("Real IP") && all_text.contains("203.0.113.5"),
            "Real IP row must render with cached real IP: {all_text}"
        );
        assert!(
            all_text.contains("Exit IP") && all_text.contains("1.2.3.4"),
            "Exit IP row must render with current public IP: {all_text}"
        );
    }

    #[test]
    fn protected_location_has_its_own_row_not_inlined_with_exit_ip() {
        // Location lives in its own row now — the Exit IP row should
        // NOT inline location with `·` separator any more.
        let s = baseline_protected_state(50);
        let lines = build_protected_audit(&s);
        let exit_line_text = lines
            .iter()
            .map(line_text)
            .find(|t| t.starts_with("Exit IP"))
            .expect("Exit IP row missing");
        assert!(
            !exit_line_text.contains("·"),
            "Exit IP must not inline location with `·`: {exit_line_text:?}"
        );
        let loc_line_text = lines
            .iter()
            .map(line_text)
            .find(|t| t.starts_with("Location"))
            .expect("Location row missing");
        assert!(
            loc_line_text.contains("US-East"),
            "Location row must render the geo value: {loc_line_text:?}"
        );
    }

    #[test]
    fn protected_long_ks_phrase_removed_in_default_render() {
        // long KS status phrase (the multi-clause "firewall engaged …
        // only VPN traffic permitted") must not render in the default
        // PROTECTED state. The mode label is enough; the phrase only
        // surfaces as an alarm sub-line.
        let s = baseline_protected_state(60);
        let lines = build_protected_audit(&s);
        let all_text: String = lines.iter().map(line_text).collect::<Vec<_>>().join("\n");
        assert!(
            !all_text.contains("only VPN traffic permitted"),
            "long KS phrase must not render in default state: {all_text}"
        );
        assert!(
            !all_text.contains("watching — will engage"),
            "long KS phrase must not render in default state: {all_text}"
        );
    }

    #[test]
    fn protected_footer_says_updated_not_last_checked() {
        // `Updated 3s ago` (not `Last checked: 3s ago`).
        let s = baseline_protected_state(34);
        let lines = build_protected_audit(&s);
        let footer_text = line_text(lines.last().expect("footer"));
        assert!(
            footer_text.contains("Updated"),
            "footer must say `Updated`: {footer_text}"
        );
        assert!(
            !footer_text.contains("Last checked"),
            "old `Last checked` wording must be gone: {footer_text}"
        );
    }

    #[test]
    fn protected_section_headers_drop_below_width_threshold() {
        // section words drop at panel widths < threshold.
        let mut s = baseline_protected_state(20);
        s.show_section_headers = true;
        let lines = build_protected_audit(&s);
        let all_text: String = lines.iter().map(line_text).collect::<Vec<_>>().join("\n");
        assert!(
            !all_text.contains("Identity"),
            "section words must drop at narrow widths: {all_text}"
        );
        assert!(
            !all_text.contains("Defense"),
            "section words must drop at narrow widths: {all_text}"
        );
        for label in ["Real", "Exit", "Loc", "DNS", "KS", "Enc"] {
            assert!(
                all_text.contains(label),
                "row `{label}` missing at narrow width:\n{all_text}"
            );
        }
    }

    #[test]
    fn protected_no_legend_in_panel() {
        // sigil legend lives in the help overlay, never in the panel.
        let s = baseline_protected_state(40);
        let lines = build_protected_audit(&s);
        let all_text: String = lines.iter().map(line_text).collect::<Vec<_>>().join("\n");
        assert!(
            !all_text.contains("Legend"),
            "panel must not render sigil legend: {all_text}"
        );
    }

    // ── PARTIAL branch (rendered) ───────────────────────────────────────────

    #[test]
    fn no_tunnels_renders_exposed_with_banner_and_polish() {
        let app = App::new_test();
        assert_eq!(app.tunnel_count(), 0);

        let out = render_to_string(&app, 60, 20);
        // Loud EXPOSED banner is the eye-catcher when no VPN is up.
        assert!(
            out.contains("EXPOSED"),
            "EXPOSED banner must be present:\n{out}"
        );
        // Real IP + Exit IP rows present (same value in EXPOSED — that
        // IS the leak visualization) + alarm sub-line on Exit IP.
        assert!(out.contains("Real IP"), "Real IP row missing:\n{out}");
        assert!(out.contains("Exit IP"), "Exit IP row missing:\n{out}");
        assert!(
            out.contains("no VPN — your real IPv4 is visible"),
            "EXPOSED alarm sub-line missing:\n{out}"
        );
        // No legend inside the panel — lives in `?` overlay now.
        assert!(
            !out.contains("Legend:"),
            "EXPOSED must not render the in-panel legend:\n{out}"
        );
    }

    #[test]
    fn partial_with_primary_renders_real_ip_not_split_route_noexit() {
        // Regression for the "Role=Primary everywhere else but Security
        // Guard says split-route — no exit" bug. When PARTIAL fires from
        // a degraded-defense signal (e.g. killswitch=Off) but a primary
        // tunnel IS up and owning the default route, the IP row must
        // show the real exit IP, not the "no exit" placeholder.
        let mut state = baseline_protected_state(60);
        state.public_ip = "46.101.235.146".to_string();
        state.location = Some("Frankfurt am Main, DE".to_string());
        state.ip_status = IpStatus::Masked;
        state.killswitch_mode = KillSwitchMode::Off;
        state.killswitch_state = crate::control::killswitch::KillSwitchState::Disabled;

        let lines = build_partial_audit(&state);
        let body: String = lines.iter().map(line_text).collect::<Vec<_>>().join("\n");

        assert!(
            body.contains("46.101.235.146"),
            "real exit IP missing in PARTIAL-with-primary IP row:\n{body}"
        );
        assert!(
            !body.contains("split-route"),
            "must not render `split-route — no exit` when a primary owns the route:\n{body}"
        );
    }

    #[test]
    fn a_short_panel_sheds_decoration_before_the_killswitch_row() {
        // `compact_to_fit` truncated from the bottom, so at 80x24 the
        // panel dropped `Killswitch` — the only row saying whether
        // anything was protected — while keeping section headers and
        // Location above it.
        // Dual-stack is the tight case: four identity rows plus a leak
        // sub-line. A v4-only fixture never overflows far enough to reach
        // the verdict rows, so it cannot catch a shed that silently fails.
        let mut state = baseline_protected_state(60);
        state.real_ipv6 = RealAddress::new(Some("2401:4900:890c::1".to_string()), false);
        state.public_ipv6 = Some("2401:4900:890c::1".to_string());
        state.ipv6_status = Ipv6RowStatus::Leaking;
        let full = build_protected_audit(&state);
        assert!(
            full.iter().any(|l| line_text(l).contains("Killswitch")),
            "fixture must contain the row under test"
        );
        assert!(
            full.iter().any(|l| line_text(l).contains("Location")),
            "fixture must contain a sheddable row, or the test proves nothing"
        );

        for height in 5..full.len() {
            let compacted = compact_to_fit(full.clone(), height);
            assert!(
                compacted.len() <= height,
                "compaction must respect the height budget"
            );
            assert!(
                compacted
                    .iter()
                    .any(|l| line_text(l).contains("Killswitch")),
                "the killswitch row must survive compaction at height {height}:\n{}",
                compacted
                    .iter()
                    .map(line_text)
                    .collect::<Vec<_>>()
                    .join("\n")
            );
        }
    }

    #[test]
    fn primary_with_a_pending_exit_address_never_claims_no_exit() {
        // A full dual-stack tunnel (`AllowedIPs = 0.0.0.0/0, ::/0`) was
        // rendering `split-route — no exit` for both families while the
        // kernel routed every packet through it, because the exit probe
        // had not landed yet and an empty address was read as "no exit".
        let mut state = baseline_protected_state(60);
        state.has_primary = true;
        state.public_ip = String::new();
        state.public_ipv6 = None;
        state.real_ipv6 = RealAddress::new(Some("2401:4900:890c::1".to_string()), false);

        let lines = build_partial_audit(&state);
        let body: String = lines.iter().map(line_text).collect::<Vec<_>>().join("\n");

        assert!(
            !body.contains("split-route"),
            "a primary owns the route, so this is a pending probe, not a split-only topology:\n{body}"
        );
        assert!(
            body.contains("checking…"),
            "a pending exit address must say so:\n{body}"
        );
    }

    #[test]
    fn partial_without_primary_keeps_split_route_no_exit_row() {
        // Mirror of the above: with no primary, the IP row remains the
        // not-applicable placeholder so the panel doesn't lie about an
        // exit posture that doesn't exist. An empty address alone no
        // longer means this — a primary whose probe is still in flight
        // also has none, and that is `checking…`, not "no exit".
        let mut state = baseline_protected_state(60);
        state.has_primary = false;
        state.public_ip = String::new();
        state.location = None;
        state.ip_status = IpStatus::Pending;

        let lines = build_partial_audit(&state);
        let body: String = lines.iter().map(line_text).collect::<Vec<_>>().join("\n");

        assert!(
            body.contains("split-route"),
            "split-only PARTIAL must still show split-route — no exit:\n{body}"
        );
    }

    /// Each row's freshness must come from its own probe. The fields share
    /// one panel but not one clock: collapsing them onto a single tick was
    /// what let a resolver reading that had not landed for minutes render
    /// with the same age as an egress reading taken a second ago.
    #[test]
    fn the_panel_reads_each_row_freshness_from_its_own_observation() {
        let mut app = App::new_test();
        let now = Instant::now();
        let long_ago = now
            .checked_sub(app.telemetry_stale_after() + Duration::from_secs(30))
            .expect("instant in range");
        app.runtime.last_egress_check = Some(now);
        app.runtime.last_dns_check = Some(long_ago);

        let state = collect_state(&app, None, 60);

        assert!(
            !state.is_stale(state.egress_age),
            "the egress reading was taken just now"
        );
        assert!(
            state.is_stale(state.dns_age),
            "the resolver reading is older than the staleness window and must say so"
        );
    }

    /// With only a split tunnel or mesh network up, traffic still leaves from
    /// the real address, so its location shows instead of waiting forever.
    #[test]
    fn without_an_exit_the_real_location_stands() {
        let mut app = App::new_test();
        app.runtime.location = "Agra, IN".into();
        assert_eq!(
            collect_state(&app, None, 60).location.as_deref(),
            Some("Agra, IN")
        );
        app.runtime.location = constants::MSG_DETECTING.into();
        assert_eq!(collect_state(&app, None, 60).location, None);
    }

    #[test]
    fn dns_row_prefers_canonical_vpn_intent_over_stale_telemetry() {
        let mut app = App::new_test();
        app.runtime.dns_server = "192.168.1.100".into();
        std::sync::Arc::make_mut(&mut app.control_snapshot)
            .dns
            .intended_servers = vec!["10.80.0.1".parse().unwrap(), "1.1.1.1".parse().unwrap()];
        std::sync::Arc::make_mut(&mut app.control_snapshot)
            .dns
            .status = crate::control::DnsSecurityStatus::Protected;

        assert_eq!(dns_display_value(&app), "10.80.0.1, 1.1.1.1");
    }

    #[test]
    fn partial_renders_banner_section_words_and_killswitch_row() {
        // The PARTIAL banner sits at the top; below it the `Identity` /
        // `Defense` section words and a single Killswitch row in the
        // right-column layout.
        let mut app = App::new_test();
        insert_idle_tunnel(&mut app, "alpha");
        // Deliberately diverge the obsolete runtime mirror: renderers must
        // follow the engine snapshot's policy exclusively.
        std::sync::Arc::make_mut(&mut app.control_snapshot).kill_switch = KillSwitchMode::AlwaysOn;
        std::sync::Arc::make_mut(&mut app.control_snapshot).kill_switch_state =
            KillSwitchState::Blocking;

        let out = render_to_string(&app, 60, 20);
        assert!(out.contains("PARTIAL"), "PARTIAL banner missing:\n{out}");
        assert!(out.contains("Identity"), "PARTIAL panel:\n{out}");
        assert!(out.contains("Defense"), "PARTIAL panel:\n{out}");
        assert!(out.contains("Killswitch"), "PARTIAL panel:\n{out}");
        assert!(out.contains("VPN-only"), "active mode label:\n{out}");
        assert!(!out.contains("Legend:"), "no in-panel legend:\n{out}");
    }

    #[test]
    fn a_leaking_ipv6_cannot_be_headlined_as_protected() {
        let mut app = App::new_test();
        insert_idle_tunnel(&mut app, "alpha");
        std::sync::Arc::make_mut(&mut app.control_snapshot).kill_switch = KillSwitchMode::AlwaysOn;
        std::sync::Arc::make_mut(&mut app.control_snapshot).kill_switch_state =
            KillSwitchState::Blocking;
        std::sync::Arc::make_mut(&mut app.control_snapshot)
            .dns
            .status = crate::control::DnsSecurityStatus::Protected;
        // A profile owns the default route, so IPv4 is carried by the tunnel.
        app.set_tunnels_for_test(Vec::new(), Some(ProfileId::new("alpha")));
        // An IPv4-only tunnel leaves IPv6 on the ISP link, so every
        // IPv6-reachable site still sees the real address.
        app.runtime.real_ipv6 = Some("2401:4900::abcd".to_string());
        app.runtime.public_ipv6 = Some("2401:4900::abcd".to_string());

        assert!(
            derive_ipv6_row_status(&app) == Ipv6RowStatus::Leaking,
            "the panel itself reports this state as exposed"
        );
        assert!(
            verdict_for_protected(&app, None) == Verdict::Partial,
            "the headline must not claim protection over its own `v6 exposed` row"
        );

        // Without the leak the same state is genuinely protected, so the
        // assertion above is about IPv6 and nothing else.
        app.runtime.public_ipv6 = Some("2a00:1450::1".to_string());
        assert!(
            verdict_for_protected(&app, None) == Verdict::Protected,
            "a masked IPv6 must still read as protected"
        );
    }

    #[test]
    fn partial_killswitch_off_renders_off_with_alarm() {
        let mut app = App::new_test();
        insert_idle_tunnel(&mut app, "alpha");
        std::sync::Arc::make_mut(&mut app.control_snapshot).kill_switch = KillSwitchMode::Off;
        std::sync::Arc::make_mut(&mut app.control_snapshot).kill_switch_state =
            KillSwitchState::Disabled;

        let out = render_to_string(&app, 70, 20);
        assert!(
            out.contains("Off"),
            "Off mode value missing in PARTIAL:\n{out}"
        );
        assert!(
            out.contains("not protecting"),
            "Off alarm sub-line missing:\n{out}"
        );
    }

    #[test]
    fn partial_killswitch_auto_renders_block_on_drop() {
        let mut app = App::new_test();
        insert_idle_tunnel(&mut app, "alpha");
        std::sync::Arc::make_mut(&mut app.control_snapshot).kill_switch = KillSwitchMode::Auto;
        std::sync::Arc::make_mut(&mut app.control_snapshot).kill_switch_state =
            KillSwitchState::Armed;

        let out = render_to_string(&app, 70, 20);
        assert!(
            out.contains("Block on drop"),
            "Auto mode label missing:\n{out}"
        );
    }

    #[test]
    fn partial_no_v6_connectivity_keeps_legacy_labels() {
        let mut app = App::new_test();
        insert_idle_tunnel(&mut app, "alpha");

        let out = render_to_string(&app, 70, 20);
        assert!(
            !out.contains("Real IPv6") && !out.contains("Exit IPv6"),
            "no v6 connectivity must not render IPv6 rows:\n{out}"
        );
        assert!(
            !out.contains("Not enforced"),
            "old IPv6 explainer must be gone:\n{out}"
        );
    }
}

#[cfg(test)]
mod gutter_tests {
    #[test]
    fn a_shortened_value_does_not_touch_its_sigil() {
        let line = super::audit_row(
            "Exit IPv6",
            "2401:4900:89ab:cdef:1234:5678:9abc:def0",
            super::Sigil::AlarmWarn,
            23,
        );
        let text: String = line
            .spans
            .iter()
            .map(|span| span.content.as_ref())
            .collect();
        assert!(text.contains(" ⚠"), "{text:?}");
    }
}
