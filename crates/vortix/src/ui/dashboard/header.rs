use crate::app::state::QualityLevel;
use crate::app::App;
use crate::control::{Phase, TunnelView};
use crate::ui::helpers;
use crate::{constants, ui::theme};
use ratatui::{
    layout::Rect,
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::Paragraph,
    Frame,
};
use unicode_width::UnicodeWidthStr;

/// Render the header bar from the engine snapshot's three states.
///
/// Branches:
/// * `tunnel_count == 0` → `⚠ Real: <public_ip>` warning form (no VPN; real
///   IP exposed). Replaces the legacy `○ DISCONNECTED ... Your IP:` row.
/// * `tunnel_count >= 1` and a primary is elected → today's single-tunnel
///   rendering (CONNECTING / CONNECTED / etc.) sourced from
///   `App::tunnel(primary)` and `app.runtime` telemetry. When
///   `tunnel_count >= 2`, a `Tunnels [ ... ]` strip is appended after the
///   primary segment with an overflow ladder for narrow widths.
/// * `tunnel_count >= 1` and no primary (e.g., only addressable secondaries
///   connected, kernel default route held elsewhere) → warning form +
///   tunnels strip.
///
/// Density via signaling: the strip only appears when N >= 2; a lone tunnel
/// keeps the existing single-line shape. When the strip cannot fit at the
/// current width, names are abbreviated to the first character, then
/// dropped with a `+N` overflow suffix, then the whole strip collapses to a
/// dot-row of badge chars (`[●●●● +1]`).
pub(super) fn render(frame: &mut Frame, app: &App, area: Rect) {
    let tunnel_count = app.tunnel_count();
    let primary = app.primary_id().cloned();
    let primary_snap = primary.as_ref().and_then(|id| app.tunnel(id));
    let startup_label = app.control_starting.then_some({
        if area.width >= 70 {
            "Starting…"
        } else {
            "S…"
        }
    });

    let ks_indicator = get_killswitch_indicator(app);

    // ── 0-active branch: no tunnels in the engine snapshot → real IPv4 exposed.
    // Show the explicit `○ DISCONNECTED` title here — the user's
    // mental model is "no VPN at all" and the title makes that
    // unambiguous. The no-primary-but-tunnels-up branch below still
    // uses the `⚠ Real:` form because saying DISCONNECTED there
    // would be a lie (tunnels ARE up, just split-route only).
    if tunnel_count == 0 {
        // A VPN Vortix did not start can still carry all traffic; saying
        // DISCONNECTED over it is false.
        let body = if app.control_snapshot.external.is_empty() {
            render_disconnected_line(app, ks_indicator.clone())
        } else {
            render_unmanaged_line(app, ks_indicator.clone())
        };
        let line = with_startup_signal(startup_label, body);
        frame.render_widget(Paragraph::new(line), area);
        return;
    }

    // ── ≥1-active branch with no elected primary: tunnels are up but
    // the kernel default route isn't theirs (split-only topology, or
    // an externally-adopted unauthoritative tunnel). Surface the
    // explicit `○ NO EXIT` title — different from DISCONNECTED
    // (tunnels ARE up) and from CONNECTED (no exit owner). Tunnels
    // strip still appends so the user sees what's connected.
    let Some(primary_snap) = primary_snap else {
        let snapshots = app.tunnels();
        let content_width = status_content_width(startup_label, area.width)
            .saturating_sub(u16::from(snapshots.len() >= 2) * 8);
        if let Some(transitional) = snapshots.iter().find(|tunnel| tunnel.phase != Phase::Up) {
            let mut line = with_startup_signal(
                startup_label,
                render_primary_line(app, transitional, ks_indicator.clone(), content_width),
            );
            if snapshots.len() >= 2 {
                line =
                    append_tunnels_strip(Some(app), line, &snapshots, primary.as_ref(), area.width);
            }
            frame.render_widget(Paragraph::new(line), area);
            return;
        }
        let mut line = with_startup_signal(
            startup_label,
            render_no_exit_line(app, ks_indicator.clone()),
        );
        line = append_tunnels_strip(Some(app), line, &snapshots, primary.as_ref(), area.width);
        frame.render_widget(Paragraph::new(line), area);
        return;
    };

    // ── Primary present: today's single-tunnel rendering, optionally with
    // the tunnels strip when N >= 2.
    let content_width = status_content_width(startup_label, area.width)
        .saturating_sub(u16::from(tunnel_count >= 2) * 8);
    let mut line = with_startup_signal(
        startup_label,
        render_primary_line(app, primary_snap, ks_indicator, content_width),
    );

    if tunnel_count >= 2 {
        let snapshots = app.tunnels();
        line = append_tunnels_strip(Some(app), line, &snapshots, primary.as_ref(), area.width);
    }

    frame.render_widget(Paragraph::new(line), area);
}

fn status_content_width(label: Option<&str>, width: u16) -> u16 {
    label.map_or(width, |label| {
        let prefix_width = label.width() + " │ ".width();
        width.saturating_sub(u16::try_from(prefix_width).unwrap_or(u16::MAX))
    })
}

fn with_startup_signal(label: Option<&'static str>, mut line: Line<'static>) -> Line<'static> {
    let Some(label) = label else {
        return line;
    };
    line.spans.insert(
        0,
        Span::styled(
            format!("{label} │ "),
            Style::default()
                .fg(theme::current().accent_primary)
                .add_modifier(Modifier::BOLD),
        ),
    );
    line
}

/// Build the `○ NO EXIT │ Real: <public_ip>` header used when ≥1
/// tunnel is in the engine snapshot but the kernel default route isn't
/// theirs (split-only topology, or an externally-adopted
/// unauthoritative tunnel). Distinguishes from
/// [`render_disconnected_line`] (genuine no-VPN) and from the
/// CONNECTED primary line. Vocabulary matches Security Guard's
/// "split-route — no exit" copy.
fn render_no_exit_line(app: &App, ks_indicator: Span<'static>) -> Line<'static> {
    // A mesh network is a private network, not an internet exit: connected
    // is the right word for it, with how many of its peers are up.
    let mesh = app.tunnels().into_iter().find(|tunnel| {
        tunnel.phase == Phase::Up
            && matches!(tunnel.protocol, crate::profile::ProtocolKind::Mesh(_))
    });
    let (text, color) = match mesh {
        None => ("\u{25cb} NO EXIT".to_string(), theme::current().warning),
        Some(tunnel) => {
            let peers = &tunnel.details.peers;
            let up = peers.iter().filter(|peer| peer.reachable()).count();
            let name = crate::ui::helpers::truncate_to_width(&tunnel.name, 16);
            let text = if peers.is_empty() {
                format!("\u{25cf} MESH {name}")
            } else {
                format!("\u{25cf} MESH {name} {up}/{}", peers.len())
            };
            (text, theme::current().success)
        }
    };
    let title = Span::styled(
        text,
        Style::default().fg(color).add_modifier(Modifier::BOLD),
    );
    Line::from(vec![
        title,
        helpers::divider_padded(),
        Span::styled(
            "Real: ",
            Style::default().fg(theme::current().text_secondary),
        ),
        Span::styled(
            app.runtime.public_ip.clone(),
            Style::default().fg(theme::current().text_primary),
        ),
        helpers::divider(),
        ks_indicator,
    ])
}

/// Build the `○ DISCONNECTED │ Real: <public_ip>` header used when the
/// engine snapshot holds zero tunnels — a genuine no-VPN state. The explicit
/// title was removed by the header redesign in favour of the `⚠ Real:`
/// form alone; that conflated "no exit selected" with "no VPN at all"
/// from the user's perspective, so the title is back. The killswitch
/// indicator still appends.
fn render_disconnected_line(app: &App, ks_indicator: Span<'static>) -> Line<'static> {
    Line::from(vec![
        Span::styled(
            "\u{25cb} DISCONNECTED",
            Style::default()
                .fg(theme::current().error)
                .add_modifier(Modifier::BOLD),
        ),
        helpers::divider_padded(),
        Span::styled(
            "Real: ",
            Style::default().fg(theme::current().text_secondary),
        ),
        Span::styled(
            // The last egress sample may still be the tunnel's exit right
            // after a disconnect; the gated real address is the truth.
            app.runtime
                .real_ip
                .clone()
                .unwrap_or_else(|| app.runtime.public_ip.clone()),
            Style::default().fg(theme::current().text_primary),
        ),
        helpers::divider(),
        ks_indicator,
    ])
}

/// `● UNMANAGED VPN (name) │ Exit: <ip>`: a tunnel Vortix did not start.
fn render_unmanaged_line(app: &App, ks_indicator: Span<'static>) -> Line<'static> {
    let external = &app.control_snapshot.external;
    let names = match external.as_slice() {
        [one] => one.clone(),
        [first, rest @ ..] => format!("{first} +{}", rest.len()),
        [] => String::new(),
    };
    Line::from(vec![
        Span::styled(
            format!("\u{25cf} UNMANAGED VPN ({names})"),
            Style::default()
                .fg(theme::current().warning)
                .add_modifier(Modifier::BOLD),
        ),
        helpers::divider_padded(),
        Span::styled(
            "Exit: ",
            Style::default().fg(theme::current().text_secondary),
        ),
        Span::styled(
            app.runtime.public_ip.clone(),
            Style::default().fg(theme::current().text_primary),
        ),
        helpers::divider(),
        ks_indicator,
    ])
}

/// A duration as `Nd HH:MM:SS`, dropping the units it doesn't need.
fn format_duration(elapsed: u64) -> String {
    let (h, m, s) = (elapsed / 3600, (elapsed % 3600) / 60, elapsed % 60);
    if elapsed >= 86400 {
        format!("{}d {:02}:{:02}:{:02}", elapsed / 86400, h % 24, m, s)
    } else if elapsed >= 3600 {
        format!("{h:02}:{m:02}:{s:02}")
    } else {
        format!("{:02}:{s:02}", elapsed / 60)
    }
}

/// The header line for a connected primary: identity, exit IP, uptime,
/// signal bars and the kill-switch indicator, thinned out below 84 columns.
fn connected_line(
    app: &App,
    primary_snap: &TunnelView,
    ks_indicator: Span<'static>,
    area_width: u16,
) -> Line<'static> {
    let profile_name = app.profile_display_name(&primary_snap.profile_id);
    // The dormant mode prefix used to reserve roughly 14 columns.
    // Keep the compact layout through normal 80-column terminals so
    // removing that prefix cannot clip the kill-switch signal.
    let compact = area_width < 84;
    let profile_name = if compact {
        crate::ui::helpers::truncate_to_width(&profile_name, 10)
    } else {
        profile_name
    };

    let uptime = format!(
        "▲{}",
        format_duration(primary_snap.since.elapsed().map_or(0, |d| d.as_secs()))
    );

    let quality_indicator = match QualityLevel::from_metrics(
        app.runtime.latency_ms,
        app.runtime.packet_loss,
        app.runtime.jitter_ms,
    ) {
        QualityLevel::Unknown => ("─────", theme::current().text_secondary),
        QualityLevel::Poor => ("●●○○○", theme::current().error),
        QualityLevel::Fair => ("●●●○○", theme::current().warning),
        QualityLevel::Excellent => ("●●●●●", theme::current().success),
    };

    // From the tunnel: the name may already be shortened.
    let proto_suffix = format!("/{})", primary_snap.protocol.short());

    let mut header_spans = vec![
        Span::styled(
            "● CONNECTED",
            Style::default()
                .fg(theme::current().success)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" (", Style::default().fg(theme::current().text_secondary)),
        Span::styled(
            profile_name,
            Style::default().fg(theme::current().text_secondary),
        ),
        Span::styled(
            proto_suffix,
            Style::default().fg(theme::current().accent_primary),
        ),
        helpers::divider_padded(),
        Span::styled(
            "VPN: ",
            Style::default().fg(theme::current().text_secondary),
        ),
        Span::styled(
            app.runtime.public_ip.clone(),
            Style::default().fg(theme::current().success),
        ),
    ];

    if !compact && !constants::is_unknown(&app.runtime.location) {
        let loc_budget = (area_width as usize / 4).max(10);
        header_spans.push(Span::styled(
            " @ ",
            Style::default().fg(theme::current().text_secondary),
        ));
        header_spans.push(Span::styled(
            crate::ui::helpers::truncate_to_width(&app.runtime.location, loc_budget),
            Style::default().fg(theme::current().accent_primary),
        ));
    }

    let details = &primary_snap.details;
    if !compact && !details.interface.is_empty() {
        header_spans.push(Span::styled(
            format!(" [{}]", details.interface),
            Style::default().fg(theme::current().text_secondary),
        ));
    }

    header_spans.extend_from_slice(&[
        helpers::divider_padded(),
        Span::styled(
            uptime,
            Style::default().fg(theme::current().accent_secondary),
        ),
    ]);
    if !compact {
        header_spans.extend_from_slice(&[
            helpers::divider_padded(),
            Span::styled(
                quality_indicator.0,
                Style::default().fg(quality_indicator.1),
            ),
        ]);
    }
    with_kill_switch(header_spans, 7, ks_indicator, area_width)
}

/// `spans` then the kill-switch indicator, which must never be cut: spans
/// after the first `keep` are dropped from the end, then the name (always
/// `spans[2]`) is shortened, until the line fits `width`.
fn with_kill_switch(
    mut spans: Vec<Span<'static>>,
    keep: usize,
    ks_indicator: Span<'static>,
    width: u16,
) -> Line<'static> {
    let budget =
        usize::from(width).saturating_sub(helpers::divider().width() + ks_indicator.width());
    let used = |spans: &[Span]| spans.iter().map(Span::width).sum::<usize>();
    while used(&spans) > budget && spans.len() > keep {
        spans.pop();
    }
    while spans.len() > keep && matches!(&*spans[spans.len() - 1].content, " │ " | " @ ") {
        spans.pop();
    }
    let over = used(&spans).saturating_sub(budget);
    if over > 0 {
        let name = spans[2].content.to_string();
        spans[2].content =
            crate::ui::helpers::truncate_to_width(&name, name.width().saturating_sub(over)).into();
    }
    spans.extend([helpers::divider(), ks_indicator]);
    Line::from(spans)
}

fn render_primary_line(
    app: &App,
    primary_snap: &TunnelView,
    ks_indicator: Span<'static>,
    area_width: u16,
) -> Line<'static> {
    match primary_snap.phase {
        Phase::Starting | Phase::Stopping | Phase::Waiting { .. } => {
            let profile_name = app.profile_display_name(&primary_snap.profile_id);
            let elapsed = primary_snap.since.elapsed().map_or(0, |d| d.as_secs());
            let (sigil, _) = strip_badge(primary_snap);
            let action = match primary_snap.phase {
                Phase::Stopping => "DISCONNECTING",
                Phase::Waiting { retry_at: None } => "STOPPED — press r",
                Phase::Waiting { .. } => "RECONNECTING",
                Phase::Starting
                    if app
                        .runtime
                        .profiles
                        .iter()
                        .find(|profile| profile.id == primary_snap.profile_id)
                        .is_some_and(|profile| {
                            profile.protocol == crate::profile::ProtocolKind::WireGuard
                        }) =>
                {
                    "HANDSHAKING"
                }
                _ => "CONNECTING",
            };
            let muted = Style::default().fg(theme::current().text_secondary);
            let spans = vec![
                Span::styled(
                    format!("{sigil} {action}"),
                    Style::default()
                        .fg(theme::current().warning)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(" (", muted),
                Span::styled(profile_name, muted),
                Span::styled(")", muted),
                Span::styled(
                    if elapsed < 60 {
                        format!(" {elapsed}s")
                    } else {
                        format!(" {}", format_duration(elapsed))
                    },
                    Style::default().fg(theme::current().accent_secondary),
                ),
            ];
            with_kill_switch(spans, 4, ks_indicator, area_width)
        }
        Phase::AwaitingCredentials => Line::from(vec![
            Span::styled(
                "? AWAITING INPUT",
                Style::default()
                    .fg(theme::current().warning)
                    .add_modifier(Modifier::BOLD),
            ),
            helpers::divider(),
            ks_indicator,
        ]),
        Phase::Up => connected_line(app, primary_snap, ks_indicator, area_width),
    }
}

/// Per-phase badge char + colour used in the tunnels strip. Mirrors the
/// sidebar's badge mapping so cross-surface signal stays consistent.
/// The sidebar's sigil for this tunnel, so both show one state the same way.
fn strip_badge(tunnel: &TunnelView) -> (&'static str, Color) {
    let sigil = crate::ui::sigils::sigil(super::sidebar::status_sigil_id(
        tunnel,
        Some(tunnel.protocol),
    ));
    (sigil.glyph, sigil.color())
}

/// Compute the rendered display width (in terminal cells) of a `Line`.
fn line_display_width(line: &Line<'_>) -> usize {
    line.spans.iter().map(|s| s.content.width()).sum()
}

/// Append the `Tunnels: [ … ]` strip onto an existing header line. Picks
/// progressively denser forms based on how much horizontal budget remains:
///
/// 1. **Wide**: `│ Tunnels: [●corp ●lab ↻home]` — full names with per-tunnel
///    badge chars.
/// 2. **Narrow**: `│ Tunnels: [●c ●l +1]` — names abbreviated to a single
///    char; overflow tail tracks tunnels that didn't fit.
/// 3. **Very narrow**: `│ [●●●● +2]` — pure dot-row of badges, drops the
///    `Tunnels:` label.
/// 4. **Pathological**: the strip is dropped entirely; the existing header
///    line stays untouched so callers always get a renderable result.
///
/// The primary is rendered first in stable order so the user always sees
/// "which tunnel owns the default route" at position 0.
fn append_tunnels_strip(
    app: Option<&App>,
    mut line: Line<'static>,
    snapshots: &[&TunnelView],
    primary: Option<&crate::profile::ProfileId>,
    area_width: u16,
) -> Line<'static> {
    // Order: primary first (if any), then remaining stable-sorted.
    let mut ordered: Vec<&TunnelView> = Vec::with_capacity(snapshots.len());
    if let Some(p) = primary {
        if let Some(s) = snapshots.iter().find(|s| &s.profile_id == p) {
            ordered.push(s);
        }
    }
    for s in snapshots {
        if Some(&s.profile_id) != primary {
            ordered.push(s);
        }
    }

    let visible: Vec<(&TunnelView, &'static str, Color)> = ordered
        .iter()
        .map(|s| {
            let (glyph, color) = strip_badge(s);
            (*s, glyph, color)
        })
        .collect();

    if visible.is_empty() {
        return line;
    }

    let used = line_display_width(&line);
    let budget = (area_width as usize).saturating_sub(used);
    // Need at minimum `│ [●] ` ≈ 6 cells before bothering.
    if budget < 8 {
        return line;
    }

    let sep_w = STRIP_DIVIDER.width();

    // ── Tier 1: full names.
    let full_inner = build_strip_inner(&visible, app);
    let full_w = sep_w + "Tunnels: [".width() + full_inner.0 + "]".width();
    if full_w <= budget {
        push_strip(&mut line, /* label */ true, &full_inner.1);
        return line;
    }

    // ── Tier 2: 1-char names + `+N` overflow tail.
    if let Some(narrow) = build_narrow_strip(
        &visible,
        app,
        budget.saturating_sub(sep_w + "Tunnels: [".width() + "]".width()),
    ) {
        push_strip(&mut line, /* label */ true, &narrow);
        return line;
    }

    // ── Tier 3: dot-row, no `Tunnels:` label.
    if let Some(dots) = build_dotrow(
        &visible,
        budget.saturating_sub(sep_w + "[".width() + "]".width()),
    ) {
        push_strip(&mut line, /* label */ false, &dots);
        return line;
    }

    line
}

/// Tier-1 builder: full names, no overflow. Returns total display width
/// plus the rendered spans. Caller checks whether the result fits before
/// committing to this density.
fn build_strip_inner(
    visible: &[(&TunnelView, &'static str, Color)],
    app: Option<&App>,
) -> (usize, Vec<Span<'static>>) {
    let mut spans: Vec<Span<'static>> = Vec::with_capacity(visible.len() * 3);
    let mut width = 0usize;
    for (idx, (snap, badge, color)) in visible.iter().enumerate() {
        if idx > 0 {
            spans.push(Span::styled(
                " ",
                Style::default().fg(theme::current().text_secondary),
            ));
            width += 1;
        }
        spans.push(Span::styled(
            (*badge).to_string(),
            Style::default().fg(*color),
        ));
        width += badge.width();
        let name = app.map_or_else(
            || snap.profile_id.as_str().to_string(),
            |app| app.profile_display_name(&snap.profile_id),
        );
        if !name.is_empty() {
            width += name.width();
            spans.push(Span::styled(
                name,
                Style::default().fg(theme::current().text_primary),
            ));
        }
    }
    (width, spans)
}

/// Tier-2 builder: 1-char names, dropping tunnels off the end to fit and
/// summarising the drop as ` +N`.
fn build_narrow_strip(
    visible: &[(&TunnelView, &'static str, Color)],
    app: Option<&App>,
    inner_budget: usize,
) -> Option<Vec<Span<'static>>> {
    // Greedy fit: include as many tunnels as possible at 1-char-name density.
    // Reserve room for a `+N` tail when not everything fits.
    let total = visible.len();
    let mut shown = 0usize;
    let mut spans: Vec<Span<'static>> = Vec::with_capacity(total * 3);
    let mut width = 0usize;

    for (idx, (snap, badge, color)) in visible.iter().enumerate() {
        // Cost of this tunnel: optional separator + badge + 1-char name.
        let name = app.map_or_else(
            || snap.profile_id.as_str().to_string(),
            |app| app.profile_display_name(&snap.profile_id),
        );
        let first_char: String = name.chars().take(1).collect();
        let sep_cost = usize::from(idx != 0);
        let cost = sep_cost + badge.width() + first_char.width();

        // Reserve overflow tail when there are still more tunnels behind us.
        let remaining_after = total - idx - 1;
        let tail_reserve = if remaining_after > 0 {
            format!(" +{remaining_after}").width()
        } else {
            0
        };

        if width + cost + tail_reserve > inner_budget {
            break;
        }

        if idx > 0 {
            spans.push(Span::styled(
                " ",
                Style::default().fg(theme::current().text_secondary),
            ));
        }
        spans.push(Span::styled(
            (*badge).to_string(),
            Style::default().fg(*color),
        ));
        if !first_char.is_empty() {
            spans.push(Span::styled(
                first_char,
                Style::default().fg(theme::current().text_primary),
            ));
        }
        width += cost;
        shown += 1;
    }

    if shown == 0 {
        return None;
    }

    let omitted = total - shown;
    if omitted > 0 {
        spans.push(Span::styled(
            format!(" +{omitted}"),
            Style::default().fg(theme::current().text_secondary),
        ));
    }
    Some(spans)
}

/// Tier-3 builder: badges only (no names), dropping tunnels off the end to
/// fit. Primary stays at position 0 because `visible` is already primary-
/// first ordered.
fn build_dotrow(
    visible: &[(&TunnelView, &'static str, Color)],
    inner_budget: usize,
) -> Option<Vec<Span<'static>>> {
    let total = visible.len();
    let mut shown = 0usize;
    let mut spans: Vec<Span<'static>> = Vec::with_capacity(total);
    let mut width = 0usize;

    for (idx, (_snap, badge, color)) in visible.iter().enumerate() {
        let remaining_after = total - idx - 1;
        let tail_reserve = if remaining_after > 0 {
            format!(" +{remaining_after}").width()
        } else {
            0
        };
        let cost = badge.width();
        if width + cost + tail_reserve > inner_budget {
            break;
        }
        spans.push(Span::styled(
            (*badge).to_string(),
            Style::default().fg(*color),
        ));
        width += cost;
        shown += 1;
    }

    if shown == 0 {
        return None;
    }

    let omitted = total - shown;
    if omitted > 0 {
        spans.push(Span::styled(
            format!(" +{omitted}"),
            Style::default().fg(theme::current().text_secondary),
        ));
    }
    Some(spans)
}

/// Push the assembled strip spans onto the trailing edge of the header line.
/// The strip follows the kill-switch indicator, which already ends in a space.
const STRIP_DIVIDER: &str = "│ ";

fn push_strip(line: &mut Line<'static>, with_label: bool, inner: &[Span<'static>]) {
    line.spans
        .push(Span::styled(STRIP_DIVIDER, helpers::divider().style));
    if with_label {
        line.spans.push(Span::styled(
            "Tunnels: ",
            Style::default().fg(theme::current().text_secondary),
        ));
    }
    line.spans.push(Span::styled(
        "[",
        Style::default().fg(theme::current().text_secondary),
    ));
    for s in inner {
        line.spans.push(s.clone());
    }
    line.spans.push(Span::styled(
        "]",
        Style::default().fg(theme::current().text_secondary),
    ));
}

/// Kill switch indicator for the header bar.
///
/// Header labels (kept short for the top strip):
/// - `KS:Off` — no firewall rules (mode `Off`)
/// - `KS:Watch` — `Auto` + `Armed`; watching the VPN (green / healthy)
/// - `KS:VPN-only` — `AlwaysOn` + `Blocking`; steady state (green / working as configured, NOT an alarm)
/// - `KS:DROPPED` — `Auto` + `Blocking`; VPN dropped or reconnecting, firewall engaged (red / alarm)
///
/// The variant names `Off` / `Auto` / `AlwaysOn` are the stable
/// CLI/JSON contract — never renamed. The labels here are the UI
/// vocabulary; see `control::killswitch` docs for
/// the mapping convention.
fn get_killswitch_indicator(app: &App) -> Span<'static> {
    use crate::control::killswitch::{KillSwitchMode, KillSwitchState};

    if let Some(mode) = app.pending_control_killswitch_mode {
        let label = match mode {
            KillSwitchMode::Off => " KS:Off… ",
            KillSwitchMode::Auto => " KS:Watch… ",
            KillSwitchMode::AlwaysOn => " KS:VPN-only… ",
        };
        return Span::styled(label, Style::default().fg(theme::current().warning));
    }

    match (
        app.control_snapshot.kill_switch,
        app.control_snapshot.kill_switch_state,
    ) {
        (_, KillSwitchState::Degraded) => Span::styled(
            " KS:DEGRADED ",
            Style::default()
                .fg(theme::current().error)
                .add_modifier(Modifier::BOLD),
        ),
        (KillSwitchMode::Off, _) | (_, KillSwitchState::Disabled) => {
            Span::styled(" KS:Off ", Style::default().fg(theme::current().inactive))
        }
        // AlwaysOn + Blocking is the steady state for VPN-only mode —
        // green/by-design, not an alarm. Caught before the generic
        // `(_, Blocking)` arm so it doesn't get the red alarm treatment.
        (KillSwitchMode::AlwaysOn, KillSwitchState::Blocking) => Span::styled(
            " KS:VPN-only ",
            Style::default().fg(theme::current().success),
        ),
        // Auto + Blocking means the VPN actually dropped and the
        // firewall engaged in response — that IS the alarm condition.
        (_, KillSwitchState::Blocking) => Span::styled(
            " KS:DROPPED ",
            Style::default()
                .fg(theme::current().error)
                .add_modifier(Modifier::BOLD),
        ),
        (_, KillSwitchState::Armed) => {
            Span::styled(" KS:Watch ", Style::default().fg(theme::current().success))
        }
    }
}

#[cfg(test)]
mod tests {
    //! Header rendering tests. These exercise the no-tunnel and
    //! `≥2` overflow ladder paths via `App::new_test` + direct construction
    //! of `TunnelView` values fed to the strip builders, plus full
    //! `render()` smokes seeded through `App::set_tunnels_for_test`.
    use super::*;
    use crate::app::App;
    use crate::profile::ProfileId;

    fn up_view(name: &str) -> crate::control::TunnelView {
        let mut view = crate::app::connection::test_view(name, crate::control::Phase::Up);
        view.details.interface = format!("utun-{name}");
        view
    }

    fn render_to_string(app: &App, width: u16, height: u16) -> String {
        crate::ui::dashboard::render_to_string(width, height, |frame, area| {
            render(frame, app, area);
        })
    }

    fn app_handshaking(protocol: crate::profile::ProtocolKind) -> App {
        let mut app = App::new_test();
        app.runtime
            .profiles
            .push(crate::config::profiles::VpnProfile {
                id: ProfileId::new("corp"),
                name: "corp".into(),
                protocol,
                config_path: "/tmp/corp.conf".into(),
                location: String::new(),
                last_used: None,
                group: None,
            });
        app.set_tunnels_for_test(
            vec![crate::app::connection::test_view(
                "corp",
                crate::control::Phase::Starting,
            )],
            None,
        );
        app
    }

    #[test]
    fn compact_header_uses_protocol_specific_connect_label() {
        let wg = render_to_string(
            &app_handshaking(crate::profile::ProtocolKind::WireGuard),
            80,
            1,
        );
        assert!(wg.contains("HANDSHAKING"), "{wg}");
        assert!(!wg.contains("NO EXIT"), "{wg}");

        let ovpn = render_to_string(
            &app_handshaking(crate::profile::ProtocolKind::OpenVpn),
            80,
            1,
        );
        assert!(ovpn.contains("CONNECTING"), "{ovpn}");
        assert!(!ovpn.contains("HANDSHAKING"), "{ovpn}");
    }

    #[test]
    fn dormant_mode_label_is_hidden_at_80_columns() {
        let app = App::new_test();
        let out = render_to_string(&app, 80, 1);
        assert!(!out.contains("Standard"), "{out}");
        assert!(out.contains("DISCONNECTED"), "{out}");
    }

    #[test]
    fn startup_signal_is_visible_without_delaying_the_first_frame() {
        let mut app = App::new_test();
        app.control_starting = true;
        let wide = render_to_string(&app, 80, 1);
        assert!(wide.contains("Starting…"), "{wide}");

        let narrow = render_to_string(&app, 50, 1);
        assert!(narrow.contains("S…"), "{narrow}");
        assert!(narrow.contains("KS:Off"), "{narrow}");
    }

    #[test]
    fn connected_header_keeps_kill_switch_visible_at_80_columns() {
        let mut app = App::new_test();
        app.set_tunnels_for_test(
            vec![up_view("a-very-long-profile-name")],
            Some(ProfileId::new("a-very-long-profile-name")),
        );

        let out = render_to_string(&app, 80, 1);
        assert!(out.contains("CONNECTED"), "{out}");
        assert!(out.contains("KS:Off"), "{out}");
    }

    /// The kill switch stays whole at the smallest supported width, after a
    /// day of uptime, and while a long-named tunnel connects.
    #[test]
    fn the_kill_switch_is_never_cut_from_the_header() {
        let mut app = App::new_test();
        app.runtime.public_ip = "203.113.255.254".into();
        let snapshot = std::sync::Arc::make_mut(&mut app.control_snapshot);
        snapshot.kill_switch = crate::control::killswitch::KillSwitchMode::AlwaysOn;
        snapshot.kill_switch_state = crate::control::killswitch::KillSwitchState::Blocking;
        let mut view = up_view("work-vpn-01");
        view.since = std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 86_400);
        app.set_tunnels_for_test(vec![view], Some(ProfileId::new("work-vpn-01")));
        for width in [60, 70, 80, 84, 100] {
            let out = render_to_string(&app, width, 1);
            assert!(out.contains("KS:VPN-only"), "{width}: {out}");
            assert!(out.contains("203.113.255.254"), "{width}: {out}");
        }

        let mut view = up_view("us-east-corporate-gateway-with-a-very-long-profile-name");
        view.phase = Phase::Starting;
        app.set_tunnels_for_test(vec![view], None);
        let out = render_to_string(&app, 80, 1);
        assert!(out.contains("KS:VPN-only"), "{out}");
        assert!(out.contains("us-east"), "{out}");
    }

    /// A reconnect that waits for hours reads as a duration, not "10800s".
    #[test]
    fn a_long_wait_reads_as_a_duration() {
        let mut app = App::new_test();
        let mut view = up_view("work");
        view.phase = Phase::Waiting { retry_at: None };
        view.since = std::time::SystemTime::now() - std::time::Duration::from_secs(3 * 3600 + 5);
        app.set_tunnels_for_test(vec![view], Some(ProfileId::new("work")));
        let out = render_to_string(&app, 80, 1);
        assert!(out.contains(" 03:00:0"), "{out}");
        assert!(!out.contains("s │"), "{out}");
    }

    /// A tunnel between states shows the sidebar's sigil for that state, not
    /// a spinner frame that the Sigils help reads as another state.
    #[test]
    fn a_transition_shows_its_sidebar_sigil() {
        for (phase, expected) in [
            (Phase::Waiting { retry_at: None }, "■ STOPPED — press r"),
            (
                Phase::Waiting {
                    retry_at: Some(std::time::Instant::now()),
                },
                "↻ RECONNECTING",
            ),
            (Phase::Stopping, "◑ DISCONNECTING"),
            (Phase::Starting, "◐ CONNECTING"),
        ] {
            let mut app = App::new_test();
            let mut view = up_view("work");
            view.phase = phase;
            view.since = std::time::SystemTime::now() - std::time::Duration::from_secs(2);
            app.set_tunnels_for_test(vec![view], Some(ProfileId::new("work")));
            let out = render_to_string(&app, 80, 1);
            assert!(out.starts_with(expected), "{out}");
        }
    }

    /// The tunnels strip follows the kill switch with one space, like every
    /// other divider in the header.
    #[test]
    fn the_tunnels_strip_is_divided_like_the_rest_of_the_header() {
        let mut app = App::new_test();
        app.set_tunnels_for_test(
            vec![up_view("corp"), up_view("lab")],
            Some(ProfileId::new("corp")),
        );
        let out = render_to_string(&app, 120, 1);
        assert!(out.contains("KS:Off │ Tunnels: ["), "{out}");
    }

    #[test]
    fn pending_kill_switch_target_is_visible_in_the_header() {
        let mut app = App::new_test();
        app.pending_control_killswitch_mode =
            Some(crate::control::killswitch::KillSwitchMode::AlwaysOn);
        assert_eq!(
            get_killswitch_indicator(&app).content.as_ref(),
            " KS:VPN-only… "
        );
    }

    #[test]
    fn hidden_mode_label_leaves_multi_tunnel_strip_visible() {
        let mut app = App::new_test();
        let tunnels = (0..6)
            .map(|index| up_view(&format!("tunnel-{index}")))
            .collect();
        app.set_tunnels_for_test(tunnels, Some(ProfileId::new("tunnel-0")));

        let out = render_to_string(&app, 80, 1);
        assert!(!out.contains("Standard"), "{out}");
        assert!(
            out.contains("[●"),
            "tunnel strip must remain visible: {out}"
        );
    }

    #[test]
    fn kill_switch_indicator_reads_the_snapshot() {
        let mut app = App::new_test();
        let snapshot = std::sync::Arc::make_mut(&mut app.control_snapshot);
        snapshot.kill_switch = crate::control::killswitch::KillSwitchMode::AlwaysOn;
        snapshot.kill_switch_state = crate::control::killswitch::KillSwitchState::Degraded;
        assert_eq!(
            get_killswitch_indicator(&app).content.as_ref(),
            " KS:DEGRADED "
        );
    }

    // ─────────── State 0: no tunnels → ⚠ Real ───────────

    #[test]
    fn disconnected_header_prefers_the_real_address_over_a_stale_exit() {
        let mut app = App::new_test();
        app.runtime.public_ip = "139.59.71.126".to_string();
        app.runtime.real_ip = Some("203.0.113.7".to_string());
        let out = render_to_string(&app, 100, 1);
        assert!(out.contains("203.0.113.7"), "{out}");
        assert!(!out.contains("139.59.71.126"), "{out}");
    }

    #[test]
    fn a_vpn_vortix_did_not_start_is_not_reported_as_disconnected() {
        let mut app = App::new_test();
        app.runtime.public_ip = "198.51.100.4".to_string();
        std::sync::Arc::make_mut(&mut app.control_snapshot)
            .external
            .push("wg08".into());
        let out = render_to_string(&app, 80, 1);
        assert!(!out.contains("DISCONNECTED"), "{out}");
        assert!(out.contains("UNMANAGED VPN (wg08)"), "{out}");
        assert!(out.contains("198.51.100.4"), "{out}");
    }

    #[test]
    fn no_tunnels_renders_disconnected_title_and_real_ip() {
        // 0-tunnel state surfaces the explicit `○ DISCONNECTED` title
        // alongside the Real: IP. The title was removed by the header
        // header redesign and restored after user feedback — the
        // warning glyph alone wasn't legible enough for the
        // "no VPN at all" state.
        let mut app = App::new_test();
        app.runtime.public_ip = "203.0.113.7".to_string();
        let out = render_to_string(&app, 100, 1);
        assert!(
            out.contains("DISCONNECTED"),
            "expected DISCONNECTED title, got:\n{out}"
        );
        assert!(
            out.contains('\u{25cb}'),
            "expected ○ glyph next to DISCONNECTED, got:\n{out}"
        );
        assert!(out.contains("Real:"), "expected 'Real:' label, got:\n{out}");
        assert!(
            out.contains("203.0.113.7"),
            "expected public IP, got:\n{out}"
        );
        // The ⚠ warning glyph belongs to the no-primary-but-tunnels-up
        // branch; in the genuine 0-tunnel state we use ○ DISCONNECTED.
        assert!(
            !out.contains('\u{26a0}'),
            "0-tunnel branch must not show the ⚠ glyph (that's the no-primary branch's signal):\n{out}"
        );
        // No tunnels strip when count == 0.
        assert!(
            !out.contains("Tunnels:"),
            "no strip expected with 0 tunnels, got:\n{out}"
        );
    }

    #[test]
    fn no_exit_line_renders_title_and_real_ip() {
        // The no-primary-but-tunnels-up branch surfaces a `○ NO EXIT`
        // title that's distinct from both `○ DISCONNECTED` (genuine
        // no-VPN) and the `● CONNECTED (name)` primary line. Vocabulary
        // matches Security Guard's "split-route — no exit" copy.
        use ratatui::style::Modifier;
        let mut app = App::new_test();
        app.runtime.public_ip = "198.51.100.42".to_string();
        let ks = Span::raw(" KS:Off");

        let line = render_no_exit_line(&app, ks);
        let text: String = line.spans.iter().map(|s| s.content.as_ref()).collect();
        assert!(text.contains("NO EXIT"), "expected NO EXIT title:\n{text}");
        assert!(
            text.contains('\u{25cb}'),
            "expected ○ glyph next to NO EXIT (matches DISCONNECTED's glyph for visual consistency):\n{text}"
        );
        assert!(text.contains("Real:"), "expected 'Real:' label:\n{text}");
        assert!(
            text.contains("198.51.100.42"),
            "expected public IP:\n{text}"
        );

        // The NO EXIT title uses WARNING styling, not ERROR — the
        // situation is suboptimal but tunnels ARE up, unlike the
        // genuine no-VPN state.
        let title_span = &line.spans[0];
        assert_eq!(title_span.style.fg, Some(theme::current().warning));
        assert!(title_span.style.add_modifier.contains(Modifier::BOLD));
    }

    /// A mesh network using an exit node carries the internet, so the header
    /// names it as the connection with its exit, not as MESH or NO EXIT.
    #[test]
    fn a_mesh_network_using_an_exit_node_is_the_connection() {
        let mut app = App::new_test();
        let mut mesh = crate::app::connection::test_view("office", Phase::Up);
        mesh.protocol = crate::profile::ProtocolKind::Mesh(crate::mesh::MeshDriver::NetBird);
        app.set_tunnels_for_test(vec![mesh], Some(ProfileId::new("office")));
        app.runtime.public_ip = "142.93.210.180".into();
        let text = render_to_string(&app, 100, 1);
        assert!(text.starts_with("\u{25cf} CONNECTED ("), "{text}");
        assert!(text.contains("142.93.210.180"), "{text}");
        assert!(
            !text.contains("MESH") && !text.contains("NO EXIT"),
            "{text}"
        );
    }

    /// A connected mesh network reads as connected, with its peers, not as a
    /// missing exit; a split tunnel alone still says NO EXIT.
    #[test]
    fn a_connected_mesh_network_is_not_a_missing_exit() {
        let mut app = App::new_test();
        let mut mesh = crate::app::connection::test_view("office", Phase::Up);
        mesh.protocol = crate::profile::ProtocolKind::Mesh(crate::mesh::MeshDriver::NetBird);
        mesh.details.peers = vec![
            crate::tunnel::MeshPeer {
                connected: true,
                ..Default::default()
            },
            crate::tunnel::MeshPeer::default(),
            crate::tunnel::MeshPeer {
                idle: true,
                ..Default::default()
            },
        ];
        app.set_tunnels_for_test(vec![mesh], None);
        let line = render_no_exit_line(&app, Span::raw(" KS:Off"));
        let text: String = line.spans.iter().map(|s| s.content.as_ref()).collect();
        assert!(text.starts_with("\u{25cf} MESH office 2/3"), "{text}");
        assert!(!text.contains("NO EXIT"), "{text}");
        assert_eq!(line.spans[0].style.fg, Some(theme::current().success));

        app.set_tunnels_for_test(
            vec![crate::app::connection::test_view("split", Phase::Up)],
            None,
        );
        let line = render_no_exit_line(&app, Span::raw(" KS:Off"));
        let text: String = line.spans.iter().map(|s| s.content.as_ref()).collect();
        assert!(text.contains("NO EXIT"), "{text}");
    }

    #[test]
    fn disconnected_and_no_exit_titles_use_different_colors() {
        // Visual distinction: DISCONNECTED (no VPN at all) is ERROR red;
        // NO EXIT (tunnels up, none owning default) is WARNING yellow.
        // Same `○` glyph keeps the family resemblance ("not protected")
        // but the color delta lets users distinguish at a glance.
        let app = App::new_test();
        let ks = Span::raw(" KS:Off");

        let disc = render_disconnected_line(&app, ks.clone());
        let no_exit = render_no_exit_line(&app, ks);

        assert_eq!(disc.spans[0].style.fg, Some(theme::current().error));
        assert_eq!(no_exit.spans[0].style.fg, Some(theme::current().warning));
    }

    #[test]
    fn no_tunnels_does_not_emit_tunnels_label() {
        let app = App::new_test();
        assert_eq!(app.tunnel_count(), 0);
        let out = render_to_string(&app, 80, 1);
        assert!(!out.contains("Tunnels"), "got:\n{out}");
    }

    // ─────────── Strip builders ───────────

    #[test]
    fn strip_full_names_when_budget_is_ample() {
        let snaps = [up_view("corp"), up_view("lab"), up_view("home")];
        let visible: Vec<_> = snaps
            .iter()
            .map(|s| {
                let (g, c) = strip_badge(s);
                (s, g, c)
            })
            .collect();
        let (width, spans) = build_strip_inner(&visible, None);
        let text: String = spans.iter().map(|s| s.content.as_ref()).collect();
        assert!(text.contains("corp"), "expected full name 'corp': {text}");
        assert!(text.contains("lab"), "expected 'lab': {text}");
        assert!(text.contains("home"), "expected 'home': {text}");
        assert!(width > 0);
    }

    #[test]
    fn narrow_strip_drops_overflow_with_plus_n() {
        let snaps: Vec<TunnelView> = (0..5).map(|i| up_view(&format!("tunnel{i}"))).collect();
        let visible: Vec<_> = snaps
            .iter()
            .map(|s| {
                let (g, c) = strip_badge(s);
                (s, g, c)
            })
            .collect();
        // Budget tight enough that only ~2 fit.
        let spans = build_narrow_strip(&visible, None, 10).expect("some fit");
        let text: String = spans.iter().map(|s| s.content.as_ref()).collect();
        assert!(text.contains('+'), "expected overflow marker: {text}");
    }

    #[test]
    fn dotrow_keeps_primary_at_position_zero() {
        // Primary appears first in `visible` because the caller orders it
        // that way; verify the dot-row builder doesn't reorder.
        let snaps = [
            up_view("primary"),
            up_view("secondary1"),
            up_view("secondary2"),
        ];
        let visible: Vec<_> = snaps
            .iter()
            .map(|s| {
                let (g, c) = strip_badge(s);
                (s, g, c)
            })
            .collect();
        let spans = build_dotrow(&visible, 10).expect("fits");
        // First non-separator span should be the primary's badge char.
        let first_glyph = spans
            .iter()
            .find(|s| !s.content.trim().is_empty())
            .expect("at least one glyph");
        assert_eq!(first_glyph.content.as_ref(), "\u{25cf}"); // ●
    }

    #[test]
    fn append_strip_skips_when_budget_too_small() {
        // Width 5 leaves no room for `│ [●] ` after even a tiny prefix.
        let base = Line::from(vec![Span::raw("XXX")]);
        let snaps = [up_view("a"), up_view("b")];
        let pid = ProfileId::new("a");
        let refs: Vec<&TunnelView> = snaps.iter().collect();
        let out = append_tunnels_strip(None, base.clone(), &refs, Some(&pid), 5);
        // No new spans appended.
        assert_eq!(
            out.spans.len(),
            base.spans.len(),
            "strip dropped at tiny widths"
        );
    }

    #[test]
    fn append_strip_emits_label_at_wide_widths() {
        let base = Line::from(vec![Span::raw("PRIMARY-LINE")]);
        let snaps = [up_view("alpha"), up_view("bravo")];
        let pid = ProfileId::new("alpha");
        let refs: Vec<&TunnelView> = snaps.iter().collect();
        let out = append_tunnels_strip(None, base, &refs, Some(&pid), 200);
        let text: String = out.spans.iter().map(|s| s.content.as_ref()).collect();
        assert!(text.contains("Tunnels:"), "expected label, got:\n{text}");
        assert!(text.contains("alpha"), "expected alpha name, got:\n{text}");
        assert!(text.contains("bravo"), "expected bravo name, got:\n{text}");
    }
}
