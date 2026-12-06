//! Tunnel lifecycle commands: up, down, reconnect.

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use serde::Serialize;

use super::commands::{acquire_lifecycle_lock_or_exit, engine_failure_or_exit};
use crate::cli::output::{
    err_not_found, err_permission_denied, print_error_and_exit, print_success, CliError, ExitCode,
    OutputMode,
};
use crate::config::AppConfig;
pub(super) fn lifecycle_progress_message(
    mode: OutputMode,
    action: &str,
    profile: &str,
    protocol: Option<&str>,
    timeout_secs: u64,
) -> Option<String> {
    if mode != OutputMode::Human {
        return None;
    }
    let protocol = protocol.map_or_else(String::new, |value| format!(" ({value})"));
    // Ctrl-C rolls a connect back; a disconnect finishes either way.
    let cancel = if action == "Disconnecting" {
        ""
    } else {
        " (Ctrl-C cancels)"
    };
    Some(format!(
        "◐ {action} {profile}{protocol} — verifying the tunnel and network policy; this may take up to {timeout_secs}s{cancel}…"
    ))
}

fn show_lifecycle_progress(
    mode: OutputMode,
    action: &str,
    profile: &str,
    protocol: Option<&str>,
    timeout_secs: u64,
) {
    if let Some(message) = lifecycle_progress_message(mode, action, profile, protocol, timeout_secs)
    {
        eprintln!("{message}");
    }
}

fn connect_operation_timeout_secs(
    explicit: Option<u64>,
    protocol: crate::profile::ProtocolKind,
    config: &AppConfig,
) -> u64 {
    explicit.unwrap_or_else(|| config.connect_operation_timeout_secs(protocol))
}

/// Prompt for a 2FA code on the controlling tty with masked echo (each
/// character is replaced by `*`). Returns `Err` when stdin is not a tty —
/// the connect path treats this as a hard failure and exits non-zero with
/// an actionable message naming the prompt kind. .
///
/// Implementation uses `crossterm`'s raw mode (already in the workspace,
/// no new dep) and reads byte-by-byte. A `RawModeGuard` ensures the
/// terminal returns to cooked mode on every exit path including panic.
struct RawModeGuard;

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        let _ = crossterm::terminal::disable_raw_mode();
    }
}

pub(super) fn prompt_masked_otp(prompt: &str, expires_at_millis: u64) -> std::io::Result<String> {
    use crossterm::event::{self, Event, KeyCode, KeyModifiers};
    use crossterm::terminal::enable_raw_mode;

    if !crossterm::tty::IsTty::is_tty(&std::io::stdin()) {
        return Err(std::io::Error::other("stdin is not a tty"));
    }

    print!("{prompt}: ");
    std::io::stdout().flush().ok();

    enable_raw_mode()?;
    let _guard = RawModeGuard;

    let mut otp = String::new();
    loop {
        if crate::platform::boot_elapsed_millis().is_some_and(|now| now >= expires_at_millis) {
            println!();
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "challenge expired",
            ));
        }
        if !event::poll(Duration::from_millis(100))? {
            continue;
        }
        if let Event::Key(k) = event::read()? {
            match k.code {
                KeyCode::Enter => {
                    println!();
                    break;
                }
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    println!();
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "user cancelled",
                    ));
                }
                KeyCode::Char(c) => {
                    otp.push(c);
                    print!("*");
                    std::io::stdout().flush().ok();
                }
                KeyCode::Backspace => {
                    if otp.pop().is_some() {
                        print!("\u{08} \u{08}");
                        std::io::stdout().flush().ok();
                    }
                }
                KeyCode::Esc => {
                    println!();
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "user cancelled",
                    ));
                }
                _ => {}
            }
        }
    }
    Ok(otp.trim().to_string())
}

#[derive(Serialize)]
struct UpData {
    state: String,
    profile: String,
    protocol: String,
}

#[allow(clippy::too_many_lines)]
pub(super) fn handle_up(
    profile: Option<&str>,
    timeout_secs: Option<u64>,
    yes: bool,
    server: Option<&str>,
    config: &AppConfig,
    config_dir: &Path,
    mode: OutputMode,
) -> i32 {
    // `--yes` explicitly bypasses the shared route-conflict admission check.
    let _lifecycle_lock = acquire_lifecycle_lock_or_exit(mode, "up");
    let profiles = crate::config::profiles::load_profiles();

    let profile_name = if let Some(name) = profile {
        name.to_string()
    } else {
        match profiles
            .iter()
            .filter(|p| p.last_used.is_some())
            .max_by_key(|p| p.last_used)
            .map(|p| p.name.clone())
        {
            Some(name) => name,
            None => {
                print_error_and_exit(
                    mode,
                    "up",
                    CliError {
                        code: "no_profile",
                        message: "No profile specified and no previously used profile found".into(),
                        hint: Some(format!(
                            "Specify a profile: {} <PROFILE>",
                            crate::cli::output::sudo_command(&["up"])
                        )),
                    },
                    ExitCode::GeneralError,
                );
            }
        }
    };

    let target = profiles
        .iter()
        .find(|profile| profile.name == profile_name)
        .cloned()
        .unwrap_or_else(|| {
            print_error_and_exit(mode, "up", err_not_found(&profile_name), ExitCode::NotFound)
        });
    if !crate::platform::is_root() {
        print_error_and_exit(
            mode,
            "up",
            err_permission_denied(),
            ExitCode::PermissionDenied,
        );
    }
    exit_if_missing_dependencies(mode, "up", &target);
    if let Some(query) = server {
        match crate::provider::choose_server(&target.config_path, query) {
            Ok(chosen) if mode == OutputMode::Human => println!("Server: {chosen}"),
            Ok(_) => {}
            Err(message) => print_error_and_exit(
                mode,
                "up",
                CliError {
                    code: "server_not_chosen",
                    message,
                    hint: None,
                },
                ExitCode::GeneralError,
            ),
        }
    }
    let engine_config = timeout_secs.map(|secs| config.with_connect_budget(target.protocol, secs));
    let timeout_secs = connect_operation_timeout_secs(timeout_secs, target.protocol, config);
    let protocol = target.protocol.to_string();
    show_lifecycle_progress(
        mode,
        "Connecting",
        &target.name,
        Some(&protocol),
        timeout_secs,
    );
    let control = crate::control::Control::start(
        engine_config.as_ref().unwrap_or(config),
        config_dir,
        profiles.clone(),
    )
    .unwrap_or_else(|error| engine_failure_or_exit(mode, "up", error));
    // The engine knows each running tunnel's live routes, including a default
    // route its OpenVPN server pushed; the profile files alone do not.
    // `--yes` bypasses the gate for scripted callers.
    if !yes {
        if let Some(conflict) = control.snapshot().conflicts(&target.id).into_iter().next() {
            refuse_conflict(mode, &profiles, &profile_name, &conflict);
        }
    }
    // `--yes` is "switch to this tunnel": bring it up, then stop what it
    // conflicts with, as the TUI's Switch does.
    let command = if yes {
        crate::control::Command::Switch(target.id.clone())
    } else {
        crate::control::Command::Connect(target.id.clone())
    };
    let snapshot = super::commands::run_on(&control, command, Duration::from_secs(timeout_secs))
        .unwrap_or_else(|error| engine_failure_or_exit(mode, "up", error));
    // A server can push a full route the profile never declared; only now
    // is the conflict known. Without --yes, keep the tunnel that was there.
    if !yes {
        if let Some(conflict) = snapshot.conflicts(&target.id).into_iter().next() {
            let _ = super::commands::run_on(
                &control,
                crate::control::Command::Disconnect(target.id.clone()),
                Duration::from_secs(config.disconnect_operation_timeout_secs()),
            );
            refuse_conflict(mode, &profiles, &profile_name, &conflict);
        }
    }
    let data = UpData {
        state: "connected".into(),
        profile: target.name.clone(),
        protocol: target.protocol.to_string(),
    };
    match mode {
        OutputMode::Human => println!("● Connected to {} ({})", target.name, target.protocol),
        OutputMode::Json => print_success(
            mode,
            "up",
            &data,
            vec![
                crate::cli::output::vortix_command(&["status", "--json"]),
                super::output::sudo_command(&["down", "--json"]),
            ],
        ),
        OutputMode::Quiet => {}
    }
    0
}

/// Refuse an `up` that would conflict with a running tunnel (exit 4).
fn refuse_conflict(
    mode: OutputMode,
    profiles: &[crate::config::profiles::VpnProfile],
    profile_name: &str,
    conflict: &crate::control::Conflict,
) -> ! {
    // Conflicts carry opaque profile IDs; the reader needs the name they
    // typed, so resolve through the catalog before formatting.
    let named = |id: &crate::profile::ProfileId| {
        profiles
            .iter()
            .find(|profile| &profile.id == id)
            .map_or_else(|| id.to_string(), |profile| profile.name.clone())
    };
    let with = named(&conflict.with);
    let (code, message) = if conflict.is_takeover() {
        (
            "state_conflict_default_route",
            format!("Profile '{profile_name}' would take over the default route from '{with}'"),
        )
    } else {
        (
            "state_conflict_route_overlap",
            format!(
                "Profile '{profile_name}' overlaps with '{with}' on {} CIDR(s)",
                conflict.shared.len()
            ),
        )
    };
    print_error_and_exit(
        mode,
        "up",
        CliError {
            code,
            message,
            hint: Some(format!(
                "Pass --yes to bypass the conflict gate: {}",
                super::output::sudo_command(&["up", profile_name, "--yes"])
            )),
        },
        ExitCode::StateConflict,
    )
}

#[derive(Serialize)]
struct DownData {
    state: String,
    /// Profile names that this invocation disconnected. Empty when
    /// nothing was active (idempotent success path).
    disconnected: Vec<String>,
}

#[allow(clippy::too_many_lines)]
pub(super) fn handle_down(
    profile_filter: Option<&str>,
    all: bool,
    force: bool,
    config: &AppConfig,
    config_dir: &Path,
    mode: OutputMode,
) -> i32 {
    let _ = all; // `--all` is the explicit form of the no-profile case (already the default).
    let _lifecycle_lock = acquire_lifecycle_lock_or_exit(mode, "down");
    let profiles = crate::config::profiles::load_profiles();

    // NotFound (exit 3) takes precedence over idempotence: a typo'd
    // profile is a script error, not "already disconnected".
    if let Some(name) = profile_filter {
        if !profiles.iter().any(|p| p.name == name) {
            print_error_and_exit(mode, "down", err_not_found(name), ExitCode::NotFound);
        }
    }

    if !crate::platform::is_root() {
        print_error_and_exit(
            mode,
            "down",
            err_permission_denied(),
            ExitCode::PermissionDenied,
        );
    }
    let control = match crate::control::Control::start(config, config_dir, profiles.clone()) {
        Ok(control) => control,
        Err(error) => engine_failure_or_exit(mode, "down", error),
    };
    let live = control.snapshot();
    let targets: Vec<String> = live
        .tunnels
        .iter()
        .map(|tunnel| tunnel.name.clone())
        .chain(live.external.iter().cloned())
        .filter(|name| profile_filter.is_none_or(|filter| filter == name))
        .collect();

    let profile_id = profile_filter.and_then(|name| {
        profiles
            .iter()
            .find(|profile| profile.name == name)
            .map(|profile| profile.id.clone())
    });
    let held = releases_held_block(&live, profile_filter);
    if targets.is_empty() && !held {
        // Idempotent: already disconnected = success.
        let data = DownData {
            state: "disconnected".into(),
            disconnected: Vec::new(),
        };
        match mode {
            OutputMode::Human => println!("Already disconnected"),
            OutputMode::Json => print_success(mode, "down", &data, vec![]),
            OutputMode::Quiet => {}
        }
        return 0;
    }

    let _ = force;
    let command = profile_id.map_or(
        crate::control::Command::DisconnectAll,
        crate::control::Command::Disconnect,
    );
    let timeout_secs = config.disconnect_operation_timeout_secs();
    show_lifecycle_progress(
        mode,
        "Disconnecting",
        profile_filter.unwrap_or("active VPNs"),
        None,
        timeout_secs,
    );
    let snapshot =
        match super::commands::run_on(&control, command, Duration::from_secs(timeout_secs)) {
            Ok(snapshot) => snapshot,
            Err(error) => engine_failure_or_exit(mode, "down", error),
        };

    // Tunnels Vortix did not start are left running; never report them gone.
    let (unmanaged, disconnected): (Vec<String>, Vec<String>) = targets
        .into_iter()
        .partition(|name| snapshot.external.contains(name));
    if !unmanaged.is_empty() {
        print_error_and_exit(
            mode,
            "down",
            CliError {
                code: "not_managed",
                message: format!(
                    "Not started by Vortix, left running: {}",
                    unmanaged.join(", ")
                ),
                hint: Some("Stop it with the tool that started it. If an earlier Vortix version started it, restart the computer once.".into()),
            },
            ExitCode::StateConflict,
        );
    }

    let data = DownData {
        state: "disconnected".into(),
        disconnected: disconnected.clone(),
    };
    match mode {
        OutputMode::Human => {
            if disconnected.is_empty() && held {
                println!(
                    "Already disconnected; released the kill switch block, traffic flows again"
                );
            } else if disconnected.is_empty() {
                println!("Already disconnected");
            } else if disconnected.len() == 1 {
                println!("Disconnected {}", disconnected[0]);
            } else {
                println!("Disconnected {} tunnels:", disconnected.len());
                for name in &disconnected {
                    println!("  - {name}");
                }
            }
        }
        OutputMode::Json => print_success(
            mode,
            "down",
            &data,
            vec![
                crate::cli::output::vortix_command(&["status", "--json"]),
                crate::cli::output::vortix_command(&["list", "--json"]),
            ],
        ),
        OutputMode::Quiet => {}
    }
    0
}

/// A `block-on-drop` block held with no tunnel up, which only a disconnect-all releases.
fn releases_held_block(live: &crate::control::Snapshot, profile_filter: Option<&str>) -> bool {
    profile_filter.is_none()
        && live.kill_switch == crate::control::killswitch::KillSwitchMode::Auto
        && live.kill_switch_state == crate::control::killswitch::KillSwitchState::Blocking
}

#[allow(clippy::too_many_lines)]
pub(super) fn handle_reconnect(
    profile_filter: Option<&str>,
    config: &AppConfig,
    config_dir: &Path,
    mode: OutputMode,
) -> i32 {
    let _lifecycle_lock = acquire_lifecycle_lock_or_exit(mode, "reconnect");
    let profiles = crate::config::profiles::load_profiles();

    // Validate the requested profile exists in the catalog before we
    // poke the system. NotFound (exit 3) > "no active" idempotency.
    if let Some(name) = profile_filter {
        if !profiles.iter().any(|p| p.name == name) {
            print_error_and_exit(mode, "reconnect", err_not_found(name), ExitCode::NotFound);
        }
    }

    // Decide which profile(s) to cycle.
    // - With a filter: just that one (must currently be Connected;
    //   otherwise we fall back to a fresh `up` so the user gets the
    //   "reconnect named profile" intent even if it's currently down).
    // - Without: every currently-Connected tunnel. If none are
    //   currently active, fall back to the last-used profile so the
    //   single-tunnel `vortix reconnect` muscle memory still works.
    if !crate::platform::is_root() {
        print_error_and_exit(
            mode,
            "reconnect",
            err_permission_denied(),
            ExitCode::PermissionDenied,
        );
    }
    let control = match crate::control::Control::start(config, config_dir, profiles.clone()) {
        Ok(control) => control,
        Err(error) => engine_failure_or_exit(mode, "reconnect", error),
    };
    let active: Vec<String> = control
        .snapshot()
        .tunnels
        .iter()
        .map(|tunnel| tunnel.name.clone())
        .collect();

    let to_cycle: Vec<String> = if let Some(name) = profile_filter {
        vec![name.to_string()]
    } else if !active.is_empty() {
        active.clone()
    } else {
        // No active tunnels and no explicit target — fall back to
        // last-used (preserves the single-tunnel behaviour).
        match profiles
            .iter()
            .filter(|p| p.last_used.is_some())
            .max_by_key(|p| p.last_used)
            .map(|p| p.name.clone())
        {
            Some(name) => vec![name],
            None => {
                print_error_and_exit(
                    mode,
                    "reconnect",
                    CliError {
                        code: "no_profile",
                        message: "No previously used profile found".into(),
                        hint: Some(format!(
                            "Connect to a profile first: {} <PROFILE>",
                            crate::cli::output::sudo_command(&["up"])
                        )),
                    },
                    ExitCode::NotFound,
                );
            }
        }
    };

    for name in &to_cycle {
        let profile = profiles
            .iter()
            .find(|profile| &profile.name == name)
            .expect("reconnect targets were resolved from the profile catalog");
        exit_if_missing_dependencies(mode, "reconnect", profile);
    }

    let requested_id = profile_filter.and_then(|name| {
        profiles
            .iter()
            .find(|profile| profile.name == name)
            .map(|profile| profile.id.clone())
    });
    let fallback_id = (active.is_empty() && requested_id.is_none()).then(|| {
        profiles
            .iter()
            .find(|profile| profile.name == to_cycle[0])
            .expect("last-used reconnect target exists")
            .id
            .clone()
    });
    let target_id = requested_id.or(fallback_id);
    let timeout_secs = to_cycle
        .iter()
        .filter_map(|name| {
            profiles
                .iter()
                .find(|profile| &profile.name == name)
                .map(|profile| config.reconnect_operation_timeout_secs(profile.protocol))
        })
        .max()
        .unwrap_or(crate::constants::DEFAULT_CONTROL_COMMAND_TIMEOUT_SECS);
    let targets = target_id.map_or_else(
        || {
            to_cycle
                .iter()
                .filter_map(|name| profiles.iter().find(|p| &p.name == name))
                .map(|profile| profile.id.clone())
                .collect::<Vec<_>>()
        },
        |id| vec![id],
    );
    for target in targets {
        if let Err(error) = super::commands::run_on(
            &control,
            crate::control::Command::Reconnect(target),
            Duration::from_secs(timeout_secs),
        ) {
            engine_failure_or_exit(mode, "reconnect", error);
        }
    }

    let reconnected = to_cycle
        .iter()
        .filter_map(|name| profiles.iter().find(|profile| &profile.name == name))
        .map(|profile| UpData {
            state: "connected".into(),
            profile: profile.name.clone(),
            protocol: profile.protocol.to_string(),
        })
        .collect::<Vec<_>>();
    match mode {
        OutputMode::Human => {
            for data in &reconnected {
                println!("● Connected to {} ({})", data.profile, data.protocol);
            }
        }
        OutputMode::Json => {
            #[derive(Serialize)]
            struct ReconnectData {
                reconnected: Vec<UpData>,
            }
            print_success(
                mode,
                "reconnect",
                &ReconnectData { reconnected },
                vec![
                    crate::cli::output::vortix_command(&["status", "--json"]),
                    super::output::sudo_command(&["down", "--json"]),
                ],
            );
        }
        OutputMode::Quiet => {}
    }
    0
}

/// Refuse before connecting when a tool the profile needs is missing. Uses
/// `platform::check_dependencies`, the same set the TUI refuses on.
fn exit_if_missing_dependencies(
    mode: OutputMode,
    command: &str,
    profile: &crate::config::profiles::VpnProfile,
) {
    let missing = crate::platform::check_dependencies(profile.protocol, &profile.config_path);
    let Some(message) = crate::platform::missing_tools_message(profile.protocol, &missing) else {
        return;
    };
    print_error_and_exit(
        mode,
        command,
        CliError {
            code: "dependency_missing",
            message,
            hint: None,
        },
        ExitCode::DependencyMissing,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_connect_budget_covers_protocol_and_control_settlement() {
        let config = AppConfig {
            wireguard_handshake_timeout_secs: 20,
            connect_timeout: 30,
            disconnect_timeout: 12,
            ..AppConfig::default()
        };

        assert_eq!(
            connect_operation_timeout_secs(None, crate::profile::ProtocolKind::WireGuard, &config),
            22
        );
        assert_eq!(
            connect_operation_timeout_secs(None, crate::profile::ProtocolKind::OpenVpn, &config),
            32
        );
    }

    #[test]
    fn down_without_a_profile_releases_a_held_block() {
        use crate::control::killswitch::{KillSwitchMode, KillSwitchState};
        let mut live = crate::control::Snapshot {
            kill_switch: KillSwitchMode::Auto,
            kill_switch_state: KillSwitchState::Blocking,
            ..crate::control::Snapshot::default()
        };
        assert!(releases_held_block(&live, None));
        assert!(!releases_held_block(&live, Some("work")));
        live.kill_switch = KillSwitchMode::AlwaysOn;
        assert!(!releases_held_block(&live, None));
    }

    #[test]
    fn explicit_connect_budget_remains_the_users_hard_cap() {
        assert_eq!(
            connect_operation_timeout_secs(
                Some(7),
                crate::profile::ProtocolKind::WireGuard,
                &AppConfig::default(),
            ),
            7
        );
    }
}
