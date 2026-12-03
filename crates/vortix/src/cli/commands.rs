//! CLI command handlers.
//!
//! Each handler runs headlessly (no TUI), produces
//! structured output via [`OutputMode`], and exits with semantic exit codes.

use std::io::IsTerminal as _;
use std::path::Path;
use std::time::Duration;

use serde::Serialize;

use super::profiles::{handle_delete, handle_import, handle_list, handle_rename, handle_show};
use super::status::handle_status;
use super::tunnel::{handle_down, handle_reconnect, handle_up, prompt_masked_otp};
use crate::cli::args::Commands;
use crate::cli::output::{
    err_not_found, err_permission_denied, print_error_and_exit, print_success, CliError, ExitCode,
    OutputMode,
};
use crate::config::AppConfig;
use crate::constants;

/// Dispatch a CLI command. Returns `true` if handled (program should exit).
#[must_use]
pub fn handle_command(
    command: &Commands,
    config_dir: &Path,
    config_source: &str,
    config: &AppConfig,
    mode: OutputMode,
) -> i32 {
    match command {
        Commands::Up {
            profile,
            timeout,
            yes,
        } => handle_up(profile.as_deref(), *timeout, *yes, config, config_dir, mode),
        Commands::Down {
            profile,
            all,
            force,
        } => handle_down(profile.as_deref(), *all, *force, config, config_dir, mode),
        Commands::Reconnect { profile } => {
            handle_reconnect(profile.as_deref(), config, config_dir, mode)
        }
        Commands::Status {
            watch,
            interval,
            brief,
        } => handle_status(*watch, *interval, *brief, config, config_dir, mode),
        Commands::List {
            sort,
            reverse,
            protocol,
            names_only,
        } => handle_list(
            sort.as_deref(),
            *reverse,
            protocol.as_deref(),
            *names_only,
            mode,
        ),
        Commands::Import { file } => {
            let Some(input) = crate::cli::args::import_input(file) else {
                use clap::CommandFactory;
                let mut cli = crate::cli::args::Args::command();
                cli.build();
                let mut import = cli.find_subcommand("import").cloned().unwrap_or(cli);
                crate::cli::output::exit_usage_error(&import.error(
                    clap::error::ErrorKind::TooManyValues,
                    "import takes one path (a folder adds every profile in it), or netbird and a server",
                ))
            };
            handle_import(&input, config, config_dir, mode)
        }
        Commands::Show { profile, raw } => handle_show(profile, *raw, mode),
        Commands::Delete { profile, yes } => handle_delete(profile, *yes, config_dir, mode),
        Commands::Rename { old, new } => handle_rename(old, new, config_dir, mode),
        Commands::KillSwitch { mode: ks_mode } => {
            handle_killswitch(ks_mode.as_deref(), config, config_dir, mode)
        }
        Commands::ReleaseKillSwitch => handle_release_killswitch(config_dir, mode),
        Commands::Autoconnect { profile } => {
            handle_autoconnect(profile.as_deref(), config_dir, mode)
        }
        Commands::Info => {
            handle_info(config_dir, config_source, mode);
            0
        }
        Commands::Update => {
            handle_update(mode);
            0
        }
        Commands::Report => {
            super::report::run(config_dir, config_source);
            0
        }
        Commands::Audit { pid, vpn_only } => handle_audit(*pid, *vpn_only, mode),
        Commands::Completions { shell } => {
            handle_completions(*shell);
            0
        }
    }
}

/// `vortix audit` — per-process socket snapshot.
#[derive(Serialize)]
struct AuditData {
    sockets: Vec<crate::platform::SocketSnapshot>,
}

fn handle_audit(pid_filter: Option<u32>, vpn_only: bool, mode: OutputMode) -> i32 {
    let mut snapshots = match crate::platform::SocketAudit::snapshot() {
        Ok(s) => s,
        Err(crate::platform::SocketAuditError::Unsupported) => {
            print_error_and_exit(
                mode,
                "audit",
                CliError {
                    code: "platform_unsupported",
                    message: "Socket audit is not available on this platform yet".to_string(),
                    hint: Some(
                        "Linux and macOS are supported; Windows support is on the roadmap"
                            .to_string(),
                    ),
                },
                ExitCode::DependencyMissing,
            );
        }
        Err(e) => {
            print_error_and_exit(
                mode,
                "audit",
                CliError {
                    code: "audit_failed",
                    message: format!("Socket audit failed: {e}"),
                    hint: None,
                },
                ExitCode::GeneralError,
            );
        }
    };

    if let Some(pid) = pid_filter {
        snapshots.retain(|s| s.pid == pid);
    }
    let tunnels: Vec<String> =
        crate::control::scanner::get_active_profiles(&crate::config::profiles::load_profiles())
            .into_iter()
            .map(|session| session.details.interface)
            .collect();
    attribute_sockets(&mut snapshots, &tunnels);
    if vpn_only {
        snapshots.retain(|s| s.interface.as_ref().is_some_and(|i| tunnels.contains(i)));
    }
    snapshots.sort_by_key(|s| s.pid);

    match mode {
        OutputMode::Human => {
            let width = snapshots
                .iter()
                .map(|s| s.command.chars().count())
                .max()
                .unwrap_or(0)
                .clamp(7, 32);
            println!(
                "{:<6} {:<width$} {:<5} {:<32} {:<32} IFACE",
                "PID", "COMMAND", "PROTO", "LOCAL", "REMOTE"
            );
            for s in &snapshots {
                // An unresolved owner came out as a bare `0`, which reads as
                // the kernel rather than "not known" — and stays 0 for many
                // sockets even under sudo. `-` matches the IFACE column's
                // existing convention for the same situation.
                let pid = if s.pid == 0 {
                    "-".to_string()
                } else {
                    s.pid.to_string()
                };
                let command = if s.command.is_empty() {
                    "-"
                } else {
                    s.command.as_str()
                };
                println!(
                    "{:<6} {:<width$} {:<5} {:<32} {:<32} {}{}",
                    pid,
                    command,
                    s.protocol,
                    s.local,
                    s.remote.map_or_else(|| "*".to_string(), |r| r.to_string()),
                    s.interface.as_deref().unwrap_or("-"),
                    if s.leak { " LEAK" } else { "" }
                );
            }
            0
        }
        OutputMode::Json => {
            print_success(mode, "audit", &AuditData { sockets: snapshots }, vec![]);
            0
        }
        OutputMode::Quiet => 0,
    }
}

/// Fill `interface` and `leak` of every socket with a remote.
fn attribute_sockets(snapshots: &mut [crate::platform::SocketSnapshot], tunnels: &[String]) {
    let remote_ip = |s: &crate::platform::SocketSnapshot| {
        s.remote
            .map(|r| r.ip().to_canonical())
            .filter(|ip| !ip.is_unspecified())
    };
    let remotes: Vec<_> = snapshots.iter().filter_map(remote_ip).collect();
    let mut routed = crate::platform::Routes::route_interfaces_for(&remotes).into_iter();
    let owners = crate::platform::interface_addresses();
    for s in snapshots {
        if remote_ip(s).is_some() {
            let route = routed
                .next()
                .and_then(|observed| observed.interface().map(str::to_string));
            attribute_socket(s, route, &owners, tunnels);
        }
    }
}

/// A connected socket sends from its local address, so the interface owning
/// that address carries it, whatever the routing table says now (macOS keeps
/// a connection opened before the tunnel on Wi-Fi). The route answers only
/// for sockets bound to any address.
fn attribute_socket(
    socket: &mut crate::platform::SocketSnapshot,
    route: Option<String>,
    owners: &[(String, std::net::IpAddr)],
    tunnels: &[String],
) {
    let local = socket.local.ip().to_canonical();
    let owner = owners
        .iter()
        .find(|(_, ip)| *ip == local)
        .map(|(name, _)| name.clone());
    socket.leak = route.as_ref().is_some_and(|r| tunnels.contains(r))
        && owner.as_ref().is_some_and(|o| !tunnels.contains(o));
    socket.interface = owner.or(route);
}

// ── Connection ──────────────────────────────────────────────────────────

/// Run one command to completion on a started engine, answering credential
/// prompts on the terminal.
pub(super) fn run_on(
    control: &crate::control::Control,
    command: crate::control::Command,
    timeout: Duration,
) -> Result<std::sync::Arc<crate::control::Snapshot>, String> {
    let ticket = control.send(command);
    let expires = crate::platform::boot_elapsed_millis()
        .unwrap_or_default()
        .saturating_add(u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX));
    control.wait(
        ticket,
        timeout,
        |prompt| {
            let saved = control
                .load_credentials(&prompt.profile_id, &prompt.name)
                .ok()
                .flatten()?;
            let otp = match &prompt.otp_label {
                Some(label) => Some(
                    prompt_masked_otp(label, expires)
                        .ok()
                        .filter(|otp| !otp.is_empty())?,
                ),
                None => None,
            };
            Some(crate::control::Credentials {
                username: saved.username().to_owned(),
                password: saved.password().to_owned(),
                otp,
                remember: false,
            })
        },
        |action| eprintln!("{action}"),
        // A person at a terminal can do what the connect waits for (sign in);
        // a script cannot, so its `--timeout` holds.
        std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
    )?;
    Ok(control.snapshot())
}

/// The JSON error code and exit code for an engine failure. A connect times
/// out either in the CLI's wait or, usually first, at the tunnel itself.
fn failure_code(message: &str) -> (&'static str, ExitCode) {
    if message.contains("timed out") || message.contains("did not come up in time") {
        ("timeout", ExitCode::Timeout)
    } else if message.contains("isn't installed. Install it:")
        || message.contains("Missing dependencies:")
    {
        ("dependency_missing", ExitCode::DependencyMissing)
    } else if message.contains("can run at a time") || message.contains("Vortix did not start it") {
        // Another network of the same kind, or its vendor's own app, holds it.
        ("state_conflict", ExitCode::StateConflict)
    } else if message.contains("rejected the credentials") {
        ("authentication_failed", ExitCode::GeneralError)
    } else if message == "cancelled" {
        ("auth_required", ExitCode::GeneralError)
    } else {
        ("control_failed", ExitCode::GeneralError)
    }
}

pub(super) fn engine_failure_or_exit(mode: OutputMode, command: &str, message: String) -> ! {
    let (code, exit) = failure_code(&message);
    let message = if message == "cancelled" {
        "This profile needs saved credentials. Save them in the TUI (Auth Manager) first."
            .to_owned()
    } else {
        message
    };
    print_error_and_exit(
        mode,
        command,
        CliError {
            code,
            message,
            hint: (code == "timeout" && command == "up").then(|| {
                format!(
                    "Nothing was left running. To wait longer: {} <profile> --timeout 60",
                    crate::cli::output::sudo_command(&["up"])
                )
            }),
        },
        exit,
    )
}

/// Acquire the cross-process lifecycle lock or exit with a structured
/// error. Proceeding without the lock would reintroduce the concurrent
/// `up`/`down` interleaving the lock exists to prevent.
pub(super) fn acquire_lifecycle_lock_or_exit(
    mode: OutputMode,
    command: &str,
) -> crate::config::LifecycleLock {
    match crate::config::acquire_lifecycle_lock() {
        Ok(file) => file,
        Err(error) => {
            let busy = error.kind() == std::io::ErrorKind::WouldBlock;
            print_error_and_exit(
                mode,
                command,
                CliError {
                    code: if busy {
                        "already_running"
                    } else {
                        "lock_failed"
                    },
                    message: crate::config::lifecycle_lock_user_message(
                        &error,
                        &crate::config::get_config_dir().unwrap_or_default(),
                    ),
                    hint: None,
                },
                if busy {
                    ExitCode::StateConflict
                } else {
                    ExitCode::GeneralError
                },
            )
        }
    }
}

// ── Status ──────────────────────────────────────────────────────────────

// ── Profile Management ──────────────────────────────────────────────────

// ── Security ────────────────────────────────────────────────────────────
#[derive(Serialize)]
struct KsData {
    mode: String,
    state: String,
}

/// Print the active mode, what it is doing right now, and the other choices.
fn print_killswitch_status(
    mode: crate::control::killswitch::KillSwitchMode,
    state: crate::control::killswitch::KillSwitchState,
) {
    println!(
        "Kill Switch: {} — currently {}",
        mode.display_name(),
        state.display_status()
    );
    // Degraded means this mode's rules are not in place. Printing the mode's
    // behaviour here read as a description of what is happening, so "no
    // internet at all" appeared over a working connection.
    if state == crate::control::killswitch::KillSwitchState::Degraded {
        // Degraded is "this process cannot prove the rules are in place",
        // which is not the same as "they are not". Proof is bound to the
        // process that applied it, so a separate CLI invocation reaches
        // this branch even while the policy is installed and enforcing.
        // Claiming the rules were missing sent readers to re-apply a
        // working kill switch.
        println!("  Vortix cannot confirm this mode's firewall rules from here,");
        println!("  so it will not claim you are protected. Traffic may or may not");
        println!("  be blocked — check the rules directly to be sure:");
        println!("    {}", crate::platform::Firewall::inspect_hint());
        println!(
            "  Re-apply with `{}`, or clear it with `{}`.",
            super::output::sudo_command(&["killswitch", mode.cli_verb()]),
            super::output::sudo_command(&["release-killswitch"])
        );
    } else {
        let (up, down) = mode.behavior_lines();
        println!("  {up}");
        println!("  {down}");
    }
    println!();
    println!("Other modes:");
    let others: Vec<_> = [
        crate::control::killswitch::KillSwitchMode::Off,
        crate::control::killswitch::KillSwitchMode::Auto,
        crate::control::killswitch::KillSwitchMode::AlwaysOn,
    ]
    .into_iter()
    .filter(|other| *other != mode)
    .map(|other| {
        (
            super::output::sudo_command(&["killswitch", other.cli_verb()]),
            other,
        )
    })
    .collect();
    let width = others
        .iter()
        .map(|(command, _)| command.len())
        .max()
        .unwrap_or(0);
    for (command, other) in others {
        println!(
            "  {command:<width$}  {} — {}",
            other.display_name(),
            other.one_liner()
        );
    }
}

#[derive(Serialize)]
struct AutoconnectData {
    profile: Option<String>,
}

fn handle_autoconnect(target: Option<&str>, config_dir: &Path, mode: OutputMode) -> i32 {
    use crate::platform::autoconnect;
    if let Some(target) = target {
        let off = target.eq_ignore_ascii_case("off");
        if !off
            && !crate::config::profiles::load_profiles()
                .iter()
                .any(|profile| profile.name == target)
        {
            print_error_and_exit(
                mode,
                "autoconnect",
                err_not_found(target),
                ExitCode::NotFound,
            );
        }
        if !crate::platform::is_root() {
            print_error_and_exit(
                mode,
                "autoconnect",
                err_permission_denied(),
                ExitCode::PermissionDenied,
            );
        }
        let result = if off {
            autoconnect::remove()
        } else {
            let env: Vec<(String, String)> = ["PATH", "SUDO_USER", "SUDO_UID", "SUDO_GID"]
                .into_iter()
                .filter_map(|key| Some((key.to_string(), std::env::var(key).ok()?)))
                .collect();
            boot_command(config_dir, target, &env)
                .and_then(|command| autoconnect::install(&command, &env))
        };
        if let Err(message) = result {
            print_error_and_exit(
                mode,
                "autoconnect",
                CliError {
                    code: "autoconnect_failed",
                    message,
                    hint: None,
                },
                ExitCode::GeneralError,
            );
        }
    }

    let data = AutoconnectData {
        profile: autoconnect::installed_profile(),
    };
    match mode {
        OutputMode::Human => match &data.profile {
            Some(profile) => println!(
                "Autoconnect: {profile} at boot (log: {})",
                autoconnect::LOG_HINT
            ),
            None => println!("Autoconnect: off"),
        },
        OutputMode::Json => print_success(mode, "autoconnect", &data, vec![]),
        OutputMode::Quiet => {}
    }
    0
}

/// What the boot unit runs. It and `env` (the invoking user's identity, so the boot run uses
/// their config as `sudo` does, and `PATH`, because a boot unit's default one finds no
/// Homebrew `wg-quick` or `openvpn`) go into a systemd unit and a plist unescaped, so the
/// characters those formats treat specially are refused.
fn boot_command(
    config_dir: &Path,
    profile: &str,
    env: &[(String, String)],
) -> Result<Vec<String>, String> {
    let command = vec![
        installed_program()?,
        "-C".to_string(),
        config_dir.display().to_string(),
        "up".to_string(),
        profile.to_string(),
    ];
    let unsafe_char =
        |c: char| matches!(c, '"' | '\\' | '$' | '%' | '&' | '<' | '>') || c.is_control();
    match command
        .iter()
        .chain(env.iter().map(|(_, value)| value))
        .find(|word| word.chars().any(unsafe_char))
    {
        Some(word) => Err(format!(
            "'{word}' can't go in a boot unit; remove quotes, backslashes, $, %, &, < and > from it"
        )),
        None => Ok(command),
    }
}

/// This binary as it is reached on PATH: a Homebrew, npm or cargo symlink keeps pointing at the
/// current version after an upgrade, where the resolved path would not.
fn installed_program() -> Result<String, String> {
    let exe = std::env::current_exe()
        .map_err(|error| format!("Could not find the vortix binary: {error}"))?;
    let resolved = exe.canonicalize().unwrap_or_else(|_| exe.clone());
    let on_path = crate::platform::find_binary_path("vortix").filter(|candidate| {
        candidate.is_absolute() && candidate.canonicalize().is_ok_and(|real| real == resolved)
    });
    Ok(on_path.unwrap_or(exe).display().to_string())
}

fn handle_killswitch(
    mode_arg: Option<&str>,
    config: &AppConfig,
    config_dir: &Path,
    output_mode: OutputMode,
) -> i32 {
    let profiles = crate::config::profiles::load_profiles();
    let (mut mode, mut state) = crate::control::killswitch::persisted();

    if let Some(new_mode) = mode_arg {
        let Some(ks_mode) = crate::control::killswitch::KillSwitchMode::from_cli_verb(new_mode)
        else {
            print_error_and_exit(
                output_mode,
                "killswitch",
                CliError {
                    code: "invalid_mode",
                    message: format!(
                        "Unknown mode '{new_mode}'. Use: off, block-on-drop, vpn-only"
                    ),
                    hint: None,
                },
                ExitCode::GeneralError,
            );
        };

        if !crate::platform::is_root() {
            print_error_and_exit(
                output_mode,
                "killswitch",
                err_permission_denied(),
                ExitCode::PermissionDenied,
            );
        }

        let _lifecycle_lock = acquire_lifecycle_lock_or_exit(output_mode, "killswitch");
        match crate::control::Control::start(config, config_dir, profiles.clone()).and_then(
            |control| {
                run_on(
                    &control,
                    crate::control::Command::SetKillSwitch(ks_mode),
                    Duration::from_secs(config.disconnect_operation_timeout_secs()),
                )
            },
        ) {
            Ok(snapshot) => {
                mode = snapshot.kill_switch;
                state = snapshot.kill_switch_state;
            }
            Err(message) => print_error_and_exit(
                output_mode,
                "killswitch",
                CliError {
                    code: "protection_degraded",
                    message: format!("{message}; protection is degraded"),
                    hint: Some(
                        "Inspect firewall permissions/backend health, then retry the command"
                            .to_string(),
                    ),
                },
                ExitCode::GeneralError,
            ),
        }
    }

    // JSON envelope carries the canonical slug — the same string
    // users type as a CLI verb (`off` / `block-on-drop` / `vpn-only`).
    // Human-facing rendering uses the title-cased prose form from
    // `display_name`; the two are derived from one vocabulary.
    let data = KsData {
        mode: mode.cli_verb().to_string(),
        state: state.cli_verb().to_string(),
    };

    match output_mode {
        OutputMode::Human => {
            print_killswitch_status(mode, state);
        }
        OutputMode::Json => print_success(output_mode, "killswitch", &data, vec![]),
        OutputMode::Quiet => {}
    }
    0
}

#[derive(Serialize)]
struct ReleaseData {
    released: bool,
}

/// Run the emergency kill-switch release without normal application startup.
///
/// This path requires root, durably records mode `off`, removes only
/// Vortix-owned firewall state, and verifies that state is absent before
/// reporting success.
#[must_use]
pub fn handle_release_killswitch(config_dir: &Path, mode: OutputMode) -> i32 {
    if !crate::platform::is_root() {
        print_error_and_exit(
            mode,
            "release-killswitch",
            err_permission_denied(),
            ExitCode::PermissionDenied,
        );
    }

    // Emergency release is still a global mutation. Refuse to race a live
    // canonical authority that could immediately reconcile the old policy
    // back into the kernel or overwrite the durable `off` intent.
    let _lifecycle_lock = acquire_lifecycle_lock_or_exit(mode, "release-killswitch");

    // Persist the emergency intent before touching the kernel. If the
    // process is interrupted after firewall release, the next startup must
    // not recover an older vpn-only intent and re-engage blocking.
    persist_emergency_release_off(config_dir).unwrap_or_else(|error| {
        print_error_and_exit(
            mode,
            "release-killswitch",
            CliError {
                code: "persistence_failed",
                message: format!("Could not durably save kill switch mode off: {error}"),
                hint: Some(crate::platform::Firewall::emergency_hint()),
            },
            ExitCode::GeneralError,
        )
    });

    crate::control::killswitch::disable_blocking().unwrap_or_else(|error| {
        emergency_release_failed(
            mode,
            format!("Could not remove Vortix firewall state: {error}"),
        )
    });
    crate::control::killswitch::verify_disabled().unwrap_or_else(|error| {
        emergency_release_failed(
            mode,
            format!("Vortix firewall state was not proven absent: {error}"),
        )
    });

    match mode {
        OutputMode::Human => {
            println!("Kill switch released: Vortix's firewall rules are removed.");
        }
        OutputMode::Json => {
            print_success(
                mode,
                "release-killswitch",
                &ReleaseData { released: true },
                vec![],
            );
        }
        OutputMode::Quiet => {}
    }
    0
}

fn persist_emergency_release_off(config_dir: &Path) -> Result<(), String> {
    crate::control::killswitch::save_emergency_release_state(config_dir)
        .map_err(|error| error.to_string())
}

fn emergency_release_failed(mode: OutputMode, message: String) -> ! {
    print_error_and_exit(
        mode,
        "release-killswitch",
        CliError {
            code: "release_failed",
            message,
            hint: Some(crate::platform::Firewall::emergency_hint()),
        },
        ExitCode::GeneralError,
    )
}

// ── System ──────────────────────────────────────────────────────────────

#[derive(Serialize)]
struct InfoData {
    version: String,
    config_dir: String,
    config_source: String,
    config_status: String,
    profiles_dir: String,
    profile_count: u32,
    wireguard_count: u32,
    openvpn_count: u32,
    mesh_count: u32,
    is_root: bool,
    /// The newest session journal on disk, or `None` when there is none
    /// or disk persistence is disabled (`[journal] disk = false`).
    #[serde(skip_serializing_if = "Option::is_none")]
    journal_session: Option<String>,
}

fn handle_info(config_dir: &Path, source: &str, mode: OutputMode) {
    let profiles_dir = config_dir.join(constants::PROFILES_DIR_NAME);
    let (wg_count, ovpn_count, mesh_count) = super::profiles::count_profiles(&profiles_dir);
    let total = wg_count + ovpn_count + mesh_count;

    let config_file = config_dir.join("config.toml");
    let config_status = if config_file.is_file() {
        "loaded"
    } else {
        "defaults"
    };

    // This run writes no journal of its own; the newest one is what a user looks for.
    let journal_on_disk =
        crate::journal::global_journal().is_some_and(|j| j.session_path.is_some());
    let journal_session = journal_on_disk
        .then(|| super::report::latest_journal_path(&config_dir.join("sessions")))
        .flatten()
        .map(|path| path.display().to_string());

    let data = InfoData {
        version: env!("CARGO_PKG_VERSION").to_string(),
        config_dir: config_dir.to_string_lossy().to_string(),
        config_source: source.to_string(),
        config_status: config_status.to_string(),
        profiles_dir: profiles_dir.to_string_lossy().to_string(),
        profile_count: total,
        wireguard_count: wg_count,
        openvpn_count: ovpn_count,
        mesh_count,
        is_root: crate::platform::is_root(),
        journal_session: journal_session.clone(),
    };

    match mode {
        OutputMode::Human => {
            println!("vortix {}", env!("CARGO_PKG_VERSION"));
            println!();
            println!("  Config dir:  {} ({source})", config_dir.display());
            println!("  Config file: {} ({config_status})", config_file.display());
            println!(
                "  Profiles:    {total} ({})",
                super::profiles::profile_breakdown(wg_count, ovpn_count, mesh_count)
            );
            println!("  Profiles at: {}", profiles_dir.display());
            println!(
                "  Logs at:     {}",
                config_dir.join(constants::LOGS_DIR_NAME).display()
            );
            match &journal_session {
                Some(path) => println!("  Journal:     {path}"),
                None if journal_on_disk => println!("  Journal:     (none yet)"),
                None => println!("  Journal:     (disk persistence disabled)"),
            }
        }
        OutputMode::Json => print_success(
            mode,
            "info",
            &data,
            vec![
                crate::cli::output::vortix_command(&["list", "--json"]),
                crate::cli::output::vortix_command(&["status", "--json"]),
            ],
        ),
        OutputMode::Quiet => {}
    }
}

fn handle_update(mode: OutputMode) {
    let method = crate::cli::report::detect_install_method();
    if method != "cargo install" {
        let how = match method.as_str() {
            "homebrew" => "run: brew upgrade vortix".to_string(),
            "built from source" => "pull and rebuild the checkout".to_string(),
            "npm" => "run: npm install -g @harry-kp/vortix@latest".to_string(),
            "shell installer" => "run the installer again: curl --proto '=https' --tlsv1.2 -LsSf https://github.com/Harry-kp/vortix/releases/latest/download/vortix-installer.sh | sh".to_string(),
            "binary" => {
                "download the latest release: https://github.com/Harry-kp/vortix/releases/latest"
                    .to_string()
            }
            other => format!("update it the way you installed it ({other})"),
        };
        print_error_and_exit(
            mode,
            "update",
            CliError {
                code: "update_unsupported",
                message: format!("`vortix update` only updates a `cargo install`; {how}"),
                hint: None,
            },
            ExitCode::GeneralError,
        );
    }
    if matches!(mode, OutputMode::Human) {
        println!("Updating vortix…");
    }

    let result = crate::process::run(crate::process::CommandSpec::oneshot(
        "cargo",
        vec!["install".into(), "vortix".into(), "--force".into()],
    ));

    match result {
        Ok(s) if s.success() => match mode {
            OutputMode::Human => {
                println!("Updated successfully!");
                println!("Verify: vortix --version");
            }
            OutputMode::Json => {
                #[derive(Serialize)]
                struct D {
                    updated: bool,
                }
                print_success(mode, "update", &D { updated: true }, vec![]);
            }
            OutputMode::Quiet => {}
        },
        _ => {
            print_error_and_exit(
                mode,
                "update",
                CliError {
                    code: "update_failed",
                    message: "Update failed. Try manually: cargo install vortix --force".into(),
                    hint: None,
                },
                ExitCode::GeneralError,
            );
        }
    }
}

fn handle_completions(shell: clap_complete::Shell) {
    use clap::CommandFactory;
    let mut script = Vec::new();
    clap_complete::generate(
        shell,
        &mut crate::cli::args::Args::command(),
        "vortix",
        &mut script,
    );
    // Printed like every other command, so `| head` exits quietly.
    print!("{}", String::from_utf8_lossy(&script));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_interface_comes_from_its_local_address() {
        let owners = [
            ("en0".to_string(), "192.168.1.5".parse().unwrap()),
            ("utun4".to_string(), "10.8.0.2".parse().unwrap()),
        ];
        let tunnels = ["utun4".to_string()];
        let socket = |local: &str| crate::platform::SocketSnapshot {
            pid: 1,
            command: "curl".into(),
            local: local.parse().unwrap(),
            remote: Some("1.1.1.1:443".parse().unwrap()),
            protocol: crate::platform::SocketProtocol::Tcp,
            interface: None,
            leak: false,
        };
        let attributed = |local: &str, route: &str| {
            let mut s = socket(local);
            attribute_socket(&mut s, Some(route.into()), &owners, &tunnels);
            (s.interface.unwrap(), s.leak)
        };

        assert_eq!(
            attributed("10.8.0.2:5000", "utun4"),
            ("utun4".into(), false)
        );
        // Opened on Wi-Fi before the tunnel came up: still on Wi-Fi.
        assert_eq!(
            attributed("192.168.1.5:5000", "utun4"),
            ("en0".into(), true)
        );
        assert_eq!(
            attributed("[::ffff:192.168.1.5]:5000", "utun4"),
            ("en0".into(), true)
        );
        // The VPN server's own connection is routed outside the tunnel.
        assert_eq!(attributed("192.168.1.5:5000", "en0"), ("en0".into(), false));
        assert_eq!(attributed("0.0.0.0:5000", "utun4"), ("utun4".into(), false));
    }

    /// A connect that times out at the tunnel exits 6, as one that outlives
    /// the CLI's own wait does.
    #[test]
    fn both_timeouts_exit_with_the_timeout_code() {
        for message in [
            "timed out waiting for the VPN",
            "Could not connect 'wg08': the tunnel did not come up in time",
        ] {
            let (code, exit) = failure_code(message);
            assert_eq!(
                (code, exit as i32),
                ("timeout", ExitCode::Timeout as i32),
                "{message}"
            );
        }
        assert_eq!(
            failure_code("Could not connect 'x': boom").0,
            "control_failed"
        );
        let (code, exit) = failure_code(
            "Could not connect 'b': another NetBird network is connected, and only one NetBird can run at a time: disconnect it first",
        );
        assert_eq!(
            (code, exit as i32),
            ("state_conflict", ExitCode::StateConflict as i32)
        );
    }

    /// A VPN whose tool is missing exits 5, as the CLI's own check does.
    #[test]
    fn a_missing_tool_from_the_engine_exits_with_the_dependency_code() {
        let (code, exit) = failure_code(
            "Could not connect 'nb': NetBird isn't installed. Install it: brew install netbirdio/tap/netbird",
        );
        assert_eq!(
            (code, exit as i32),
            ("dependency_missing", ExitCode::DependencyMissing as i32)
        );
    }

    #[test]
    fn a_boot_unit_refuses_what_its_format_would_reinterpret() {
        let dir = std::path::Path::new("/home/u/.config/vortix");
        let path = |value: &str| vec![("PATH".to_string(), value.to_string())];
        let ok = boot_command(dir, "Bob's Work VPN", &path("/usr/bin:/bin")).unwrap();
        assert_eq!(ok.last().map(String::as_str), Some("Bob's Work VPN"));
        for bad in ["a%n", "a$b", "a\"b", "a\\b", "a&b", "a<b", "a>b", "a\nb"] {
            assert!(
                boot_command(dir, bad, &path("/usr/bin")).is_err(),
                "{bad:?} as a profile"
            );
            assert!(
                boot_command(dir, "work", &path(bad)).is_err(),
                "{bad:?} in PATH"
            );
        }
    }
}
