//! CLI integration tests.
//!
//! These tests verify the CLI output layer, `VpnRuntime` headless mode, and
//! command handlers without requiring root, VPN tools, or network access.

#[path = "support/control_scenarios.rs"]
mod control_scenarios;

use vortix::app::runtime::VpnRuntime;
use vortix::cli::output::{error_response, CliError, CliResponse, ExitCode, OutputMode};
use vortix::config::profiles::VpnProfile;
use vortix::profile::ProtocolKind;

// ============================================================================
// VpnRuntime headless mode
// ============================================================================

#[test]
fn engine_new_headless_starts_disconnected() {
    let config = vortix::config::AppConfig::default();
    let dir = tempfile::tempdir().unwrap();
    let snap = vortix::cli::status::scan_status(&[], &config, dir.path());
    assert!(snap.sessions.is_empty());
}

#[test]
fn engine_new_test_has_empty_profiles() {
    let engine = VpnRuntime::new_test();
    assert!(engine.profiles.is_empty());
}

#[test]
fn engine_find_profile_by_name() {
    let mut engine = VpnRuntime::new_test();
    engine.profiles.push(VpnProfile {
        id: vortix::profile::ProfileId::new("work-vpn"),
        name: "work-vpn".into(),
        protocol: ProtocolKind::WireGuard,
        config_path: "/tmp/work.conf".into(),
        location: "US".into(),
        last_used: None,
        group: None,
    });
    engine.profiles.push(VpnProfile {
        id: vortix::profile::ProfileId::new("personal"),
        name: "personal".into(),
        protocol: ProtocolKind::OpenVpn,
        config_path: "/tmp/personal.ovpn".into(),
        location: "EU".into(),
        last_used: None,
        group: None,
    });

    assert_eq!(engine.find_profile("work-vpn"), Some(0));
    assert_eq!(engine.find_profile("personal"), Some(1));
    assert_eq!(engine.find_profile("nonexistent"), None);
}

#[test]
fn engine_sort_profiles_by_name() {
    let mut engine = VpnRuntime::new_test();
    for name in &["charlie", "alpha", "bravo"] {
        engine.profiles.push(VpnProfile {
            id: vortix::profile::ProfileId::new(*name),
            name: (*name).into(),
            protocol: ProtocolKind::WireGuard,
            config_path: format!("/tmp/{name}.conf").into(),
            location: "Test".into(),
            last_used: None,
            group: None,
        });
    }

    engine.sort_order = vortix::app::state::ProfileSortOrder::NameAsc;
    engine.sort_profiles();
    assert_eq!(engine.profiles[0].name, "alpha");
    assert_eq!(engine.profiles[1].name, "bravo");
    assert_eq!(engine.profiles[2].name, "charlie");

    engine.sort_order = vortix::app::state::ProfileSortOrder::NameDesc;
    engine.sort_profiles();
    assert_eq!(engine.profiles[0].name, "charlie");
}

#[test]
fn engine_sort_profiles_by_protocol() {
    let mut engine = VpnRuntime::new_test();
    engine.profiles.push(VpnProfile {
        id: vortix::profile::ProfileId::new("ovpn-profile"),
        name: "ovpn-profile".into(),
        protocol: ProtocolKind::OpenVpn,
        config_path: "/tmp/a.ovpn".into(),
        location: "EU".into(),
        last_used: None,
        group: None,
    });
    engine.profiles.push(VpnProfile {
        id: vortix::profile::ProfileId::new("wg-profile"),
        name: "wg-profile".into(),
        protocol: ProtocolKind::WireGuard,
        config_path: "/tmp/b.conf".into(),
        location: "US".into(),
        last_used: None,
        group: None,
    });

    engine.sort_order = vortix::app::state::ProfileSortOrder::Protocol;
    engine.sort_profiles();
    assert_eq!(engine.profiles[0].protocol, ProtocolKind::WireGuard);
    assert_eq!(engine.profiles[1].protocol, ProtocolKind::OpenVpn);
}

#[test]
fn engine_check_dependencies_wireguard() {
    // Use a dummy config path — the resolvconf check only matters on Linux
    let dummy = std::path::Path::new("/dev/null");
    let missing = vortix::platform::check_dependencies(ProtocolKind::WireGuard, dummy);
    // In test env, wg-quick/wg may or may not be available; just ensure no panic
    assert!(missing.len() <= 3); // wg-quick, wg, and possibly resolvconf on Linux
}

#[test]
fn engine_scan_status_when_disconnected() {
    let snap = vortix::cli::status::scan_status(
        &[],
        &vortix::config::AppConfig::default(),
        std::path::Path::new("/nonexistent"),
    );
    assert!(snap.sessions.is_empty());
    assert!(snap.primary.is_none());
}

// ============================================================================
// CLI Output layer
// ============================================================================

#[test]
fn cli_response_success_serializes() {
    #[derive(serde::Serialize)]
    struct TestData {
        value: u32,
    }
    let resp = CliResponse::success("test", TestData { value: 42 }, vec!["next".into()]);
    assert!(resp.ok);
    assert_eq!(resp.command, "test");
    assert!(resp.error.is_none());
    let json = serde_json::to_string(&resp).unwrap();
    assert!(json.contains("\"ok\":true"));
    assert!(json.contains("\"value\":42"));
    assert!(json.contains("next"));
}

#[test]
fn cli_response_error_serializes() {
    let resp = error_response(
        "up",
        CliError {
            code: "permission_denied",
            message: "Needs root".into(),
            hint: Some("sudo vortix up".into()),
        },
    );
    assert!(!resp.ok);
    assert_eq!(resp.command, "up");
    assert!(resp.data.is_none());
    let json = serde_json::to_string(&resp).unwrap();
    assert!(json.contains("\"ok\":false"));
    assert!(json.contains("permission_denied"));
    assert!(json.contains("sudo vortix up"));
}

#[test]
fn exit_codes_are_semantic() {
    assert_eq!(ExitCode::Success.code(), 0);
    assert_eq!(ExitCode::GeneralError.code(), 1);
    assert_eq!(ExitCode::PermissionDenied.code(), 2);
    assert_eq!(ExitCode::NotFound.code(), 3);
    assert_eq!(ExitCode::StateConflict.code(), 4);
    assert_eq!(ExitCode::DependencyMissing.code(), 5);
    assert_eq!(ExitCode::Timeout.code(), 6);
}

#[test]
fn output_mode_variants() {
    assert_eq!(OutputMode::Human, OutputMode::Human);
    assert_ne!(OutputMode::Human, OutputMode::Json);
    assert_ne!(OutputMode::Json, OutputMode::Quiet);
}

#[test]
fn err_not_found_helper() {
    let err = vortix::cli::output::err_not_found("my-vpn");
    assert_eq!(err.code, "not_found");
    assert!(err.message.contains("my-vpn"));
    assert!(err.hint.is_some());
}

#[test]
fn err_permission_denied_helper() {
    let err = vortix::cli::output::err_permission_denied();
    assert_eq!(err.code, "permission_denied");
    assert!(err.hint.unwrap().contains("sudo"));
}

// ============================================================================
// CLI command handler tests (non-privileged)
// ============================================================================

#[test]
fn cli_list_empty_profiles() {
    use vortix::cli::args::Commands;
    use vortix::cli::commands::handle_command;

    let dir = tempfile::tempdir().unwrap();
    let config = vortix::config::AppConfig::default();

    let exit = handle_command(
        &Commands::List {
            sort: None,
            reverse: false,
            protocol: None,
            names_only: false,
        },
        dir.path(),
        "test",
        &config,
        OutputMode::Quiet,
    );
    assert_eq!(exit, 0);
}

#[test]
fn cli_info_runs_without_error() {
    use vortix::cli::args::Commands;
    use vortix::cli::commands::handle_command;

    let dir = tempfile::tempdir().unwrap();
    let config = vortix::config::AppConfig::default();

    let exit = handle_command(
        &Commands::Info,
        dir.path(),
        "test",
        &config,
        OutputMode::Quiet,
    );
    assert_eq!(exit, 0);
}

#[test]
fn cli_status_disconnected() {
    use vortix::cli::args::Commands;
    use vortix::cli::commands::handle_command;

    let dir = tempfile::tempdir().unwrap();
    let config = vortix::config::AppConfig::default();

    let exit = handle_command(
        &Commands::Status {
            watch: false,
            interval: 2,
            brief: true,
        },
        dir.path(),
        "test",
        &config,
        OutputMode::Quiet,
    );
    assert_eq!(exit, 0);
}

#[test]
fn cli_killswitch_show_mode() {
    use vortix::cli::args::Commands;
    use vortix::cli::commands::handle_command;

    let dir = tempfile::tempdir().unwrap();
    let config = vortix::config::AppConfig::default();

    let exit = handle_command(
        &Commands::KillSwitch { mode: None },
        dir.path(),
        "test",
        &config,
        OutputMode::Quiet,
    );
    assert_eq!(exit, 0);
}

#[test]
fn cli_release_killswitch_accepts_canonical_command_and_compatibility_alias() {
    use clap::{CommandFactory, Parser};
    use vortix::cli::args::Args;
    use vortix::cli::args::Commands;

    for command in ["release-killswitch", "release-kill-switch"] {
        let args = Args::try_parse_from(["vortix", command])
            .unwrap_or_else(|error| panic!("emergency release command {command} parses: {error}"));
        assert!(matches!(args.command, Some(Commands::ReleaseKillSwitch)));
    }

    let help = Args::command().render_long_help().to_string();
    assert!(help.contains("release-killswitch"));
    assert!(
        !help.contains("release-kill-switch"),
        "the compatibility alias must not replace or accompany the canonical command in help"
    );
}

#[cfg(unix)]
#[test]
fn autoconnect_changes_need_root_and_write_nothing_without_it() {
    if vortix::platform::is_root() {
        return;
    }
    let before = vortix::platform::autoconnect::installed_profile();
    let config = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_vortix")) // xtask:allow-subprocess: black-box root gate
            .arg("--config-dir")
            .arg(config.path())
            .args(args)
            .output()
            .unwrap()
    };
    let output = run(&["autoconnect", "off"]);
    assert_eq!(
        output.status.code(),
        Some(ExitCode::PermissionDenied.code())
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!(
            "sudo vortix -C {} autoconnect off",
            config.path().canonicalize().unwrap().display()
        )),
        "{stderr}"
    );
    // A typo is reported as one before asking for root.
    for args in [["autoconnect", "nope"], ["up", "nope"]] {
        assert_eq!(run(&args).status.code(), Some(ExitCode::NotFound.code()));
    }
    assert_eq!(vortix::platform::autoconnect::installed_profile(), before);
}

/// The root hint dropped the arguments and `-C`: `down work` said to run
/// `sudo vortix down`, which disconnects every tunnel.
#[cfg(unix)]
#[test]
fn the_root_hint_repeats_the_whole_command() {
    if vortix::platform::is_root() {
        return;
    }
    let config = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_vortix")) // xtask:allow-subprocess: black-box root hint
        .arg("--config-dir")
        .arg(config.path())
        .args(["killswitch", "block-on-drop", "--json"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(&format!(
            "sudo vortix -C {} killswitch block-on-drop --json",
            config.path().canonicalize().unwrap().display()
        )),
        "{stdout}"
    );
}

/// The mode list offered `vortix killswitch vpn-only`, which needs root.
#[cfg(unix)]
#[test]
fn killswitch_offers_other_modes_with_sudo() {
    let config = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_vortix")) // xtask:allow-subprocess: black-box mode list
        .arg("--config-dir")
        .arg(config.path())
        .arg("killswitch")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(&format!(
            "sudo vortix -C {} killswitch vpn-only",
            config.path().canonicalize().unwrap().display()
        )),
        "{stdout}"
    );
}

/// `vortix info | head -1` crashed with "Vortix crashed unexpectedly".
#[cfg(unix)]
#[test]
fn a_closed_output_pipe_exits_quietly() {
    let config = tempfile::tempdir().unwrap();
    // The reader is gone before the child starts, so its first write fails.
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_vortix")) // xtask:allow-subprocess: black-box closed stdout
        .arg("--config-dir")
        .arg(config.path())
        .arg("info")
        .stdout(writer)
        .stderr(std::process::Stdio::piped())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.is_empty(), "{stderr}");
    assert_ne!(output.status.code(), Some(101));
}

#[cfg(unix)]
#[test]
fn emergency_release_reaches_root_gate_before_normal_startup() {
    if vortix::platform::is_root() {
        // Non-root CI exercises the proof that emergency dispatch precedes
        // normal startup. Root environments would proceed to real firewall
        // mutation, which this test must never attempt.
        return;
    }

    let config = tempfile::tempdir().unwrap();
    std::fs::write(config.path().join("config.toml"), b"not valid toml = [").unwrap();
    std::fs::write(config.path().join("settings.toml"), b"not valid toml = [").unwrap();
    std::fs::create_dir(config.path().join("profiles")).unwrap();
    std::fs::write(
        config.path().join("profiles/broken.conf"),
        b"not a valid managed profile",
    )
    .unwrap();

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_vortix")) // xtask:allow-subprocess: black-box emergency-release startup boundary
        .arg("--config-dir")
        .arg(config.path())
        .arg("release-killswitch")
        .output()
        .unwrap();

    assert_eq!(
        output.status.code(),
        Some(ExitCode::PermissionDenied.code())
    );
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("VPN operations require root privileges"));
    assert!(stderr.contains(&format!(
        "sudo vortix -C {} release-killswitch",
        config.path().canonicalize().unwrap().display()
    )));
    assert!(!stderr.contains("failed to load settings"));
    assert!(!stderr.contains("profile identity migration"));
    assert!(!stderr.contains("Fix the file it names"));
}

// ============================================================================
// Clap argument parsing
// ============================================================================

#[test]
fn clap_parses_no_args() {
    use clap::Parser;
    use vortix::cli::args::Args;

    let args = Args::try_parse_from(["vortix"]).unwrap();
    assert!(args.command.is_none());
    assert!(!args.json);
    assert!(!args.quiet);
}

#[test]
fn clap_parses_status_json() {
    use clap::Parser;
    use vortix::cli::args::Args;

    let args = Args::try_parse_from(["vortix", "--json", "status"]).unwrap();
    assert!(args.json);
    assert!(args.command.is_some());
}

#[test]
fn clap_parses_up_with_options() {
    use clap::Parser;
    use vortix::cli::args::{Args, Commands};

    let args = Args::try_parse_from(["vortix", "up", "work-vpn", "--timeout", "60"]).unwrap();
    if let Some(Commands::Up {
        profile, timeout, ..
    }) = args.command
    {
        assert_eq!(profile.as_deref(), Some("work-vpn"));
        assert_eq!(timeout, Some(60));
    } else {
        panic!("Expected Up command");
    }
}

#[test]
fn clap_parses_list_with_filters() {
    use clap::Parser;
    use vortix::cli::args::{Args, Commands};

    let args = Args::try_parse_from([
        "vortix",
        "list",
        "--sort",
        "last-used",
        "--protocol",
        "wireguard",
        "--names-only",
    ])
    .unwrap();
    if let Some(Commands::List {
        sort,
        protocol,
        names_only,
        ..
    }) = args.command
    {
        assert_eq!(sort.as_deref(), Some("last-used"));
        assert_eq!(protocol.as_deref(), Some("wireguard"));
        assert!(names_only);
    } else {
        panic!("Expected List command");
    }
}

/// `--sort bogus` sorted by name and `--protocol wg` listed nothing, silently.
#[test]
fn clap_rejects_unknown_list_values() {
    use clap::Parser;
    use vortix::cli::args::Args;
    for (flag, value) in [("--sort", "bogus"), ("--protocol", "wg")] {
        assert!(Args::try_parse_from(["vortix", "list", flag, value]).is_err());
    }
    assert!(Args::try_parse_from(["vortix", "list", "--protocol", "NetBird"]).is_ok());
}

#[test]
fn clap_parses_down_force() {
    use clap::Parser;
    use vortix::cli::args::{Args, Commands};

    let args = Args::try_parse_from(["vortix", "down", "--force"]).unwrap();
    if let Some(Commands::Down { force, .. }) = args.command {
        assert!(force);
    } else {
        panic!("Expected Down command");
    }
}

#[test]
fn clap_parses_delete_with_yes() {
    use clap::Parser;
    use vortix::cli::args::{Args, Commands};

    let args = Args::try_parse_from(["vortix", "delete", "old-vpn", "--yes"]).unwrap();
    if let Some(Commands::Delete { profile, yes }) = args.command {
        assert_eq!(profile, "old-vpn");
        assert!(yes);
    } else {
        panic!("Expected Delete command");
    }
}

#[test]
fn clap_parses_rename() {
    use clap::Parser;
    use vortix::cli::args::{Args, Commands};

    let args = Args::try_parse_from(["vortix", "rename", "old", "new"]).unwrap();
    if let Some(Commands::Rename { old, new }) = args.command {
        assert_eq!(old, "old");
        assert_eq!(new, "new");
    } else {
        panic!("Expected Rename command");
    }
}

#[test]
fn clap_parses_completions() {
    use clap::Parser;
    use vortix::cli::args::{Args, Commands};

    let args = Args::try_parse_from(["vortix", "completions", "bash"]).unwrap();
    assert!(matches!(args.command, Some(Commands::Completions { .. })));
}

#[test]
fn clap_visible_aliases_work() {
    use clap::Parser;
    use vortix::cli::args::{Args, Commands};

    // "connect" is an alias for "up"
    let args = Args::try_parse_from(["vortix", "connect", "test-vpn"]).unwrap();
    assert!(matches!(args.command, Some(Commands::Up { .. })));

    // "disconnect" is an alias for "down"
    let args = Args::try_parse_from(["vortix", "disconnect"]).unwrap();
    assert!(matches!(args.command, Some(Commands::Down { .. })));

    // "ls" is an alias for "list"
    let args = Args::try_parse_from(["vortix", "ls"]).unwrap();
    assert!(matches!(args.command, Some(Commands::List { .. })));

    // "rm" is an alias for "delete"
    let args = Args::try_parse_from(["vortix", "rm", "test"]).unwrap();
    assert!(matches!(args.command, Some(Commands::Delete { .. })));

    // "mv" is an alias for "rename"
    let args = Args::try_parse_from(["vortix", "mv", "old", "new"]).unwrap();
    assert!(matches!(args.command, Some(Commands::Rename { .. })));
}

#[test]
fn clap_global_flags_propagate() {
    use clap::Parser;
    use vortix::cli::args::Args;

    let args =
        Args::try_parse_from(["vortix", "--json", "--quiet", "--verbose", "status"]).unwrap();
    assert!(args.json);
    assert!(args.quiet);
    assert!(args.verbose);
}

// ============================================================================
// Multi-tunnel CLI grammar.
// ============================================================================

#[test]
fn clap_parses_down_with_profile_arg() {
    use clap::Parser;
    use vortix::cli::args::{Args, Commands};

    let args = Args::try_parse_from(["vortix", "down", "corp"]).unwrap();
    if let Some(Commands::Down {
        profile,
        all,
        force,
    }) = args.command
    {
        assert_eq!(profile.as_deref(), Some("corp"));
        assert!(!all);
        assert!(!force);
    } else {
        panic!("Expected Down command with profile");
    }
}

#[test]
fn clap_parses_down_all_flag() {
    use clap::Parser;
    use vortix::cli::args::{Args, Commands};

    let args = Args::try_parse_from(["vortix", "down", "--all"]).unwrap();
    if let Some(Commands::Down {
        profile,
        all,
        force,
    }) = args.command
    {
        assert!(profile.is_none());
        assert!(all);
        assert!(!force);
    } else {
        panic!("Expected Down command with --all");
    }
}

#[test]
fn clap_rejects_down_profile_with_all_flag() {
    use clap::Parser;
    use vortix::cli::args::Args;

    // `profile` is `conflicts_with = "all"`; clap must reject the combination.
    let result = Args::try_parse_from(["vortix", "down", "corp", "--all"]);
    assert!(
        result.is_err(),
        "down corp --all should be rejected by clap conflicts_with"
    );
    let err = result.unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("cannot be used with") || msg.contains("conflict"),
        "expected conflicts_with error, got: {msg}"
    );
}

#[test]
fn clap_parses_reconnect_with_profile_arg() {
    use clap::Parser;
    use vortix::cli::args::{Args, Commands};

    let args = Args::try_parse_from(["vortix", "reconnect", "personal"]).unwrap();
    if let Some(Commands::Reconnect { profile }) = args.command {
        assert_eq!(profile.as_deref(), Some("personal"));
    } else {
        panic!("Expected Reconnect command with profile");
    }
}

#[test]
fn clap_parses_reconnect_no_args() {
    use clap::Parser;
    use vortix::cli::args::{Args, Commands};

    let args = Args::try_parse_from(["vortix", "reconnect"]).unwrap();
    if let Some(Commands::Reconnect { profile }) = args.command {
        assert!(profile.is_none());
    } else {
        panic!("Expected Reconnect command");
    }
}

#[test]
fn clap_parses_up_yes_long_flag() {
    use clap::Parser;
    use vortix::cli::args::{Args, Commands};

    let args = Args::try_parse_from(["vortix", "up", "corp", "--yes"]).unwrap();
    if let Some(Commands::Up { profile, yes, .. }) = args.command {
        assert_eq!(profile.as_deref(), Some("corp"));
        assert!(yes);
    } else {
        panic!("Expected Up command with --yes");
    }
}

#[test]
fn clap_parses_up_yes_short_flag() {
    use clap::Parser;
    use vortix::cli::args::{Args, Commands};

    let args = Args::try_parse_from(["vortix", "up", "corp", "-y"]).unwrap();
    if let Some(Commands::Up { yes, .. }) = args.command {
        assert!(yes, "-y short flag should set yes=true");
    } else {
        panic!("Expected Up command");
    }
}

#[test]
fn clap_parses_up_yes_defaults_false() {
    use clap::Parser;
    use vortix::cli::args::{Args, Commands};

    let args = Args::try_parse_from(["vortix", "up", "corp"]).unwrap();
    if let Some(Commands::Up { yes, .. }) = args.command {
        assert!(!yes, "yes should default to false when --yes/-y absent");
    } else {
        panic!("Expected Up command");
    }
}

#[test]
fn shared_control_scenarios_preserve_cli_grammar_and_output_modes() {
    use clap::Parser;
    use control_scenarios::{OutputSurface, CONTROL_SCENARIOS};
    use vortix::cli::args::{Args, Commands};

    for scenario in CONTROL_SCENARIOS {
        let parsed = Args::try_parse_from(scenario.argv)
            .unwrap_or_else(|error| panic!("{} failed to parse: {error}", scenario.id));
        let command = match parsed.command.as_ref() {
            None => "tui",
            Some(Commands::Up { .. }) => "up",
            Some(Commands::Down { .. }) => "down",
            Some(Commands::Reconnect { .. }) => "reconnect",
            Some(Commands::Status { .. }) => "status",
            Some(Commands::List { .. }) => "list",
            Some(Commands::Import { .. }) => "import",
            Some(Commands::Show { .. }) => "show",
            Some(Commands::Delete { .. }) => "delete",
            Some(Commands::Rename { .. }) => "rename",
            Some(Commands::KillSwitch { .. }) => "killswitch",
            Some(Commands::ReleaseKillSwitch) => "release-killswitch",
            Some(Commands::Autoconnect { .. }) => "autoconnect",
            Some(Commands::Info) => "info",
            Some(Commands::Update) => "update",
            Some(Commands::Report) => "report",
            Some(Commands::Audit { .. }) => "audit",
            Some(Commands::SplitTunnel { .. }) => "split-tunnel",
            Some(Commands::Completions { .. }) => "completions",
        };
        assert_eq!(command, scenario.command, "{} command drift", scenario.id);

        let output = if parsed.command.is_none() {
            OutputSurface::Tui
        } else if parsed.quiet {
            OutputSurface::Quiet
        } else if parsed.json
            && matches!(parsed.command, Some(Commands::Status { watch: true, .. }))
        {
            OutputSurface::JsonWatch
        } else if parsed.json {
            OutputSurface::Json
        } else {
            OutputSurface::Human
        };
        assert_eq!(output, scenario.output, "{} output drift", scenario.id);
    }
}
#[cfg(unix)]
#[test]
#[allow(
    unsafe_code,
    reason = "the test must hold the same advisory lock as a running Vortix process"
)]
fn second_tui_reports_an_actionable_already_running_message() {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let config = tempfile::tempdir().unwrap();
    // The lock refusal must win before config parsing or startup mutation.
    std::fs::write(config.path().join("config.toml"), b"not valid toml = [").unwrap();
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(config.path().join("lifecycle.lock"))
        .unwrap();
    // SAFETY: `lock` owns a valid open descriptor for the duration of the
    // child process. `flock` neither aliases nor dereferences Rust memory.
    let result = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(result, 0);

    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_vortix")) // xtask:allow-subprocess: black-box second-instance UX contract
        .arg("--config-dir")
        .arg(config.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("second Vortix instance did not refuse the lock within 5 seconds");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut stdout)
        .unwrap();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_end(&mut stderr)
        .unwrap();

    assert_eq!(status.code(), Some(ExitCode::StateConflict.code()));
    assert!(
        stdout.is_empty(),
        "unexpected stdout: {}",
        String::from_utf8_lossy(&stdout)
    );
    let stderr = String::from_utf8_lossy(&stderr);
    assert_eq!(
        stderr.trim(),
        "Another Vortix process is managing VPN state. Close the running Vortix session or wait for its command to finish, then try again.",
        "unexpected stderr: {stderr}"
    );
    assert!(!stderr.contains("Resource temporarily unavailable"));
    assert!(!stderr.contains("Backtrace"));
    assert!(!stderr.contains("Location:"));
}

#[cfg(unix)]
#[test]
fn tui_without_administrator_access_fails_before_terminal_startup() {
    if vortix::platform::is_root() {
        // The production contract is exercised by non-root macOS and Linux CI
        // runners. A root-only test environment cannot reproduce this entry
        // condition without changing process credentials.
        return;
    }

    let config = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_vortix")) // xtask:allow-subprocess: black-box non-root TUI startup UX contract
        .arg("--config-dir")
        .arg(config.path())
        .env("VORTIX_SKIP_MIGRATION", "1")
        .output()
        .unwrap();

    assert_eq!(
        output.status.code(),
        Some(ExitCode::PermissionDenied.code())
    );
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        stderr.trim(),
        format!(
            "Vortix needs administrator access to manage VPN connections.\nTry again with: sudo vortix -C {}",
            config.path().canonicalize().unwrap().display()
        )
    );
    assert!(!stderr.contains("Standard-mode"));
    assert!(!stderr.contains("invalid invoking owner"));
    assert!(!stderr.contains("Backtrace"));
    assert!(!stderr.contains("Location:"));
}
