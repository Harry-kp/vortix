use clap::{CommandFactory, FromArgMatches};
use cli::args::Args;
use event::{Event, EventHandler};
use eyre::Result;
use vortix::app::App;
use vortix::{cli, config, constants, event, ui};

#[allow(clippy::too_many_lines)] // main() carries the whole bootstrap sequence
fn main() -> Result<()> {
    // Private lifecycle actor. Handle this before error hooks,
    // configuration migration, argument parsing, or any user-facing startup
    // work: the custodian has exactly one child and only status/stop IPC.
    if let Some(exit_code) = vortix::process::custodian::maybe_run_hidden_entrypoint() {
        std::process::exit(exit_code);
    }

    // Subprocess runner + tracing. Both live behind env-driven
    // toggles so production startup is silent; `RUST_LOG=vortix::process=info`
    // surfaces every subprocess invocation as a structured event.
    init_tracing();

    // Wrap Rust's default panic hook with terminal restoration and recovery
    // instructions. Drop glue on App will still run to release kill switch
    // rules and VPN processes, except on a closed output pipe: that exits
    // at once, so CLI output must come after the engine work has settled.
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // `vortix status | head`: the reader left, which is not a crash.
        // 141 is what a shell reports for a process ended by SIGPIPE.
        if info
            .payload()
            .downcast_ref::<String>()
            .is_some_and(|message| {
                message.starts_with("failed printing to std") && message.contains("Broken pipe")
            })
        {
            std::process::exit(141);
        }
        restore_terminal();
        eprintln!();
        eprintln!("Vortix crashed unexpectedly.");
        eprintln!("If your network is broken, run:  vortix release-killswitch");
        eprintln!();
        default_hook(info);
    }));

    // Parse arguments
    let matches = Args::command()
        .try_get_matches()
        .unwrap_or_else(|error| cli::output::exit_usage_error(&error));
    let args = Args::from_arg_matches(&matches)
        .unwrap_or_else(|error| cli::output::exit_usage_error(&error));
    let command_name = matches.subcommand_name().unwrap_or("vortix");
    let output_mode = if args.json {
        cli::output::OutputMode::Json
    } else if args.quiet {
        cli::output::OutputMode::Quiet
    } else {
        cli::output::OutputMode::Human
    };

    // Determine how config_dir was provided (for `info` command)
    let config_dir_source = if args.config_dir.is_some() {
        if std::env::var("VORTIX_CONFIG_DIR").is_ok() {
            // When both CLI and env are set, clap prefers CLI.
            // We can't distinguish perfectly, but env-only is the common case.
            // Check if the value matches the env var to decide.
            let env_val = std::env::var("VORTIX_CONFIG_DIR").unwrap_or_default();
            let cli_val = args
                .config_dir
                .as_ref()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            if cli_val == env_val {
                "from VORTIX_CONFIG_DIR"
            } else {
                "from --config-dir"
            }
        } else {
            "from --config-dir"
        }
    } else {
        "default"
    };

    // Resolve config directory (CLI flag > SUDO_USER > XDG > default)
    let explicit_override = args.config_dir.is_some();
    let mut config_dir = config::resolve_config_dir(args.config_dir.as_ref()).unwrap_or_else(|e| {
        cli::output::print_error_and_exit(
            output_mode,
            command_name,
            cli::output::CliError {
                code: "config_dir_invalid",
                message: e.to_string(),
                hint: None,
            },
            cli::output::ExitCode::GeneralError,
        )
    });

    // Emergency release must remain available when settings, journals,
    // profile migrations, or the normal control service cannot start. The
    // authoritative config directory is the only startup input it needs.
    if matches!(args.command, Some(cli::args::Commands::ReleaseKillSwitch)) {
        config::set_config_dir(config_dir.clone());
        std::process::exit(cli::commands::handle_release_killswitch(
            &config_dir,
            output_mode,
        ));
    }

    // Starting a program needs no profiles, settings or journal, and must not
    // stop to ask about a migration.
    if let Some(cli::args::Commands::SplitTunnel {
        detach,
        pid,
        off,
        program,
    }) = &args.command
    {
        config::set_config_dir(config_dir);
        std::process::exit(cli::split_tunnel::handle_split_tunnel(
            program,
            *detach,
            *pid,
            *off,
            output_mode,
        ));
    }

    // Migration check -- only when using default resolution (not explicit --config-dir)
    if !explicit_override {
        if let Some(old_dir) = config::check_migration(&config_dir) {
            config_dir = prompt_migration(&old_dir, &config_dir);
        }
    }

    // Store the resolved config dir globally so all utility functions use it
    config::set_config_dir(config_dir.clone());

    // A no-command invocation owns the canonical local control service. Take
    // its writer lock at the first safe point after resolving the authoritative
    // config directory, before migration, journals, or other shared-state work.
    let _tui_lifecycle_lock = if args.command.is_none() {
        Some(match vortix::config::acquire_lifecycle_lock() {
            Ok(lock) => lock,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                eprintln!(
                    "{}",
                    vortix::config::lifecycle_lock_user_message(&error, &config_dir)
                );
                std::process::exit(cli::output::ExitCode::StateConflict.code());
            }
            Err(error) => {
                // The neighbouring WouldBlock arm already prints and exits
                // cleanly; this one returned an eyre error, so a lock the
                // user simply could not open came with a source location and
                // backtrace hints attached.
                eprintln!(
                    "{}",
                    vortix::config::lifecycle_lock_user_message(&error, &config_dir)
                );
                let exit = if error.kind() == std::io::ErrorKind::PermissionDenied {
                    cli::output::ExitCode::PermissionDenied
                } else {
                    cli::output::ExitCode::GeneralError
                };
                std::process::exit(exit.code());
            }
        })
    } else {
        None
    };

    // The foreground TUI owns the privileged local control service in this
    // release. Refuse before profile migration or terminal setup so an
    // ordinary launch cannot flash a screen and then expose an internal
    // root-ownership error. The lifecycle-lock check deliberately wins when
    // another Vortix session is already active; read-only CLI commands remain
    // available without administrator access.
    if args.command.is_none() && !vortix::platform::is_root() {
        eprintln!("Vortix needs administrator access to manage VPN connections.");
        eprintln!("Try again with: {}", cli::output::rerun_with_sudo());
        std::process::exit(cli::output::ExitCode::PermissionDenied.code());
    }

    // `ratatui::init()` panics when there is no terminal to take over, and
    // that surfaced as "Vortix crashed unexpectedly" followed by a ratatui
    // source path — for the entirely ordinary case of no TTY: `ssh host
    // vortix`, a cron entry, a pipe. Refuse here, before any state is
    // touched, and point at the headless commands that do work. Both streams
    // matter: the dashboard draws to stdout and reads keys from stdin, so a
    // redirected stdin would leave it painted but unable to accept input.
    if args.command.is_none() {
        use std::io::IsTerminal as _;
        if !std::io::stdout().is_terminal() || !std::io::stdin().is_terminal() {
            eprintln!("The Vortix dashboard needs an interactive terminal.");
            eprintln!(
                "Run `vortix` directly in a terminal, or use the headless commands: vortix status, vortix list"
            );
            std::process::exit(cli::output::ExitCode::GeneralError.code());
        }
    }

    // Settings use the same authoritative directory as profiles and
    // config.toml. Resolve this only after clap/env/sudo-user selection so an
    // old default-path settings file can never silently override
    // `--config-dir` or `VORTIX_CONFIG_DIR`.
    // An invalid file stops startup below, in `load_effective_config`, with its path.
    let settings =
        vortix::config::Settings::load(&config_dir, vortix::config::EngineSettings::default())
            .unwrap_or_default();

    // Journal — open the per-session JSONL writer using the runner's own
    // tokio runtime after the authoritative settings path is known.
    if let Some(handle) = vortix::process::runtime_handle() {
        let _guard = handle.enter();
        match vortix::journal::Journal::open(vortix::journal::JournalConfig {
            disk: settings.journal.disk,
            retention_days: settings.journal.retention_days,
            retention_count: settings.journal.retention_count,
            // The default resolves the XDG data dir from $HOME, which is
            // /root under sudo, so session journals landed outside the
            // user's home where they could neither find nor prune them.
            // Keep them beside the logs, in the sudo-aware config dir.
            journal_dir: Some(config_dir.join("sessions")),
            ..Default::default()
        }) {
            Ok(journal) => {
                vortix::journal::set_global_journal(journal);
            }
            Err(e) if !args.quiet => {
                eprintln!(
                    "warning: no session journal this run: {}: {e}",
                    config_dir.join("sessions").display()
                );
            }
            Err(_) => {}
        }
    }

    // Plaintext credentials files older versions left in the auth dir.
    vortix::openvpn::scrub_stale_scrv1_auth_files();
    vortix::config::remove_retired_files(&config_dir);

    // Hold a process-lifetime scratch lease before sweeping. Concurrent CLI
    // and TUI processes intentionally have different journal session IDs;
    // only an acquirable lease proves that another session crashed.
    let temp_session_id = vortix::wireguard::tunnel::temp_session_id();
    let _temp_session_lease = match vortix::wireguard::tunnel::acquire_temp_session_lease(
        &config_dir,
        &temp_session_id,
    ) {
        Ok(lease) => {
            vortix::wireguard::tunnel::sweep_orphan_temp_configs(&config_dir, &temp_session_id);
            Some(lease)
        }
        Err(error) => {
            eprintln!("warning: failed to lease temporary tunnel state ({error})");
            None
        }
    };

    // backfill profile sidecars for `.conf` / `.ovpn` files
    // imported before the sidecar scheme existed. Idempotent — no-ops once
    // every profile has a `.meta.toml`. The first canonical migration records
    // config-less sidecars left by legacy delete paths in its durable inventory,
    // archives those exact bytes, then marks the phase complete. Interrupted
    // archival resumes from that record. Identity ambiguity is still fatal
    // before any lifecycle path starts.
    //
    // VORTIX_SKIP_MIGRATION=<anything> bypasses the startup backfill for
    // users who need to disable it (see docs/MIGRATION.md).
    let profiles_dir = config_dir.join(constants::PROFILES_DIR_NAME);
    // A profile directory that disagrees with the inventory must not be acted
    // on: a profile's stable id is what binds it to its saved credentials, and
    // re-deriving one from a name could hand a profile someone else's secret.
    // That is a reason to refuse profile work, not a reason to strand a live
    // tunnel. Disconnecting everything, reading status and releasing the kill
    // switch resolve no profile identity, so they stay reachable -- otherwise a
    // stray file leaves a connected user unable to close their own tunnel.
    let identity_free_command = matches!(
        args.command,
        Some(
            cli::args::Commands::Status { .. }
                | cli::args::Commands::ReleaseKillSwitch
                | cli::args::Commands::Down { profile: None, .. }
                | cli::args::Commands::Autoconnect { profile: None }
        )
    ) || matches!(
        &args.command,
        Some(cli::args::Commands::Autoconnect { profile: Some(target) }) if target == "off"
    );
    if std::env::var_os("VORTIX_SKIP_MIGRATION").is_some() {
        eprintln!("VORTIX_SKIP_MIGRATION set — skipping startup sidecar backfill.");
    } else {
        match vortix::config::migrate_legacy_profiles(&profiles_dir) {
            Ok(stats) => {
                if stats.created > 0 {
                    eprintln!(
                        "Migrated {} profile(s) to the new sidecar scheme.",
                        stats.created
                    );
                }
                if stats.archived_legacy_sidecars > 0 {
                    eprintln!(
                        "Archived {} stale legacy profile metadata file(s) under profiles/.vortix-legacy-sidecars-v1.",
                        stats.archived_legacy_sidecars
                    );
                }
                if stats.failed > 0 {
                    eprintln!(
                        "Warning: {} profile(s) failed to migrate; existing files untouched. Repair the profile files and restart vortix to retry.",
                        stats.failed
                    );
                }
            }
            Err(e) => {
                // Returning an eyre error here printed a source location and
                // backtrace hints at the user, and gave one blanket
                // "restore the inventory" instruction for every cause. A
                // permission failure is a different problem with a different
                // fix, and `--json` callers got an empty stdout instead of an
                // envelope.
                let mode = if args.json {
                    cli::output::OutputMode::Json
                } else if args.quiet {
                    cli::output::OutputMode::Quiet
                } else {
                    cli::output::OutputMode::Human
                };
                let (err, exit) = if e.kind() == std::io::ErrorKind::PermissionDenied {
                    (
                        cli::output::CliError {
                            code: "profiles_not_readable",
                            message: format!(
                                "Vortix cannot use its own profile directory {}: {e}",
                                profiles_dir.display()
                            ),
                            hint: Some(format!(
                                "Every file there must be yours and private. Run: sudo chown -R $(id -u):$(id -g) {dir} && chmod -R go-rwx {dir}",
                                dir = profiles_dir.display()
                            )),
                        },
                        cli::output::ExitCode::PermissionDenied,
                    )
                } else if let Some(sidecar) =
                    vortix::config::migration::unexplained_sidecar_cause(&e)
                {
                    // The blanket "restore the inventory" text told the user
                    // neither which file was the problem nor how to clear it,
                    // and this refusal stops every command — including
                    // read-only ones — so it has to be answerable.
                    let stray = profiles_dir.join(&sidecar.file_name);
                    (
                        cli::output::CliError {
                            code: "profile_directory_has_unknown_file",
                            message: format!(
                                "Vortix found a profile metadata file it has no record of: {}",
                                stray.display()
                            ),
                            hint: Some(format!(
                                "Vortix tracks the profiles it manages in an inventory and will not touch the directory while a file there is missing from it, so no command can run until this is resolved. It is usually left over from an interrupted import or an older version. If you did not put it there, move it out and Vortix will start: mv {} {}",
                                stray.display(),
                                std::env::temp_dir().display()
                            )),
                        },
                        cli::output::ExitCode::GeneralError,
                    )
                } else {
                    (
                        cli::output::CliError {
                            code: "profile_migration_refused",
                            message: format!("Vortix could not prepare the profile directory: {e}"),
                            hint: Some(format!(
                                "Vortix records the profiles it manages in {inventory}, and refuses to act on the directory while the files there disagree with it, because a profile's identity is what binds it to its saved credentials. This usually means a profile file was removed or replaced outside Vortix. Put the missing file back if you have it; otherwise delete {inventory} and Vortix will rebuild it from the files that remain. `vortix down` and `vortix status` keep working meanwhile, so a connected tunnel can still be closed.",
                                inventory = profiles_dir.join(".vortix-profile-inventory-v1.toml").display()
                            )),
                        },
                        cli::output::ExitCode::GeneralError,
                    )
                };
                if identity_free_command {
                    eprintln!("warning: {}", err.message);
                    if let Some(hint) = &err.hint {
                        eprintln!("  hint: {hint}");
                    }
                } else {
                    cli::output::print_error_and_exit(mode, "startup", err, exit);
                }
            }
        }
    }

    // orphan-daemon scan. If a previous vortix crashed
    // while a tunnel was up, the user's `wg-quick` / `openvpn` /
    // `wireguard-go` daemon is probably still running. Warn so they
    // know to clean up. Canonical recovery later decides whether exact
    // persisted ownership can be resumed; this scan is advisory only.
    //
    // OpenVPN PID files and live WireGuard processes backed by a managed
    // receipt belong to tracked sessions. A one-shot `up` deliberately leaves
    // those tunnels running, so process reparenting or CLI exit alone is not
    // evidence that they are orphans.
    // Ownership receipts are root-owned, and resolving a WireGuard
    // interface to its PID needs privilege too. An unprivileged process
    // therefore cannot tell a tracked tunnel from an abandoned one, and
    // reported every live managed tunnel as a possible orphan. Absence of
    // evidence is not evidence of an orphan, so only scan where the
    // evidence is readable.
    let mut tracked_pids = vortix::openvpn::tracked_openvpn_pids();
    tracked_pids.extend(vortix::wireguard::receipt::tracked_wireguard_pids(
        &config_dir,
    ));
    let vortix_paths = std::iter::once(config_dir.as_path())
        .chain(vortix::platform::wireguard_staging_dir())
        .collect::<Vec<_>>();
    let orphans = vortix::process::filter_untracked(
        vortix::process::scan_orphans(&vortix_paths),
        &tracked_pids,
    );
    if !orphans.is_empty() && vortix::platform::is_root() {
        eprintln!(
            "Warning: detected {} possible orphan VPN process(es) from a previous session:",
            orphans.len()
        );
        for o in &orphans {
            eprintln!("  - pid {} ({})", o.pid, o.command);
        }
        eprintln!(
            "  A crashed or earlier Vortix left them running, and this one cannot manage them. Stop each once with `sudo kill <pid>`."
        );
    }

    // Load config.toml (or use defaults)
    let app_config = match config::load_effective_config(&config_dir) {
        Ok(cfg) => cfg,
        Err(e) => cli::output::print_error_and_exit(
            output_mode,
            command_name,
            cli::output::CliError {
                code: "config_invalid",
                message: e,
                hint: Some("Fix the setting it names, or remove it to use the default.".into()),
            },
            cli::output::ExitCode::GeneralError,
        ),
    };

    let history = vortix::whats_new::status(&config_dir, constants::APP_VERSION);
    if let (vortix::whats_new::Status::Downgraded { from }, false) = (&history, args.quiet) {
        eprintln!(
            "warning: Vortix {from} last ran with {}; this is the older {}. If something fails, install {from} again.",
            config_dir.display(),
            constants::APP_VERSION
        );
    }

    // Handle CLI commands (import, update, info, status, up, down, etc.)
    if let Some(command) = &args.command {
        if let vortix::whats_new::Status::Upgraded { from } = &history {
            let releases = vortix::whats_new::releases_since(from, constants::APP_VERSION);
            if !args.quiet {
                eprintln!("{}\n", vortix::whats_new::plain_text(from, &releases));
            }
            // The steps need root; a plain `vortix list` must not mark them seen.
            if !args.quiet
                && (vortix::platform::is_root() || vortix::whats_new::steps(&releases).is_empty())
            {
                let _ = vortix::whats_new::record(&config_dir, constants::APP_VERSION);
            }
        } else if history == vortix::whats_new::Status::Current {
            let _ = vortix::whats_new::record(&config_dir, constants::APP_VERSION);
        }
        let exit_code = cli::commands::handle_command(
            command,
            &config_dir,
            config_dir_source,
            &app_config,
            output_mode,
        );
        std::process::exit(exit_code);
    }

    // Run the TUI application
    let terminal = init_terminal()?;
    // An upgrade is recorded when its notes are closed, so a quit or a crash
    // before then shows them again.
    if history == vortix::whats_new::Status::Current {
        let _ = vortix::whats_new::record(&config_dir, constants::APP_VERSION);
    }
    let result = run_tui(terminal, app_config, config_dir, history);
    restore_terminal();

    result
}

/// Prompts the user to migrate data from an old config directory.
///
/// Returns the config directory to use for this session.
fn prompt_migration(old_dir: &std::path::Path, new_dir: &std::path::Path) -> std::path::PathBuf {
    use std::io::Write;

    eprintln!();
    eprintln!("  Old data found at: {}", old_dir.display());
    eprintln!("  New config dir:    {}", new_dir.display());
    eprintln!();
    eprintln!("  Vortix now stores config under your home directory instead of");
    eprintln!("  /root, so profiles are accessible without sudo.");
    eprintln!();
    eprintln!("  [Y] Move your existing profiles and settings to the new location.");
    eprintln!("      Files are copied first, then deleted from the old path.");
    eprintln!();
    eprintln!(
        "  [n] Start fresh. Your old data stays at {} but",
        old_dir.display()
    );
    eprintln!("      won't be used. You can import profiles again or copy manually.");
    eprintln!();
    eprint!("  Move data? [Y/n] ");
    // Flush stderr so the prompt appears before we block on stdin
    let _ = std::io::stderr().flush();

    let mut input = String::new();
    if std::io::stdin().read_line(&mut input).is_err() {
        eprintln!("  Could not read input. Starting fresh.\n");
        return new_dir.to_path_buf();
    }
    let input = input.trim().to_lowercase();

    if input.is_empty() || input == "y" || input == "yes" {
        eprintln!();
        match config::migrate_data(old_dir, new_dir) {
            Ok(()) => {
                // Verify profiles were actually migrated
                let profiles_exist = new_dir.join(vortix::constants::PROFILES_DIR_NAME).is_dir()
                    && std::fs::read_dir(new_dir.join(vortix::constants::PROFILES_DIR_NAME))
                        .map(|mut d| d.next().is_some())
                        .unwrap_or(false);
                if profiles_exist {
                    eprintln!("  Done! Data moved to {}\n", new_dir.display());
                } else {
                    eprintln!(
                        "  Warning: Move completed but no profiles found at {}",
                        new_dir.join(vortix::constants::PROFILES_DIR_NAME).display()
                    );
                    eprintln!(
                        "  Check if your profiles are still at {}\n",
                        old_dir.display()
                    );
                }
                new_dir.to_path_buf()
            }
            Err(e) => {
                eprintln!("  Move failed: {e}");
                eprintln!("  Your original data is untouched at {}", old_dir.display());
                eprintln!("  Starting fresh at {}\n", new_dir.display());
                new_dir.to_path_buf()
            }
        }
    } else {
        eprintln!();
        eprintln!("  Starting fresh at {}", new_dir.display());
        eprintln!("  Old data is still at {}.", old_dir.display());
        eprintln!("  This prompt will appear until you migrate or the old data is removed.");
        eprintln!("  To silence it: --config-dir {}\n", old_dir.display());
        new_dir.to_path_buf()
    }
}

/// Runs the main TUI event loop.
fn run_tui(
    mut terminal: ratatui::DefaultTerminal,
    config: config::AppConfig,
    config_dir: std::path::PathBuf,
    history: vortix::whats_new::Status,
) -> Result<()> {
    terminal.draw(|frame| {
        use ratatui::layout::Alignment;
        use ratatui::style::{Modifier, Style};
        use ratatui::text::{Line, Span};
        use ratatui::widgets::{Block, Borders, Paragraph};

        let theme = config.theme.render_palette();
        let content = vec![
            Line::from(Span::styled(
                format!("{} v{}", constants::APP_NAME, constants::APP_VERSION),
                Style::default()
                    .fg(theme.accent_primary)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(""),
            Line::from(Span::styled(
                "Starting…",
                Style::default().fg(theme.text_secondary),
            )),
        ];
        frame.render_widget(
            Paragraph::new(content)
                .alignment(Alignment::Center)
                .block(Block::default().borders(Borders::ALL).title(" Vortix ")),
            frame.area(),
        );
    })?;
    let tick_rate = config.tick_rate;
    let mut app = App::new(config, config_dir);
    app.show_version_history(history);
    let control_config = app.runtime.config.clone();
    let control_dir = app.runtime.config_dir.clone();
    let control_profiles = app.runtime.profiles.clone();
    let (control_tx, control_rx) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("vortix-control-startup".into())
        .spawn(move || {
            let result =
                vortix::control::Control::start(&control_config, &control_dir, control_profiles);
            let _ = control_tx.send(result);
        })
        .map_err(|error| eyre::eyre!("cannot start control bootstrap: {error}"))?;
    let mut control_rx = Some(control_rx);
    let events = EventHandler::new(tick_rate);
    let size = terminal.size()?;
    app.on_resize(size.width, size.height);

    // Initial draw
    app.process_external();
    terminal.draw(|frame| ui::render(frame, &mut app))?;

    while !app.should_quit {
        if app.has_active_animation() {
            while let Some(event) = events.try_next()? {
                dispatch_event(&mut app, event);
            }
            app.advance_animation();
        } else {
            // Block until at least one event lands (avoids busy-loop), then
            // drain every event that has already queued up while the
            // previous render frame was running. A fast trackpad or scroll
            // wheel can emit 30+ events per second; without this drain,
            // each event would trigger a full render even though only the
            // final scroll position matters. Coalescing them into one
            // render frame is the difference between smooth-scrolling and
            // the TUI feeling wedged for tens of seconds while it grinds
            // through a backlog the user already left behind.
            if let Some(event) = events.next_within(std::time::Duration::from_secs(1))? {
                dispatch_event(&mut app, event);
            }
            while let Some(event) = events.try_next()? {
                dispatch_event(&mut app, event);
            }
        }

        if let Some(receiver) = control_rx.as_ref() {
            match receiver.try_recv() {
                Ok(Ok(control)) => {
                    control.on_change(events.waker());
                    app.attach_control(control);
                    control_rx = None;
                }
                Ok(Err(error)) => {
                    return Err(eyre::eyre!("cannot start TUI control service: {error}"));
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    return Err(eyre::eyre!("TUI control service stopped during startup"));
                }
            }
        }
        if vortix::process::termination_requested() {
            app.handle_message(vortix::message::Message::Quit);
        }
        app.process_external();
        let frame = terminal.draw(|frame| ui::render(frame, &mut app))?;
        app.open_clicked_link(frame.buffer);
        if let Some(text) = ui::take_selected_text(&mut app, frame.buffer) {
            app.copy_text(&text, format!("Copied {} characters", text.chars().count()));
        }

        if app.has_active_animation() {
            std::thread::sleep(std::time::Duration::from_millis(
                constants::FLIP_ANIMATION_FRAME_MS,
            ));
        }
    }

    Ok(())
}

/// Dispatch a single event into the App. Extracted from the main loop
/// so the loop body can call it once for the blocking-`next()` event
/// and N more times for each event that's queued up behind it (the
/// burst-coalescing path that turns rapid scroll-wheel events into a
/// single render frame).
///
/// The `event` is taken by value because the caller is done with it
/// after dispatch; clippy's `needless_pass_by_value` lint flags the
/// non-consuming `match` but moving the variant payloads into the
/// handlers is the right shape here.
#[allow(clippy::needless_pass_by_value)]
fn dispatch_event(app: &mut App, event: Event) {
    match event {
        Event::Key(key_event) => app.handle_key(key_event),
        Event::Mouse(mouse_event) => app.handle_mouse(mouse_event),
        Event::Tick => app.on_tick(),
        Event::Refresh => {}
        Event::Resize(w, h) => app.on_resize(w, h),
    }
}

/// Initialise tracing-subscriber with a `RUST_LOG` target filter.
///
/// Silent by default; `RUST_LOG=vortix::process=info` enables the structured
/// subprocess events emitted by `RealRunner`. The TUI uses stderr for log
/// output since stdout drives the alternate-screen terminal.
fn init_tracing() {
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;

    let filter = log_filter(std::env::var("RUST_LOG").ok().as_deref());
    // Best-effort init: ignore the error from double-init in tests.
    let _ = tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_target(true)
                .compact(),
        )
        .with(filter)
        .try_init();
}

/// Build the `RUST_LOG` target filter, enabling nothing when it says nothing.
///
/// Empty segments are dropped first. `Targets` parses an empty directive as a
/// global ERROR level, so `RUST_LOG=` or a trailing comma would otherwise paint
/// error lines over the alternate screen — the opposite of "silent by default".
fn log_filter(directives: Option<&str>) -> tracing_subscriber::filter::Targets {
    use tracing_subscriber::filter::Targets;

    let cleaned = directives
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>()
        .join(",");
    if cleaned.is_empty() {
        return Targets::new();
    }
    cleaned.parse().unwrap_or_else(|_| Targets::new())
}

fn init_terminal() -> Result<ratatui::DefaultTerminal> {
    vortix::ui::theme::configure_for_terminal();
    let mut terminal = ratatui::init();
    crossterm::execute!(std::io::stdout(), crossterm::event::EnableMouseCapture)?;
    terminal.clear()?;
    Ok(terminal)
}

fn restore_terminal() {
    let _ = crossterm::execute!(std::io::stdout(), crossterm::event::DisableMouseCapture);
    ratatui::restore();
}

#[cfg(test)]
mod tests {
    use super::log_filter;
    use tracing::Level;

    #[test]
    fn a_silent_rust_log_stays_silent() {
        for value in [
            None,
            Some(""),
            Some(","),
            Some("   "),
            Some(",,"),
            Some("  ,  "),
        ] {
            let filter = log_filter(value);
            assert!(
                !filter.would_enable("vortix::process", &Level::ERROR),
                "RUST_LOG={value:?} must not enable anything, not even ERROR"
            );
            assert_eq!(filter.default_level(), None, "RUST_LOG={value:?}");
        }
    }

    #[test]
    fn a_trailing_comma_does_not_widen_the_filter() {
        let filter = log_filter(Some("vortix::process=info,"));
        assert!(filter.would_enable("vortix::process", &Level::INFO));
        assert!(!filter.would_enable("some::other::crate", &Level::ERROR));
    }

    #[test]
    fn target_and_level_directives_still_apply() {
        let filter = log_filter(Some("vortix=warn,mio=trace"));
        assert!(filter.would_enable("vortix::config", &Level::WARN));
        assert!(!filter.would_enable("vortix::config", &Level::INFO));
        assert!(filter.would_enable("mio::poll", &Level::TRACE));
        assert!(!filter.would_enable("unrelated", &Level::ERROR));
    }

    #[test]
    fn a_bare_level_applies_to_every_target() {
        let filter = log_filter(Some("info"));
        assert!(filter.would_enable("anything::at::all", &Level::INFO));
        assert!(!filter.would_enable("anything::at::all", &Level::DEBUG));
    }

    #[test]
    fn an_unparseable_rust_log_enables_nothing() {
        let filter = log_filter(Some("not a valid filter!!!"));
        assert!(!filter.would_enable("vortix", &Level::ERROR));
    }
}
