//! Command-line argument definitions.
//!
//! Vortix CLI is designed after tailscale, gh, and rg:
//! - No subcommand → launch TUI dashboard
//! - Each subcommand is a headless CLI operation
//! - `-h` for concise help, `--help` for detailed help with examples
//! - `--json` on every command for machine-readable output

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueHint};

/// VPN terminal UI (TUI) for `WireGuard` and `OpenVPN` with multi-tunnel control, real-time telemetry, and a kill switch.
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None, after_long_help = EXIT_CODES)]
pub struct Args {
    /// Override config directory
    #[arg(
        short = 'C',
        long,
        value_name = "DIR",
        env = "VORTIX_CONFIG_DIR",
        global = true,
        value_hint = ValueHint::DirPath,
    )]
    pub config_dir: Option<PathBuf>,

    /// Machine-readable JSON output
    #[arg(short = 'j', long, global = true)]
    pub json: bool,

    /// Suppress all output except errors (exit code only)
    #[arg(short = 'q', long, global = true)]
    pub quiet: bool,

    /// Verbose output (show debug details)
    #[arg(short = 'v', long, global = true)]
    pub verbose: bool,

    /// Subcommand to execute (omit for TUI)
    #[command(subcommand)]
    pub command: Option<Commands>,
}

const EXIT_CODES: &str = "\
EXIT CODES:
    0  Success
    1  General error
    2  Needs root (sudo), or a mistyped command line
    3  Not found (profile doesn't exist)
    4  State conflict (a conflicting tunnel, another Vortix running, a tunnel Vortix
       did not start, NetBird already in use, a taken name, a connected profile)
    5  Missing dependency (wg-quick, openvpn, netbird, resolvconf/systemd-resolved)
    6  Timeout
    141 The output pipe closed early (for example, piped into head)";

const IMPORT_HELP: &str = "\
Import VPN profile(s) from a file, directory, or URL

Takes a WireGuard .conf, an OpenVPN .ovpn or .conf, a NetBird .netbird, a
directory (every profile in it) or an http(s) URL. A profile is named after
its file.

NetBird: `netbird` joins the network of the NetBird app on this computer
(else NetBird's cloud), `netbird <server URL>` a company's own server; each
signs in on first connect. /var/lib/netbird moves the NetBird app's network,
device and login to Vortix.

EXAMPLES:
    vortix import ./work.conf             Import a WireGuard profile
    vortix import ./configs/              Bulk import from directory
    vortix import https://example.com/vpn.conf
    sudo vortix import netbird            Join NetBird (or netbird <server URL>)
    sudo vortix import /var/lib/netbird   Move from the NetBird app";

/// Available CLI commands.
#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Connect to a VPN profile
    ///
    /// Connects to the specified profile, or reconnects to the last used
    /// profile if no name is given. Blocks until the connection is
    /// established or times out.
    ///
    /// A profile that conflicts with a running tunnel (both want all
    /// traffic, or both route the same networks) exits with code 4.
    /// --yes switches: the new tunnel replaces the conflicting one.
    ///
    /// EXAMPLES:
    ///     sudo vortix up work-vpn               Connect to 'work-vpn'
    ///     sudo vortix up work-vpn --json        Connect and get JSON result
    ///     sudo vortix up work-vpn --timeout 60  Connect with 60s timeout
    ///     sudo vortix up vpn-b --yes            Replace a conflicting tunnel
    ///     sudo vortix up                        Reconnect to last used profile
    #[command(visible_alias = "connect")]
    #[command(verbatim_doc_comment)]
    Up {
        /// Profile name to connect to (omit to reconnect to last used)
        #[arg(value_hint = ValueHint::Other)]
        profile: Option<String>,

        /// Overall connection timeout in seconds (default: the protocol's
        /// connect timeout plus a few seconds to clean up a failed attempt)
        #[arg(long, value_name = "SECS", value_parser = clap::value_parser!(u64).range(1..=86_400))]
        timeout: Option<u64>,

        /// Switch to this tunnel even if it conflicts with a running one
        /// (both take all traffic, or their routes overlap); it replaces
        /// that tunnel. Without this flag a conflicting connect exits
        /// with code 4, so scripts can branch.
        #[arg(short, long)]
        yes: bool,
    },

    /// Disconnect from VPN
    ///
    /// Without arguments, disconnects every active tunnel. With a
    /// profile name, disconnects that profile only. --all spells out
    /// the no-argument form for scripts. If already disconnected, exits
    /// successfully. A process still running 5 s after the graceful
    /// stop is killed.
    ///
    /// EXAMPLES:
    ///     sudo vortix down              Disconnect every active tunnel
    ///     sudo vortix down corp         Disconnect only the 'corp' profile
    ///     sudo vortix down --all        Explicit "all" (script clarity)
    ///     sudo vortix down --json       Disconnect with JSON result
    #[command(visible_alias = "disconnect")]
    #[command(verbatim_doc_comment)]
    Down {
        /// Profile to disconnect. Omit (or use --all) to disconnect every
        /// active tunnel.
        #[arg(value_hint = ValueHint::Other, conflicts_with = "all")]
        profile: Option<String>,

        /// Disconnect every active tunnel. Equivalent to omitting the
        /// profile argument; the flag exists for script clarity.
        #[arg(long)]
        all: bool,

        /// Accepted for older scripts; every disconnect already kills a
        /// process that ignores the graceful stop.
        #[arg(short, long, hide = true)]
        force: bool,
    },

    /// Reconnect VPN tunnel(s)
    ///
    /// Without arguments, disconnects and reconnects every connected
    /// tunnel, or the last-used profile when none is connected. With a
    /// profile name, cycles that profile only.
    ///
    /// EXAMPLES:
    ///     sudo vortix reconnect            Cycle every active tunnel
    ///     sudo vortix reconnect personal   Cycle only 'personal'
    ///     sudo vortix reconnect --json     Reconnect with JSON result
    #[command(verbatim_doc_comment)]
    Reconnect {
        /// Profile to cycle. Omit to cycle every connected tunnel.
        #[arg(value_hint = ValueHint::Other)]
        profile: Option<String>,
    },

    /// Show connection state and network telemetry
    ///
    /// Displays the current VPN connection status, network statistics, and
    /// security posture. Use --watch for continuous monitoring.
    ///
    /// JSON OUTPUT:
    ///     data.connections  every tunnel, whatever its state
    ///     data.primary      profile internet traffic goes through, or null
    ///     data.connection   the primary (or else the first tunnel) while
    ///                       it is connected; null otherwise
    ///
    /// EXAMPLES:
    ///     vortix status                          Human-readable status
    ///     vortix status --json                   Status as JSON
    ///     vortix status --brief                  One-line summary
    ///     vortix status --watch                  Live updates every 2s
    ///     vortix status --watch --json           NDJSON stream for monitoring
    #[command(verbatim_doc_comment)]
    Status {
        /// Continuously update (streams NDJSON in --json mode)
        #[arg(short, long)]
        watch: bool,

        /// Watch interval in seconds
        #[arg(long, default_value = "2", value_name = "SECS", value_parser = clap::value_parser!(u64).range(1..=86_400))]
        interval: u64,

        /// One-line status summary
        #[arg(short, long)]
        brief: bool,
    },

    /// List imported VPN profiles
    ///
    /// Shows all imported profiles with their protocol and last-used timestamp.
    ///
    /// EXAMPLES:
    ///     vortix list                           Table with all profiles
    ///     vortix list --json                    JSON with the profiles under data
    ///     vortix list --sort last-used          Most recently used first
    ///     vortix list --protocol wireguard      Only profiles of one protocol
    ///     vortix list --names-only              Profile names for scripting
    ///     vortix list --json | jq '.data[].name' Extract names via jq
    #[command(visible_alias = "ls")]
    #[command(verbatim_doc_comment)]
    List {
        /// Sort order [default: name]
        #[arg(short, long, value_name = "FIELD", value_parser = ["name", "protocol", "last-used"])]
        sort: Option<String>,

        /// Reverse sort order
        #[arg(short, long)]
        reverse: bool,

        /// Only profiles of this protocol
        #[arg(
            short,
            long,
            value_name = "PROTO",
            ignore_case = true,
            value_parser = ["wireguard", "openvpn", "netbird"]
        )]
        protocol: Option<String>,

        /// Print profile names only (one per line)
        #[arg(short = '1', long)]
        names_only: bool,
    },

    /// Import VPN profile(s) from a file, directory, or URL
    #[command(long_about = IMPORT_HELP)]
    Import {
        /// A .conf, .ovpn or .netbird file, a directory, an http(s) URL, or netbird
        #[arg(value_hint = ValueHint::AnyPath, required = true, num_args = 1..)]
        file: Vec<String>,
    },

    /// Display the configuration of a VPN profile
    ///
    /// Shows the profile's name, protocol, location and file; --raw prints the file.
    ///
    /// EXAMPLES:
    ///     vortix show work-vpn                  Name, protocol, location and file
    ///     vortix show work-vpn --raw            The profile file, secrets included
    ///     vortix show work-vpn --json           The same as JSON
    #[command(verbatim_doc_comment)]
    Show {
        /// Profile name
        #[arg(value_hint = ValueHint::Other)]
        profile: String,

        /// Show raw config file contents
        #[arg(long)]
        raw: bool,
    },

    /// Delete a VPN profile
    ///
    /// Removes the profile and its config file from disk. Cannot delete an
    /// active profile — disconnect first.
    ///
    /// EXAMPLES:
    ///     vortix delete old-vpn                 Delete with confirmation
    ///     vortix delete old-vpn --yes           Delete without prompting
    ///     vortix delete old-vpn --yes --json    JSON result (--json and -q need --yes)
    #[command(visible_alias = "rm")]
    #[command(verbatim_doc_comment)]
    Delete {
        /// Profile name to delete
        #[arg(value_hint = ValueHint::Other)]
        profile: String,

        /// Skip confirmation prompt
        #[arg(short, long)]
        yes: bool,
    },

    /// Rename a VPN profile
    ///
    /// EXAMPLES:
    ///     vortix rename old-vpn new-vpn
    #[command(visible_alias = "mv")]
    #[command(verbatim_doc_comment)]
    Rename {
        /// Current profile name
        old: String,
        /// New profile name
        new: String,
    },

    /// Get or set the kill switch mode
    ///
    /// Without a mode argument, shows the current mode and state.
    ///
    /// Modes (same labels shown in the TUI and JSON envelope):
    ///   off            — disabled; no firewall rules.
    ///   block-on-drop  — armed while a VPN is up; engages default-DROP
    ///                    egress when the VPN drops unexpectedly and
    ///                    while it reconnects.
    ///                    Allows non-VPN traffic while disconnected.
    ///   vpn-only       — firewall stays engaged whether VPN is up or
    ///                    down. Default-DROP egress + ACCEPT rules for
    ///                    active tunnels' interfaces + their server IPs.
    ///                    The gap between a drop and reconnect can
    ///                    never leak.
    ///
    /// EXAMPLES:
    ///     vortix killswitch                            Show current mode
    ///     sudo vortix killswitch off                   Disable
    ///     sudo vortix killswitch block-on-drop         Arm; block on unexpected drop
    ///     sudo vortix killswitch vpn-only              Always engaged
    ///     vortix killswitch --json                     JSON with mode and state
    #[command(name = "killswitch")]
    #[command(verbatim_doc_comment)]
    KillSwitch {
        /// Target mode: off, block-on-drop, vpn-only (omit to show current)
        mode: Option<String>,
    },

    /// Emergency release of kill switch firewall rules
    ///
    /// Use this if you're locked out of the internet after a crash.
    ///
    /// EXAMPLES:
    ///     sudo vortix release-killswitch
    #[command(name = "release-killswitch", alias = "release-kill-switch")]
    #[command(verbatim_doc_comment)]
    ReleaseKillSwitch,

    /// Run a program outside the VPN (Linux)
    ///
    /// Everything the program and the programs it starts send leaves through
    /// the normal network, also while the kill switch blocks, and so do its
    /// DNS lookups; everything else stays in the VPN. Run it without sudo: the
    /// program runs as you, and Vortix asks for your password for the part that
    /// needs root. Without a program, lists what runs outside the VPN.
    ///
    /// A program that is already open usually hands over to its running copy,
    /// which stays in the VPN: close it first, or move it with --pid.
    ///
    /// EXAMPLES:
    ///     vortix split-tunnel firefox            Run Firefox outside the VPN
    ///     vortix split-tunnel -d steam           Start it and return to the shell
    ///     vortix split-tunnel curl -4 ifconfig.me   Arguments go to the program
    ///     vortix split-tunnel --dns cloudflare firefox   Pick the DNS server
    ///     sudo vortix split-tunnel --pid 1234    Move a running program out
    ///     vortix split-tunnel                    List programs outside the VPN
    ///     sudo vortix split-tunnel --off         Return them all to the VPN
    #[command(name = "split-tunnel")]
    #[command(verbatim_doc_comment)]
    SplitTunnel(SplitTunnelArgs),

    /// Connect a profile when the computer starts
    ///
    /// Installs a boot unit (systemd on Linux, launchd on macOS) that
    /// connects the profile at every boot, from the next one on, retrying a
    /// failed attempt every 30 seconds. It applies the saved kill switch mode
    /// like any connect. off removes the unit. Without an argument, shows
    /// the current setting.
    ///
    /// EXAMPLES:
    ///     vortix autoconnect                   Show the current setting
    ///     sudo vortix autoconnect work-vpn     Connect 'work-vpn' at boot
    ///     sudo vortix autoconnect off          Stop connecting at boot
    #[command(verbatim_doc_comment)]
    Autoconnect {
        /// Profile to connect at boot, or off (omit to show the current setting)
        #[arg(value_hint = ValueHint::Other)]
        profile: Option<String>,
    },

    /// Show config directory, profile count, and runtime info
    ///
    /// EXAMPLES:
    ///     vortix info
    ///     vortix info --json
    #[command(verbatim_doc_comment)]
    Info,

    /// Update vortix from crates.io, when it was installed with cargo install
    ///
    /// EXAMPLES:
    ///     vortix update
    #[command(verbatim_doc_comment)]
    Update,

    /// Generate a pre-filled bug report with system diagnostics
    ///
    /// EXAMPLES:
    ///     vortix report
    #[command(verbatim_doc_comment)]
    Report,

    /// Audit open sockets and which interface routes them
    ///
    /// Per-process snapshot of open TCP/UDP sockets visible to the
    /// calling user. Useful for answering "is this traffic actually
    /// going through the VPN tunnel?" Each connection shows the interface
    /// it sends from and a STATUS: vpn, LEAK (meant for a tunnel but sends
    /// from another interface), blocked (by the kill switch), incoming,
    /// vpn itself, or direct. Needs root to see the tunnels. --vpn-only
    /// filters to connections that use a tunnel.
    ///
    /// EXAMPLES:
    ///     vortix audit                          Tabular snapshot
    ///     vortix audit --json                   Structured JSON envelope
    ///     vortix audit --pid 12345              Filter to one process
    ///     vortix audit --vpn-only               Only sockets on the tunnel interface
    #[command(verbatim_doc_comment)]
    Audit {
        /// Filter results to a single PID.
        #[arg(long)]
        pid: Option<u32>,
        /// Only show connections that use a Vortix tunnel
        /// (requires an active connection; empty result otherwise).
        #[arg(long)]
        vpn_only: bool,
    },

    /// Generate shell completions for vortix
    ///
    /// EXAMPLES:
    ///     vortix completions bash > ~/.local/share/bash-completion/completions/vortix
    ///     vortix completions zsh > ~/.zfunc/_vortix
    ///     vortix completions fish > ~/.config/fish/completions/vortix.fish
    #[command(verbatim_doc_comment)]
    Completions {
        /// Target shell
        shell: clap_complete::Shell,
    },
}

#[derive(clap::Args, Debug)]
pub struct SplitTunnelArgs {
    /// Start the program in the background and return at once
    #[arg(short, long, requires = "program")]
    pub detach: bool,

    /// DNS servers for every program outside the VPN: network (the ones your
    /// router or provider gave this computer), cloudflare, or IP addresses
    /// separated by commas. Kept until changed or --off [default: network]
    #[arg(long, value_name = "SERVERS", conflicts_with = "off")]
    pub dns: Option<crate::platform::SplitDns>,

    /// Move a running process out of the VPN; connections it already has, and
    /// its DNS lookups, stay where they are
    #[arg(long, value_name = "PID", conflicts_with_all = ["program", "off"])]
    pub pid: Option<u32>,

    /// Return every program to the VPN and remove Vortix's split-tunnel
    /// rules
    #[arg(long, conflicts_with = "program")]
    pub off: bool,

    /// The Vortix that asked `sudo` for this one, whose environment the
    /// program gets
    #[arg(long, hide = true, requires = "program")]
    pub caller: Option<u32>,

    /// The program to run, then its arguments
    #[arg(trailing_var_arg = true, value_name = "PROGRAM", value_hint = ValueHint::CommandWithArguments)]
    pub program: Vec<std::ffi::OsString>,
}

/// What `vortix import` was given: one path, or `netbird` and its server.
#[must_use]
pub fn import_input(words: &[String]) -> Option<String> {
    match words {
        [path] => Some(path.clone()),
        [first, server] if first.eq_ignore_ascii_case("netbird") && !server.trim().is_empty() => {
            Some(format!("{first} {server}"))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    //! CLI grammar additions for the
    //! down/reconnect/up subcommands. The runtime behaviour lives in
    //! `commands.rs` and depends on root + live tunnels, so we test
    //! only the clap parsing surface here — the contract that scripts
    //! depend on is grammatical (positional vs flag positions, mutual
    //! exclusion of `--all` with a positional, etc.).

    use super::{Args, Commands};
    use clap::Parser;

    fn parse(argv: &[&str]) -> Args {
        Args::try_parse_from(argv).unwrap_or_else(|e| panic!("parse failed for {argv:?}: {e}"))
    }

    fn parse_err(argv: &[&str]) -> clap::Error {
        Args::try_parse_from(argv).expect_err("expected parse to fail")
    }

    #[test]
    fn cli_down_no_args_means_all_active() {
        let args = parse(&["vortix", "down"]);
        match args.command {
            Some(Commands::Down {
                profile,
                all,
                force,
            }) => {
                assert!(profile.is_none());
                assert!(!all);
                assert!(!force);
            }
            other => panic!("expected Down, got {other:?}"),
        }
    }

    #[test]
    fn a_zero_watch_interval_names_the_range_a_person_can_read() {
        let error = Args::try_parse_from(["vortix", "status", "--interval", "0"]).unwrap_err();
        assert!(error.to_string().contains("1..=86400"), "{error}");
    }

    #[test]
    fn cli_import_takes_netbird_and_a_server_as_typed() {
        let args = parse(&["vortix", "import", "netbird", "https://nb.example.com"]);
        let Some(Commands::Import { file }) = args.command else {
            panic!("expected Import");
        };
        assert_eq!(
            super::import_input(&file).as_deref(),
            Some("netbird https://nb.example.com")
        );
        let two_files = parse(&["vortix", "import", "a.conf", "b.conf", "c.conf"]);
        let Some(Commands::Import { file }) = two_files.command else {
            panic!("expected Import");
        };
        assert_eq!(super::import_input(&file), None);
        assert_eq!(
            super::import_input(&["netbird".into(), " ".into()]),
            None,
            "an empty server is not the app's"
        );
    }

    #[test]
    fn cli_down_with_profile_positional() {
        let args = parse(&["vortix", "down", "corp"]);
        let Some(Commands::Down { profile, all, .. }) = args.command else {
            panic!("expected Down");
        };
        assert_eq!(profile.as_deref(), Some("corp"));
        assert!(!all);
    }

    #[test]
    fn cli_down_all_flag_alone_parses() {
        let args = parse(&["vortix", "down", "--all"]);
        let Some(Commands::Down { profile, all, .. }) = args.command else {
            panic!("expected Down");
        };
        assert!(profile.is_none());
        assert!(all);
    }

    #[test]
    fn cli_down_all_flag_conflicts_with_positional() {
        // `--all` and a profile name are mutually exclusive — clap
        // should reject the combination so scripts can't accidentally
        // ask for both ("disconnect corp" + "disconnect all").
        let err = parse_err(&["vortix", "down", "corp", "--all"]);
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn cli_down_keeps_force_flag() {
        // Single-tunnel scripts call `sudo vortix down --force` —
        // make sure that grammar still parses.
        let args = parse(&["vortix", "down", "--force"]);
        let Some(Commands::Down {
            profile,
            all,
            force,
        }) = args.command
        else {
            panic!("expected Down");
        };
        assert!(profile.is_none());
        assert!(!all);
        assert!(force);
    }

    #[test]
    fn cli_reconnect_no_args() {
        let args = parse(&["vortix", "reconnect"]);
        let Some(Commands::Reconnect { profile }) = args.command else {
            panic!("expected Reconnect");
        };
        assert!(profile.is_none());
    }

    #[test]
    fn cli_reconnect_with_profile() {
        let args = parse(&["vortix", "reconnect", "personal"]);
        let Some(Commands::Reconnect { profile }) = args.command else {
            panic!("expected Reconnect");
        };
        assert_eq!(profile.as_deref(), Some("personal"));
    }

    #[test]
    fn cli_up_accepts_yes_flag() {
        let args = parse(&["vortix", "up", "corp", "--yes"]);
        let Some(Commands::Up {
            profile,
            timeout,
            yes,
        }) = args.command
        else {
            panic!("expected Up");
        };
        assert_eq!(profile.as_deref(), Some("corp"));
        assert_eq!(timeout, None);
        assert!(yes);
    }

    #[test]
    fn cli_up_yes_short_flag() {
        let args = parse(&["vortix", "up", "corp", "-y"]);
        let Some(Commands::Up { yes, .. }) = args.command else {
            panic!("expected Up");
        };
        assert!(yes);
    }

    #[test]
    fn cli_up_without_yes_defaults_false() {
        let args = parse(&["vortix", "up", "corp"]);
        let Some(Commands::Up {
            profile,
            timeout,
            yes,
        }) = args.command
        else {
            panic!("expected Up");
        };
        assert_eq!(profile.as_deref(), Some("corp"));
        assert_eq!(timeout, None);
        assert!(
            !yes,
            "yes must default to false to keep current scripts unaffected"
        );
    }

    #[test]
    fn cli_refuses_a_zero_or_unbounded_wait() {
        for argv in [
            &["vortix", "up", "corp", "--timeout", "0"][..],
            &["vortix", "up", "corp", "--timeout", "18446744073709551615"],
            &["vortix", "status", "--watch", "--interval", "0"],
        ] {
            assert_eq!(
                parse_err(argv).kind(),
                clap::error::ErrorKind::ValueValidation,
                "{argv:?}"
            );
        }
    }

    #[test]
    fn cli_up_preserves_explicit_timeout() {
        let args = parse(&["vortix", "up", "corp", "--timeout", "60"]);
        let Some(Commands::Up { timeout, .. }) = args.command else {
            panic!("expected Up");
        };
        assert_eq!(timeout, Some(60));
    }

    /// Options after the program are the program's own.
    #[test]
    fn split_tunnel_leaves_the_programs_arguments_alone() {
        let args = parse(&["vortix", "split-tunnel", "-d", "curl", "-d", "x", "--json"]);
        assert!(!args.json);
        let Some(Commands::SplitTunnel(split)) = args.command else {
            panic!("expected SplitTunnel");
        };
        assert!(split.detach);
        assert_eq!(split.program, ["curl", "-d", "x", "--json"]);
        let args = parse(&["vortix", "split-tunnel", "--dns", "9.9.9.9,::1", "ls"]);
        let Some(Commands::SplitTunnel(split)) = args.command else {
            panic!("expected SplitTunnel");
        };
        assert_eq!(split.dns.unwrap().0, ["9.9.9.9", "::1"]);
        for wrong in [
            &["vortix", "split-tunnel", "-d"][..],
            &["vortix", "split-tunnel", "--off", "curl"],
            &["vortix", "split-tunnel", "--off", "--pid", "1"],
            &["vortix", "split-tunnel", "--pid", "1", "curl"],
            &["vortix", "split-tunnel", "--dns", "dns.example", "curl"],
            &["vortix", "split-tunnel", "--dns", "network", "--off"],
        ] {
            parse_err(wrong);
        }
    }
}
