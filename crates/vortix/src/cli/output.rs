//! Structured output formatting for CLI commands.
//!
//! Provides three output modes:
//! - **Human** (default): aligned text with Unicode indicators
//! - **Json**: consistent JSON envelope with `schema_version`, `ok`,
//!   `command`, `data`, `error`, `next_actions`
//! - **Quiet**: no stdout; errors on stderr; exit code is the signal
//!
//! # JSON envelope schema
//!
//! The `schema_version` field declares the contract version of the JSON
//! envelope. Consumers should check it and bail (or log) if they see an
//! unexpected version.
//!
//! Bump policy:
//! - Bump on any field rename, type change, or removal.
//! - Do NOT bump on additive field additions (consumers must tolerate
//!   unknown fields, per JSON convention).

use serde::Serialize;

/// Current version of the structured JSON output envelope.
///
/// Bump when changing the shape of [`CliResponse`] in a non-additive
/// way (renames, removals, type changes). Field additions do not
/// require a bump.
///
/// - `1`: single-tunnel `data.connection` block.
/// - `2`: adds `data.connections` and `data.primary` to `status`; see
///   `cli::status::StatusData`.
pub const SCHEMA_VERSION: u32 = 2;

/// One tunnel in `status`'s `data.connections`, and `data.connection`.
#[derive(Debug, Clone, Serialize)]
pub struct ConnectionEntry {
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime_secs: Option<u64>,
    /// Additive v2 health projection. Absent for scanner-only observations.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health: Option<ConnectionHealthEntry>,
    /// Exact managed attempt generation, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    /// A provider profile's server with its place, as in `list`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
}

/// Stable JSON projection of typed connection health.
#[derive(Debug, Clone, Serialize)]
pub struct ConnectionHealthEntry {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Output mode selected by global CLI flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputMode {
    Human,
    Json,
    Quiet,
}

/// Semantic exit codes for CLI commands.
#[derive(Debug, Clone, Copy)]
pub enum ExitCode {
    Success = 0,
    GeneralError = 1,
    PermissionDenied = 2,
    NotFound = 3,
    StateConflict = 4,
    DependencyMissing = 5,
    Timeout = 6,
}

impl ExitCode {
    #[must_use]
    pub fn code(self) -> i32 {
        self as i32
    }
}

/// Structured CLI error with machine-readable code and human-friendly hint.
#[derive(Debug, Clone, Serialize)]
pub struct CliError {
    pub code: &'static str,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Top-level JSON response envelope.
///
/// The `schema_version` field is always serialized first and pinned to
/// the [`SCHEMA_VERSION`] constant. See the module docs for the bump
/// policy.
#[derive(Debug, Serialize)]
pub struct CliResponse<T: Serialize> {
    pub schema_version: u32,
    pub ok: bool,
    pub command: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<CliError>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_actions: Option<Vec<String>>,
}

impl<T: Serialize> CliResponse<T> {
    pub fn success(command: &str, data: T, next_actions: Vec<String>) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            ok: true,
            command: command.to_string(),
            data: Some(data),
            error: None,
            next_actions: if next_actions.is_empty() {
                None
            } else {
                Some(next_actions)
            },
        }
    }
}

/// Build an error response (data type doesn't matter, use `()` as placeholder).
#[must_use]
pub fn error_response(command: &str, err: CliError) -> CliResponse<()> {
    CliResponse {
        schema_version: SCHEMA_VERSION,
        ok: false,
        command: command.to_string(),
        data: None,
        error: Some(err),
        next_actions: None,
    }
}

/// Print a successful response in the given output mode.
pub fn print_success<T: Serialize>(
    mode: OutputMode,
    command: &str,
    data: &T,
    next_actions: Vec<String>,
) {
    match mode {
        OutputMode::Json => {
            let resp = CliResponse {
                schema_version: SCHEMA_VERSION,
                ok: true,
                command: command.to_string(),
                data: Some(data),
                error: None::<CliError>,
                next_actions: if next_actions.is_empty() {
                    None
                } else {
                    Some(next_actions)
                },
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".into())
            );
        }
        OutputMode::Quiet => {}
        OutputMode::Human => {
            // Human output is command-specific; callers handle this before calling print_success.
            // This path is used as a fallback JSON dump if the caller didn't handle human mode.
            println!(
                "{}",
                serde_json::to_string_pretty(data).unwrap_or_else(|_| "{}".into())
            );
        }
    }
}

/// Print an error and exit with the appropriate code.
pub fn print_error_and_exit(mode: OutputMode, command: &str, err: CliError, exit: ExitCode) -> ! {
    print_error(mode, command, err);
    std::process::exit(exit.code());
}

fn print_error(mode: OutputMode, command: &str, err: CliError) {
    match mode {
        OutputMode::Json => {
            let resp = error_response(command, err);
            // Errors go to stdout in JSON mode (consistent envelope)
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".into())
            );
        }
        OutputMode::Quiet => {
            eprintln!("error: {}", err.message);
        }
        OutputMode::Human => {
            eprintln!("error: {}", err.message);
            if let Some(hint) = &err.hint {
                eprintln!("  hint: {hint}");
            }
        }
    }
}

/// A command-line usage error: in the JSON envelope when `--json` was
/// given, otherwise clap's own text. Help and `--version` stay text.
pub fn exit_usage_error(error: &clap::Error) -> ! {
    use clap::CommandFactory as _;
    let lenient = crate::cli::args::Args::command()
        .ignore_errors(true)
        .try_get_matches_from(std::env::args_os());
    let json = lenient.as_ref().is_ok_and(|matches| {
        let flag = |m: &clap::ArgMatches| matches!(m.try_get_one::<bool>("json"), Ok(Some(true)));
        flag(matches) || matches.subcommand().is_some_and(|(_, sub)| flag(sub))
    });
    if !json || !error.use_stderr() {
        error.exit();
    }
    let sub = lenient
        .ok()
        .and_then(|m| m.subcommand_name().map(str::to_string));
    let rendered = error.render().to_string();
    let message = rendered.trim_start_matches("error: ").split("\n\n").next();
    print_error(
        OutputMode::Json,
        sub.as_deref().unwrap_or("vortix"),
        CliError {
            code: "usage",
            message: message.unwrap_or_default().to_string(),
            hint: Some(sub.as_ref().map_or("See: vortix --help".into(), |s| {
                format!("See: vortix {s} --help")
            })),
        },
    );
    std::process::exit(error.exit_code());
}

/// Convenience: build a `CliError` for permission denied.
#[must_use]
pub fn err_permission_denied() -> CliError {
    CliError {
        code: "permission_denied",
        message: "VPN operations require root privileges".into(),
        hint: Some(format!("Re-run with: {}", rerun_with_sudo())),
    }
}

/// This invocation as a `sudo` command to paste.
#[must_use]
pub fn rerun_with_sudo() -> String {
    format!("sudo {}", this_command())
}

/// This invocation as a command to paste, with `-C` placed first.
#[must_use]
pub fn this_command() -> String {
    let mut argv = std::env::args().skip(1);
    let mut kept = Vec::new();
    while let Some(arg) = argv.next() {
        if arg == "-C" || arg == "--config-dir" {
            argv.next();
        } else if !arg.starts_with("-C") && !arg.starts_with("--config-dir=") {
            kept.push(arg);
        }
    }
    vortix_command(&kept.iter().map(String::as_str).collect::<Vec<_>>())
}

/// `sudo vortix <args>` for this config directory, quoted for a shell.
#[must_use]
pub fn sudo_command(args: &[&str]) -> String {
    format!("sudo {}", vortix_command(args))
}

/// `vortix <args>` for this config directory, quoted for a shell. sudo
/// resets the environment, so a directory chosen by `VORTIX_CONFIG_DIR` or
/// `XDG_CONFIG_HOME` is passed as `-C`.
#[must_use]
pub fn vortix_command(args: &[&str]) -> String {
    let config_dir = crate::config::get_config_dir().ok();
    let sudo_default = crate::config::user_home()
        .map(|home| home.join(".config").join(crate::constants::APP_NAME));
    let mut words = vec!["vortix".to_string()];
    if let Some(dir) = config_dir.filter(|dir| Some(dir) != sudo_default.as_ref()) {
        words.push("-C".into());
        words.push(shell_quote(&dir.to_string_lossy()));
    }
    words.extend(args.iter().map(|arg| shell_quote(arg)));
    words.join(" ")
}

fn shell_quote(word: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_./=:,@%+".contains(c);
    if !word.is_empty() && word.chars().all(plain) {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

/// Convenience: build a `CliError` for profile not found, suggesting the
/// profile a different case or its file's name points to.
#[must_use]
pub fn err_not_found(profile: &str) -> CliError {
    let stem = std::path::Path::new(profile)
        .file_stem()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or(profile);
    let list = format!("See the available profiles: {}", vortix_command(&["list"]));
    let hint = crate::config::profiles::load_profiles()
        .into_iter()
        .find(|known| {
            known.name.eq_ignore_ascii_case(profile) || known.name.eq_ignore_ascii_case(stem)
        })
        .map_or(list.clone(), |known| {
            format!("Did you mean '{}'? {list}", known.name)
        });
    CliError {
        code: "not_found",
        message: format!("Profile '{profile}' not found"),
        hint: Some(hint),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hints_quote_what_a_shell_would_split() {
        assert_eq!(shell_quote("work"), "work");
        assert_eq!(shell_quote("my vpn"), "'my vpn'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn schema_version_is_pinned_to_2() {
        // Any change to
        // SCHEMA_VERSION must be a deliberate contract bump per the
        // policy in the module docs. This test pins the current value
        // so a future drive-by edit can't quietly ship `schema_version
        // = 3` (or revert to 1) without removing this guard.
        assert_eq!(SCHEMA_VERSION, 2);
    }

    #[test]
    fn cli_response_success_serializes_with_schema_version() {
        #[derive(Serialize)]
        struct Payload {
            name: &'static str,
        }
        let resp = CliResponse::success("test", Payload { name: "x" }, vec![]);
        let json = serde_json::to_string(&resp).unwrap();
        assert!(
            json.contains("\"schema_version\":2"),
            "missing schema_version in: {json}"
        );
        assert!(json.contains("\"ok\":true"));
        assert!(json.contains("\"command\":\"test\""));
    }

    #[test]
    fn error_response_serializes_with_schema_version() {
        let err = CliError {
            code: "test_error",
            message: "boom".into(),
            hint: None,
        };
        let resp = error_response("test", err);
        let json = serde_json::to_string(&resp).unwrap();
        assert!(
            json.contains("\"schema_version\":2"),
            "missing schema_version in: {json}"
        );
        assert!(json.contains("\"ok\":false"));
    }

    #[test]
    fn connection_entry_serializes_with_v1_field_set() {
        // v1 readers query `data.connection.{state,profile,protocol,
        // uptime_secs}`. ConnectionEntry is the underlying type for
        // both `data.connection` (back-compat) and the `data.connections`
        // array, so its field set must remain a superset of the v1
        // shape. This test pins that contract.
        let entry = ConnectionEntry {
            state: "connected".into(),
            profile: Some("corp".into()),
            protocol: Some("wireguard".into()),
            uptime_secs: Some(42),
            health: None,
            generation: None,
            server: None,
        };
        let json = serde_json::to_string(&entry).unwrap();
        assert!(json.contains("\"state\":\"connected\""));
        assert!(json.contains("\"profile\":\"corp\""));
        assert!(json.contains("\"protocol\":\"wireguard\""));
        assert!(json.contains("\"uptime_secs\":42"));
    }

    #[test]
    fn connection_entry_omits_optionals_when_disconnected() {
        let entry = ConnectionEntry {
            state: "disconnected".into(),
            profile: None,
            protocol: None,
            uptime_secs: None,
            health: None,
            generation: None,
            server: None,
        };
        let json = serde_json::to_string(&entry).unwrap();
        assert_eq!(json, "{\"state\":\"disconnected\"}");
    }
}
