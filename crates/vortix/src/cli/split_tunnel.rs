//! `vortix split-tunnel`: run a program outside the VPN.

use std::ffi::OsString;

use serde::Serialize;

use super::output::{
    err_permission_denied, print_error_and_exit, print_success, sudo_command, CliError, ExitCode,
    OutputMode,
};
use crate::cli::args::SplitTunnelArgs;
use crate::config::owned_file::{OwnerError, VerifiedOwner};
use crate::platform::SplitTunnel;
use crate::process::launch::{rerun_as_root, Launch};

const COMMAND: &str = "split-tunnel";

#[derive(Serialize)]
struct SplitTunnelData {
    /// The servers these programs' lookups go to.
    dns: Vec<String>,
    processes: Vec<SplitProcess>,
}

#[derive(Serialize)]
struct SplitProcess {
    pid: u32,
    command: String,
}

/// Returns only when the program was not started in this process's place.
#[must_use]
pub fn handle_split_tunnel(args: &SplitTunnelArgs, mode: OutputMode) -> i32 {
    if !args.program.is_empty() {
        return run(args, mode);
    }
    if args.pid.is_some() || args.off || args.dns.is_some() {
        if !crate::platform::is_root() {
            print_error_and_exit(
                mode,
                COMMAND,
                err_permission_denied(),
                ExitCode::PermissionDenied,
            );
        }
        let result = if args.off {
            SplitTunnel::remove()
        } else {
            SplitTunnel::prepare(args.dns.as_ref())
                .and_then(|()| args.pid.map_or(Ok(()), SplitTunnel::add))
        };
        result.unwrap_or_else(|message| fail(mode, message));
    }
    print_processes(mode);
    0
}

fn run(split: &SplitTunnelArgs, mode: OutputMode) -> i32 {
    let program = &split.program[0];
    let name = program.to_string_lossy();
    // Before anyone types a password for it; `sudo` has another PATH.
    if split.caller.is_none() && !name.contains('/') && !crate::platform::binary_exists(&name) {
        not_started(mode, &name, &std::io::ErrorKind::NotFound.into());
    }
    SplitTunnel::check().unwrap_or_else(|message| fail(mode, message));
    if !crate::platform::is_root() {
        return rerun_as_root(&root_arguments(split, mode))
            .unwrap_or_else(|error| fail(mode, format!("could not run sudo: {error}")));
    }

    let (user, env) = invoking_user(split.caller).unwrap_or_else(|message| fail(mode, message));
    SplitTunnel::prepare(split.dns.as_ref())
        .and_then(|()| SplitTunnel::add(std::process::id()))
        .and_then(|()| SplitTunnel::use_split_dns())
        .unwrap_or_else(|message| fail(mode, message));
    let launch = Launch {
        program: program.clone(),
        args: split.program[1..].to_vec(),
        env,
        env_clear: split.caller.is_some(),
        run_as: user,
    };
    if !split.detach {
        not_started(mode, &name, &launch.replace_this_process());
    }
    let pid = launch
        .detach()
        .unwrap_or_else(|error| not_started(mode, &name, &error));
    match mode {
        OutputMode::Human => println!("{name} runs outside the VPN (PID {pid})"),
        OutputMode::Json => print_success(
            mode,
            COMMAND,
            &SplitTunnelData {
                dns: SplitTunnel::dns_servers(),
                processes: vec![SplitProcess {
                    pid,
                    command: name.into_owned(),
                }],
            },
            vec![],
        ),
        OutputMode::Quiet => {}
    }
    0
}

/// This command for the Vortix that `sudo` starts.
fn root_arguments(split: &SplitTunnelArgs, mode: OutputMode) -> Vec<OsString> {
    let mut args: Vec<OsString> = match mode {
        OutputMode::Human => vec![],
        OutputMode::Json => vec!["--json".into()],
        OutputMode::Quiet => vec!["--quiet".into()],
    };
    args.push(COMMAND.into());
    if split.detach {
        args.push("--detach".into());
    }
    if let Some(dns) = &split.dns {
        args.push("--dns".into());
        args.push(if dns.0.is_empty() {
            "network".into()
        } else {
            dns.0.join(",").into()
        });
    }
    args.push("--caller".into());
    args.push(std::process::id().to_string().into());
    args.push("--".into());
    args.extend(split.program.iter().cloned());
    args
}

type Environment = Vec<(OsString, OsString)>;

/// Under `sudo`, the user who ran it, so no program runs as root by accident,
/// and their environment: all of it when Vortix itself called `sudo`, else
/// what a desktop program needs of the part `sudo` removed. A real root login
/// stays root.
fn invoking_user(
    caller: Option<u32>,
) -> Result<(Option<crate::process::ProcessCredentials>, Environment), String> {
    let home = crate::config::user_home().ok_or("could not find your home directory")?;
    if caller.is_none() && std::env::var_os("SUDO_UID").is_none() {
        return Ok((None, Vec::new()));
    }
    let user = match VerifiedOwner::for_standard_mode(&home) {
        Ok(owner) => owner.credentials(),
        // `sudo` from a root shell.
        Err(OwnerError::RootOwner)
            if caller.is_none() && crate::config::sudo_ids().ok().flatten() == Some((0, 0)) =>
        {
            return Ok((None, Vec::new()));
        }
        Err(error) => return Err(format!("could not run it as you: {error}")),
    };
    if let Some(caller) = caller {
        let env = environment_of(caller, user.uid)?;
        return Ok((Some(user), env));
    }
    let mut env: Environment = crate::platform::desktop_env(user.uid)
        .unwrap_or_default()
        .into_iter()
        .map(|(name, value)| (name.into(), value.into()))
        .collect();
    env.push(("HOME".into(), home.into()));
    if let Some(name) = std::env::var_os("SUDO_USER") {
        env.push(("USER".into(), name.clone()));
        env.push(("LOGNAME".into(), name));
    }
    Ok((Some(user), env))
}

/// The environment `uid`'s process `pid` started with. Nobody else's: it would
/// hand the user another account's secrets.
fn environment_of(pid: u32, uid: u32) -> Result<Environment, String> {
    use std::io::Read as _;
    use std::os::unix::ffi::OsStringExt as _;
    use std::os::unix::fs::MetadataExt as _;
    let failed = |error| format!("could not read the environment of process {pid}: {error}");
    let mut file = std::fs::File::open(format!("/proc/{pid}/environ")).map_err(failed)?;
    if file.metadata().map_err(failed)?.uid() != uid {
        return Err(format!("process {pid} is not yours"));
    }
    let mut text = Vec::new();
    file.read_to_end(&mut text).map_err(failed)?;
    Ok(text
        .split(|byte| *byte == 0)
        .filter_map(|entry| {
            let equals = entry.iter().position(|byte| *byte == b'=')?;
            Some((
                OsString::from_vec(entry[..equals].to_vec()),
                OsString::from_vec(entry[equals + 1..].to_vec()),
            ))
        })
        .collect())
}

fn print_processes(mode: OutputMode) {
    let processes: Vec<SplitProcess> = SplitTunnel::pids()
        .into_iter()
        .map(|pid| SplitProcess {
            pid,
            command: SplitTunnel::program(pid).unwrap_or_default(),
        })
        .collect();
    let dns = SplitTunnel::dns_servers();
    match mode {
        OutputMode::Human if processes.is_empty() => {
            println!("No program runs outside the VPN.");
        }
        OutputMode::Human => {
            println!("Outside the VPN:");
            for process in &processes {
                println!("  {:<8} {}", process.pid, process.command);
            }
            println!("Their DNS servers: {}", dns.join(", "));
            println!(
                "Return them all to the VPN: {}",
                sudo_command(&[COMMAND, "--off"])
            );
        }
        OutputMode::Json => {
            print_success(mode, COMMAND, &SplitTunnelData { dns, processes }, vec![]);
        }
        OutputMode::Quiet => {}
    }
}

fn not_started(mode: OutputMode, program: &str, error: &std::io::Error) -> ! {
    let (code, message, exit) = if error.kind() == std::io::ErrorKind::NotFound {
        (
            "not_found",
            format!("Program '{program}' not found"),
            ExitCode::NotFound,
        )
    } else {
        (
            "split_tunnel_failed",
            format!("Could not start {program}: {error}"),
            ExitCode::GeneralError,
        )
    };
    print_error_and_exit(
        mode,
        COMMAND,
        CliError {
            code,
            message,
            hint: None,
        },
        exit,
    )
}

fn fail(mode: OutputMode, message: String) -> ! {
    print_error_and_exit(
        mode,
        COMMAND,
        CliError {
            code: "split_tunnel_failed",
            message,
            hint: None,
        },
        ExitCode::GeneralError,
    )
}
