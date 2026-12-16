//! `vortix split-tunnel`: run a program outside the VPN.

use std::ffi::OsString;

use serde::Serialize;

use super::output::{
    err_permission_denied, print_error_and_exit, print_success, sudo_command, CliError, ExitCode,
    OutputMode,
};
use crate::config::owned_file::{OwnerError, VerifiedOwner};
use crate::platform::SplitTunnel;
use crate::process::launch::{rerun_as_root, Launch};

const COMMAND: &str = "split-tunnel";

#[derive(Serialize)]
struct SplitTunnelData {
    processes: Vec<SplitProcess>,
}

#[derive(Serialize)]
struct SplitProcess {
    pid: u32,
    command: String,
}

/// Returns only when the program was not started in this process's place.
#[must_use]
pub fn handle_split_tunnel(
    program: &[OsString],
    detach: bool,
    pid: Option<u32>,
    off: bool,
    mode: OutputMode,
) -> i32 {
    if let Some((program, args)) = program.split_first() {
        return run(program, args, detach, mode);
    }
    if pid.is_some() || off {
        if !crate::platform::is_root() {
            print_error_and_exit(
                mode,
                COMMAND,
                err_permission_denied(),
                ExitCode::PermissionDenied,
            );
        }
        pid.map_or_else(SplitTunnel::remove, SplitTunnel::add)
            .unwrap_or_else(|message| fail(mode, message));
    }
    print_processes(mode);
    0
}

fn run(program: &OsString, args: &[OsString], detach: bool, mode: OutputMode) -> i32 {
    let name = program.to_string_lossy();
    // Before anyone types a password for it.
    if !name.contains('/') && !crate::platform::binary_exists(&name) {
        not_started(mode, &name, &std::io::ErrorKind::NotFound.into());
    }
    SplitTunnel::check().unwrap_or_else(|message| fail(mode, message));

    let this = std::process::id();
    let (env, run_as) = if crate::platform::is_root() {
        let user = invoking_user().unwrap_or_else(|message| fail(mode, message));
        SplitTunnel::add(this).unwrap_or_else(|message| fail(mode, message));
        user
    } else {
        // Root moves this process; it then becomes the program, so the program
        // keeps the user, environment and terminal it would have had anyway.
        let moved = rerun_as_root(&["--quiet", COMMAND, "--pid", &this.to_string()]);
        match moved {
            Ok(true) if SplitTunnel::pids().contains(&this) => (Vec::new(), None),
            // sudo, or Vortix under it, has said why.
            Ok(_) => fail(
                mode,
                format!("{name} was not started: it could not be moved out of the VPN"),
            ),
            Err(error) => fail(mode, format!("could not run sudo: {error}")),
        }
    };

    let launch = Launch {
        program: program.clone(),
        args: args.to_vec(),
        env,
        run_as,
    };
    if !detach {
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

type Identity = (
    Vec<(String, String)>,
    Option<crate::process::ProcessCredentials>,
);

/// Under `sudo`, the user who ran it, so no program runs as root by accident,
/// with what `sudo` took from the environment that a desktop program needs.
/// A real root login stays root.
fn invoking_user() -> Result<Identity, String> {
    let home = crate::config::user_home().ok_or("could not find your home directory")?;
    if std::env::var_os("SUDO_UID").is_none() {
        return Ok((Vec::new(), None));
    }
    let user = match VerifiedOwner::for_standard_mode(&home) {
        Ok(owner) => owner.credentials(),
        // `sudo` from a root shell.
        Err(OwnerError::RootOwner) if crate::config::sudo_ids().ok().flatten() == Some((0, 0)) => {
            return Ok((Vec::new(), None));
        }
        Err(error) => return Err(format!("{error}. Run it without sudo")),
    };
    let mut env: Vec<(String, String)> = crate::platform::desktop_env(user.uid)
        .unwrap_or_default()
        .into_iter()
        .collect();
    env.push(("HOME".into(), home.to_string_lossy().into_owned()));
    if let Ok(name) = std::env::var("SUDO_USER") {
        env.push(("USER".into(), name.clone()));
        env.push(("LOGNAME".into(), name));
    }
    Ok((env, Some(user)))
}

fn print_processes(mode: OutputMode) {
    let processes: Vec<SplitProcess> = SplitTunnel::pids()
        .into_iter()
        .map(|pid| SplitProcess {
            pid,
            command: SplitTunnel::program(pid).unwrap_or_default(),
        })
        .collect();
    match mode {
        OutputMode::Human if processes.is_empty() => {
            println!("No program runs outside the VPN.");
        }
        OutputMode::Human => {
            println!("Outside the VPN:");
            for process in &processes {
                println!("  {:<8} {}", process.pid, process.command);
            }
            println!(
                "Return them all to the VPN: {}",
                sudo_command(&[COMMAND, "--off"])
            );
        }
        OutputMode::Json => print_success(mode, COMMAND, &SplitTunnelData { processes }, vec![]),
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
