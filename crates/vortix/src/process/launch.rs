//! Programs Vortix starts for the user and does not supervise.

use std::ffi::OsString;
use std::io;
use std::os::unix::process::CommandExt as _;
use std::process::{Command, Stdio};

use super::ProcessCredentials;

/// A user's program.
#[derive(Debug)]
pub struct Launch {
    pub program: OsString,
    pub args: Vec<OsString>,
    pub env: Vec<(OsString, OsString)>,
    /// `env` is everything the program gets, not added to this process's own.
    pub env_clear: bool,
    /// Root gives up its privileges for these before the program starts.
    pub run_as: Option<ProcessCredentials>,
}

impl Launch {
    fn command(self) -> Command {
        let mut command = Command::new(self.program);
        command.args(self.args);
        if self.env_clear {
            command.env_clear();
        }
        command.envs(self.env);
        if let Some(user) = self.run_as {
            // SAFETY: runs between fork and exec, and only makes syscalls on
            // values prepared here.
            #[allow(unsafe_code)]
            unsafe {
                command.pre_exec(move || {
                    super::real::drop_credentials(&user.supplementary_groups, user.gid, user.uid)
                });
            }
        }
        command
    }

    /// Become the program: it keeps the terminal, the signals and the exit
    /// code. Returns only when it could not start.
    #[must_use]
    pub fn replace_this_process(self) -> io::Error {
        self.command().exec()
    }

    /// Start the program in a session of its own, so closing the terminal
    /// leaves it running, and return its process id.
    pub fn detach(self) -> io::Result<u32> {
        let mut command = self.command();
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: `setsid` is async-signal-safe and touches no memory.
        #[allow(unsafe_code)]
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command.spawn().map(|child| child.id())
    }
}

/// Run this same binary as root through `sudo`, which may ask for a password
/// on the terminal, and return its exit code.
pub fn rerun_as_root(args: &[OsString]) -> io::Result<i32> {
    use std::os::unix::process::ExitStatusExt as _;
    // Ctrl-C is for the program. Not ignored: the program would inherit that.
    super::handle_termination(&[libc::SIGINT, libc::SIGQUIT]);
    let status = Command::new("sudo")
        .arg("--")
        .arg(std::env::current_exe()?)
        .args(args)
        .status()?;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or_default()))
}
