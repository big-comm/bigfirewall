//! The boundary to the running system: the programs bigfirewall runs (nft, ip,
//! systemd-run, systemctl). [`System`] is the seam tests replace.

use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::Error;
use crate::lan::Lan;
use crate::ruleset::TABLE;

/// Name of the transient systemd units (`.timer` and `.service`) that bring the
/// previous rules back when a change is not confirmed in time.
pub const GUARD_UNIT: &str = "bigfirewall-guard";

/// Output of `ip` or `nft` above this is not something they print for a desktop.
const MAX_OUTPUT_BYTES: usize = 16 << 20;

/// What the engine asks of the running system.
pub trait System {
    /// Checks a batch in a throwaway network namespace, changing nothing.
    ///
    /// # Errors
    /// [`Error::Command`] with nft's message when the kernel refuses the batch.
    fn check(&self, batch: &str) -> Result<(), Error>;
    /// Loads a batch into the running kernel; nft commits it whole or not at all.
    ///
    /// # Errors
    /// [`Error::Command`] when nft refuses the batch; the kernel is unchanged.
    fn load(&self, batch: &str) -> Result<(), Error>;
    /// Whether the bigfirewall table is loaded.
    ///
    /// # Errors
    /// [`Error::Command`] when nft cannot list the tables.
    fn table_loaded(&self) -> Result<bool, Error>;
    /// The local network as the interfaces report it now.
    ///
    /// # Errors
    /// [`Error::Command`] when `ip` fails or prints something unexpected.
    fn lan(&self) -> Result<Lan, Error>;
    /// Starts the timer that runs `bigfirewall rollback --if-pending <generation>`
    /// after `seconds`, and checks it is active.
    ///
    /// # Errors
    /// [`Error::Command`] when systemd refuses the timer or it is not active after.
    fn arm_guard(&self, generation: u64, seconds: u32) -> Result<(), Error>;
    /// Stops the timer, if any, and checks it is no longer active.
    ///
    /// # Errors
    /// [`Error::Command`] when the timer is still active after stopping it.
    fn disarm_guard(&self) -> Result<(), Error>;
}

/// The real system, as root.
pub struct LiveSystem {
    /// The bigfirewall executable the guard timer runs.
    pub executable: PathBuf,
}

impl System for LiveSystem {
    fn check(&self, batch: &str) -> Result<(), Error> {
        check_ruleset(batch)
    }

    fn load(&self, batch: &str) -> Result<(), Error> {
        run("nft", ["-f", "-"], Some(batch)).map(drop)
    }

    fn table_loaded(&self) -> Result<bool, Error> {
        let tables = run("nft", ["list", "tables", "inet"], None)?;
        let wanted = format!("table inet {TABLE}");
        Ok(tables.lines().any(|line| line.trim() == wanted))
    }

    fn lan(&self) -> Result<Lan, Error> {
        let json = run("ip", ["-json", "-details", "address", "show"], None)?;
        Lan::from_ip_json(&json).map_err(|message| Error::Command {
            program: "ip -json address".to_owned(),
            stderr: message,
        })
    }

    fn arm_guard(&self, generation: u64, seconds: u32) -> Result<(), Error> {
        // A guard that cannot start its program would leave the change in place.
        let present = self.executable.try_exists().map_err(|e| {
            Error::io(
                crate::tr!("checking {path}", path = self.executable.display()),
                e,
            )
        })?;
        if !present {
            return Err(Error::State(crate::tr!(
                "the guard cannot run {path}: it does not exist",
                path = self.executable.display()
            )));
        }
        let timer = format!("{GUARD_UNIT}.timer");
        // A guard left by a crash or an earlier failure would make systemd-run
        // refuse the unit name; whether arming worked is decided below.
        let _ = run_status("systemctl", ["stop", timer.as_str()]);
        let _ = run_status(
            "systemctl",
            [
                "reset-failed",
                timer.as_str(),
                &format!("{GUARD_UNIT}.service"),
            ],
        );
        let unit = format!("--unit={GUARD_UNIT}");
        let delay = format!("--on-active={seconds}s");
        let generation = generation.to_string();
        let args: [&OsStr; 10] = [
            unit.as_ref(),
            delay.as_ref(),
            "--timer-property=AccuracySec=1s".as_ref(),
            "--description=Bring back the previous firewall rules unless the change is confirmed"
                .as_ref(),
            "--quiet".as_ref(),
            "--".as_ref(),
            self.executable.as_os_str(),
            "rollback".as_ref(),
            "--if-pending".as_ref(),
            generation.as_ref(),
        ];
        run("systemd-run", args, None)?;
        if run_status("systemctl", ["is-active", "--quiet", timer.as_str()])? {
            Ok(())
        } else {
            Err(Error::Command {
                program: format!("systemd-run {timer}"),
                stderr: crate::tr!("the timer is not active after starting it"),
            })
        }
    }

    fn disarm_guard(&self) -> Result<(), Error> {
        let timer = format!("{GUARD_UNIT}.timer");
        // Stopping a timer that already fired or never ran fails; what counts
        // is that it is not active afterwards.
        let _ = run_status("systemctl", ["stop", timer.as_str()]);
        if run_status("systemctl", ["is-active", "--quiet", timer.as_str()])? {
            Err(Error::Command {
                program: format!("systemctl stop {timer}"),
                stderr: crate::tr!("the timer is still active"),
            })
        } else {
            Ok(())
        }
    }
}

/// Checks a batch with `nft --check` inside a new network namespace, so it
/// works without root (through a user namespace) and never touches the host.
///
/// # Errors
/// [`Error::Command`] with nft's message when the batch is refused, or when
/// user namespaces are disabled for a non-root caller.
pub fn check_ruleset(batch: &str) -> Result<(), Error> {
    let namespace = if is_root()? {
        "--net"
    } else {
        "--net --map-root-user"
    };
    let mut args: Vec<&str> = namespace.split(' ').collect();
    args.extend(["--", "nft", "--check", "-f", "-"]);
    run("unshare", args, Some(batch)).map(drop)
}

/// Whether this process runs as root.
///
/// # Errors
/// [`Error::Io`] when `/proc/self` cannot be read.
pub fn is_root() -> Result<bool, Error> {
    let metadata = fs::metadata("/proc/self")
        .map_err(|e| Error::io(crate::tr!("reading {path}", path = "/proc/self"), e))?;
    Ok(metadata.uid() == 0)
}

/// Runs `program` with `args`, feeding it `stdin`, and returns its standard output.
///
/// # Errors
/// [`Error::Command`] when it cannot start, exits with failure (its standard
/// error is in the message) or prints more than 16 MiB.
pub fn run<I, S>(program: &str, args: I, stdin: Option<&str>) -> Result<String, Error>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let output = spawn(program, args, stdin)?;
    if !output.status.success() {
        return Err(Error::Command {
            program: program.to_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    if output.stdout.len() > MAX_OUTPUT_BYTES {
        return Err(Error::Command {
            program: program.to_owned(),
            stderr: crate::tr!("printed more output than expected"),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Runs `program` and reports only whether it succeeded.
///
/// # Errors
/// [`Error::Command`] when it cannot start.
pub fn run_status<I, S>(program: &str, args: I) -> Result<bool, Error>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    Ok(spawn(program, args, None)?.status.success())
}

fn spawn<I, S>(program: &str, args: I, stdin: Option<&str>) -> Result<std::process::Output, Error>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let start_error = |e: std::io::Error| Error::Command {
        program: program.to_owned(),
        stderr: crate::tr!("could not start: {error}", error = e),
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "this is the owner every caller goes through"
    )]
    let mut command = Command::new(program);
    command
        .args(args)
        .env("LC_ALL", "C.UTF-8")
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().map_err(start_error)?;
    if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
        // Written from a thread so a child that prints before reading all of
        // its input cannot fill a pipe and stall both sides.
        let writer = std::thread::spawn({
            let text = text.to_owned();
            move || pipe.write_all(text.as_bytes())
        });
        let output = child.wait_with_output().map_err(start_error)?;
        let written = writer.join().map_err(|_| Error::Command {
            program: program.to_owned(),
            stderr: crate::tr!("writing its input panicked"),
        })?;
        // A child that exits early closes the pipe; its exit status says why.
        if let Err(error) = written
            && output.status.success()
        {
            return Err(start_error(error));
        }
        return Ok(output);
    }
    child.wait_with_output().map_err(start_error)
}
