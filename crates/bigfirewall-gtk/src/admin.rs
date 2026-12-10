//! Changes that need root go through `pkexec` to the installed `bigfirewall`
//! command, the same one people run in a terminal; the polkit action
//! `org.communitybig.bigfirewall.manage` asks for an administrator password.
//! An apply keeps its root process until the person answers, so keeping or
//! undoing the change needs no second password inside the countdown.

use adw::prelude::*;
use adw::{gio, glib};
use bigfirewall_core::tr;

const PKEXEC: &str = "/usr/bin/pkexec";
const COMMAND: &str = "/usr/bin/bigfirewall";
/// pkexec's exit status when the person dismissed the password dialog.
const DISMISSED: i32 = 126;
/// The answer `bigfirewall apply --from-stdin` takes as keep in every language.
const KEEP_ANSWER: &str = "yes\n";
/// Any other line undoes the change.
const UNDO_ANSWER: &str = "no\n";
/// More than any message the command writes before it exits.
const MAX_ERROR_BYTES: usize = 64 * 1024;

/// Why a privileged command did not succeed.
#[derive(Debug)]
pub enum AdminError {
    /// The person closed the password dialog: nothing changed, nothing to report.
    Dismissed,
    /// The command ran and failed, or could not start; the text says why.
    Failed(String),
}

/// Runs `bigfirewall ARGS` as root and returns its standard output.
///
/// # Errors
/// [`AdminError::Dismissed`] when the password dialog was closed;
/// [`AdminError::Failed`] with the command's own message otherwise.
pub async fn run_as_admin(args: &[&str]) -> Result<String, AdminError> {
    let process = spawn(
        args,
        gio::SubprocessFlags::STDOUT_PIPE | gio::SubprocessFlags::STDERR_PIPE,
    )?;
    let (stdout, stderr) = process
        .communicate_utf8_future(None)
        .await
        .map_err(|e| AdminError::Failed(e.to_string()))?;
    if process.is_successful() {
        return Ok(stdout.map(|s| s.to_string()).unwrap_or_default());
    }
    Err(failure(
        &process,
        args,
        stderr.as_deref().map(str::to_owned).unwrap_or_default(),
    ))
}

/// A `bigfirewall apply --from-stdin` that loaded the window's rules and waits,
/// as root, for the answer on its standard input. It undoes the change on its
/// own a few seconds before the guard would.
pub struct PendingApply {
    process: gio::Subprocess,
}

const APPLY: [&str; 2] = ["apply", "--from-stdin"];

impl PendingApply {
    /// Applies `config` (the text of `firewall.toml`) and returns once the
    /// rules are loaded and wait for the answer.
    ///
    /// # Errors
    /// [`AdminError::Dismissed`] when the password dialog was closed;
    /// [`AdminError::Failed`] when the rules were refused or not loaded.
    pub async fn start(config: &str) -> Result<Self, AdminError> {
        let process = spawn(
            &APPLY,
            gio::SubprocessFlags::STDIN_PIPE
                | gio::SubprocessFlags::STDOUT_PIPE
                | gio::SubprocessFlags::STDERR_PIPE,
        )?;
        let pending = Self { process };
        let mut input = config.as_bytes().to_vec();
        input.push(0);
        let sent = pending
            .stdin()
            .write_all_future(input, glib::Priority::DEFAULT)
            .await;
        // The first line says the rules are loaded; no line means the command
        // ended, and its exit status and message say why.
        let stdout = gio::DataInputStream::new(&pending.stdout());
        // Dropping the reader must leave the pipe open: the command still
        // reports how the change ended, and a closed pipe would fail it.
        stdout.set_close_base_stream(false);
        let loaded = stdout.read_line_utf8_future(glib::Priority::DEFAULT).await;
        match (sent, loaded) {
            (Ok(_), Ok(Some(_))) => Ok(pending),
            _ => match pending.finished().await {
                Ok(()) => Err(failure(&pending.process, &APPLY, String::new())),
                Err(error) => Err(error),
            },
        }
    }

    /// Keeps the change when `keep`, else undoes it, and waits for the command.
    ///
    /// # Errors
    /// [`AdminError::Failed`] when the command fails.
    pub async fn answer(&self, keep: bool) -> Result<(), AdminError> {
        let line = if keep { KEEP_ANSWER } else { UNDO_ANSWER };
        // A command that already undid the change on its own has closed its
        // input; its exit status, read next, tells what happened.
        let _sent = self
            .stdin()
            .write_all_future(line.as_bytes(), glib::Priority::DEFAULT)
            .await;
        self.finished().await
    }

    /// Returns when the command has exited, whatever its status.
    pub async fn exited(&self) {
        let _exited = self.process.wait_future().await;
    }

    /// Waits until the command exits.
    ///
    /// # Errors
    /// [`AdminError::Dismissed`] when the password dialog was closed;
    /// [`AdminError::Failed`] with the command's message when it failed.
    pub async fn finished(&self) -> Result<(), AdminError> {
        self.process
            .wait_future()
            .await
            .map_err(|e| AdminError::Failed(e.to_string()))?;
        if self.process.is_successful() {
            return Ok(());
        }
        let stderr = self
            .process
            .stderr_pipe()
            .expect("the process was started with STDERR_PIPE");
        let message = match stderr
            .read_all_future(vec![0; MAX_ERROR_BYTES], glib::Priority::DEFAULT)
            .await
        {
            Ok((mut bytes, length, _)) => {
                bytes.truncate(length);
                String::from_utf8_lossy(&bytes).into_owned()
            }
            Err((_, error)) => error.to_string(),
        };
        Err(failure(&self.process, &APPLY, message))
    }

    fn stdin(&self) -> gio::OutputStream {
        self.process
            .stdin_pipe()
            .expect("the process was started with STDIN_PIPE")
    }

    fn stdout(&self) -> gio::InputStream {
        self.process
            .stdout_pipe()
            .expect("the process was started with STDOUT_PIPE")
    }
}

fn spawn(args: &[&str], flags: gio::SubprocessFlags) -> Result<gio::Subprocess, AdminError> {
    let mut argv = vec![PKEXEC, COMMAND];
    argv.extend_from_slice(args);
    let argv: Vec<&std::ffi::OsStr> = argv.iter().map(std::ffi::OsStr::new).collect();
    gio::Subprocess::newv(&argv, flags).map_err(|e| {
        AdminError::Failed(tr!(
            "Could not start {program}: {error}",
            program = PKEXEC,
            error = e
        ))
    })
}

/// The error of a process that exited unsuccessfully, from its standard error.
fn failure(process: &gio::Subprocess, args: &[&str], stderr: String) -> AdminError {
    if process.has_exited() && process.exit_status() == DISMISSED {
        return AdminError::Dismissed;
    }
    let message = stderr.trim();
    AdminError::Failed(if message.is_empty() {
        tr!(
            "The command “bigfirewall {command}” failed.",
            command = args.join(" ")
        )
    } else {
        message.to_owned()
    })
}
