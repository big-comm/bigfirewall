//! `bigfirewall`: the command line to check, apply, confirm and undo firewall
//! changes, and the entry point of the boot service, the guard timer and the
//! NetworkManager hook.

#![deny(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc;
use std::time::{Duration, SystemTime};

use bigfirewall_core::apply::{self, Paths, Settled};
use bigfirewall_core::config::{self, DEFAULT_CONFIG, MAX_CONFIG_BYTES, Source};
use bigfirewall_core::ruleset;
use bigfirewall_core::store::Store;
use bigfirewall_core::system::{self, LiveSystem, System};
use bigfirewall_core::translation;
use bigfirewall_core::{Error, ntr, tr};

fn usage() -> String {
    tr!("usage: bigfirewall COMMAND

Commands:
  init              write /etc/bigfirewall/firewall.toml with desktop defaults
  check [dir]       validate the configuration (or the one in dir) and test it without applying
  compile [dir]     print the nftables the configuration (or the one in dir) becomes
  apply [--no-wait] load the configuration; the previous rules come back unless confirmed
  apply --from-stdin  validate the firewall.toml given on standard input, write it and load it
  confirm           keep the rules that wait for confirmation
  rollback          bring back the confirmed rules now
  restore <n>       load generation <n> again, waiting for confirmation
  status            show what is loaded and what waits for confirmation
  history           list stored generations
  safe              load the safe rules until a change is confirmed
  refresh-lan       update the local network after a network change
  reload            load again what should run (after nftables.service replaced the rules)
  boot              load the confirmed rules (run by bigfirewall.service)")
}

/// Answer that keeps an applied change in every language, beside its translation.
const KEEP_ANSWER: &str = "yes";
/// The prompt gives up this long before the guard fires, so the command line
/// undoes the change itself and reports it.
const PROMPT_MARGIN_SECONDS: u32 = 3;
/// The commands the window runs through pkexec.
const WINDOW_COMMANDS: [&[&str]; 3] = [&["apply", "--from-stdin"], &["confirm"], &["rollback"]];
/// Kernel command line word that makes boot load the safe rules.
const SAFE_BOOT_WORD: &str = "bigfirewall.safe=1";
/// Where the package installs the command. The guard runs this path, which an
/// upgrade replaces, rather than the running file, which it deletes.
const INSTALLED_EXECUTABLE: &str = "/usr/bin/bigfirewall";
/// Processes that serve a remote login: an answer typed through them travels
/// over the connection the change may have cut, so it proves nothing.
const REMOTE_LOGIN_PROCESSES: [&str; 3] = ["sshd", "sshd-session", "mosh-server"];
/// Ancestors walked before giving up; real process trees are far shallower.
const MAX_ANCESTORS: usize = 64;

fn main() -> ExitCode {
    // SAFETY: the first statement of main; no other thread exists yet.
    if let Err(error) = unsafe { translation::init_translation() } {
        say_error(&format!("bigfirewall: {error}"));
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match run(&words) {
        Ok(code) => code,
        Err(error) => {
            say_error(&format!("bigfirewall: {error}"));
            ExitCode::FAILURE
        }
    }
}

fn run(words: &[&str]) -> Result<ExitCode, Error> {
    // The polkit action covers any arguments; through pkexec only what the
    // window runs is allowed, so a caller cannot point a root `check` or
    // `compile` at a directory of its own (with links to files only root reads).
    if !allowed_from(std::env::var_os("PKEXEC_UID").is_some(), words) {
        return Err(Error::State(tr!(
            "through pkexec only “apply --from-stdin”, “confirm” and “rollback” run"
        )));
    }
    let paths = Paths::installed();
    let live = || -> Result<LiveSystem, Error> {
        Ok(LiveSystem {
            executable: guard_executable()?,
        })
    };
    match words {
        ["init"] => init(&paths),
        ["check"] => check(&paths.config, &live()?),
        ["check", dir] => check(Path::new(dir), &live()?),
        ["compile"] => compile(&paths.config, &live()?),
        ["compile", dir] => compile(Path::new(dir), &live()?),
        ["apply"] => apply_change(&paths, &live()?, true),
        ["apply", "--no-wait"] => apply_change(&paths, &live()?, false),
        ["apply", "--from-stdin"] => apply_from_stdin(&paths, &live()?),
        ["confirm"] => {
            require_root("confirm")?;
            let generation = apply::confirm(&paths, &live()?, None)?;
            say(&tr!(
                "Kept generation {generation}; it loads at boot from now on.",
                generation = generation
            ));
            Ok(ExitCode::SUCCESS)
        }
        ["rollback"] => rollback(&paths, &live()?, None),
        ["rollback", "--if-pending", generation] => {
            rollback(&paths, &live()?, Some(number(generation)?))
        }
        ["restore", generation] => {
            require_root("restore")?;
            let generation = number(generation)?;
            apply::restore(&paths, &live()?, generation)?;
            say(&tr!(
                "Generation {generation} is loaded. Run “bigfirewall confirm” within {seconds} seconds to keep it.",
                generation = generation,
                seconds = apply::RESTORE_GUARD_SECONDS
            ));
            Ok(ExitCode::SUCCESS)
        }
        ["status"] => {
            require_root("status")?;
            status(&paths, &live()?)
        }
        ["history"] => history(&paths),
        ["safe"] => {
            require_root("safe")?;
            apply::safe_mode(&paths, &live()?)?;
            say(&tr!(
                "The safe rules are loaded: only answers, ping, containers, virtual machines and SSH from private networks come in."
            ));
            say(&tr!(
                "They load at every boot until you confirm a change: “bigfirewall restore <n>” then “bigfirewall confirm” (“bigfirewall history” lists the generations)."
            ));
            Ok(ExitCode::SUCCESS)
        }
        ["refresh-lan"] => {
            require_root("refresh-lan")?;
            apply::refresh_lan(&paths, &live()?)?;
            Ok(ExitCode::SUCCESS)
        }
        ["reload"] => {
            require_root("reload")?;
            apply::reload(&paths, &live()?)?;
            Ok(ExitCode::SUCCESS)
        }
        ["boot"] => boot(&paths, &live()?),
        ["help" | "--help" | "-h"] => {
            say(&usage());
            Ok(ExitCode::SUCCESS)
        }
        _ => {
            say_error(&usage());
            Ok(ExitCode::from(2))
        }
    }
}

/// Writes `text` to standard output now. A reader that went away (a closed
/// window, `| head`) is ignored: a report must never stop the command from
/// keeping or undoing a change.
fn write_out(text: &str) {
    let mut stdout = io::stdout().lock();
    let _gone = stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush());
}

fn say(line: &str) {
    write_out(&format!("{line}\n"));
}

/// [`say`] for standard error.
fn say_error(line: &str) {
    let _gone = writeln!(io::stderr().lock(), "{line}");
}

/// Whether `words` may run, `through_pkexec` or otherwise.
fn allowed_from(through_pkexec: bool, words: &[&str]) -> bool {
    !through_pkexec || WINDOW_COMMANDS.contains(&words)
}

/// The program the guard runs: the installed path when this is the installed
/// command, else this file (a development build).
fn guard_executable() -> Result<PathBuf, Error> {
    let running = std::env::current_exe()
        .map_err(|e| Error::io(tr!("finding the bigfirewall executable"), e))?;
    let installed = Path::new(INSTALLED_EXECUTABLE);
    if running.parent() == installed.parent() {
        Ok(installed.to_path_buf())
    } else {
        Ok(running)
    }
}

/// Whether this command runs under a remote login, found by walking the
/// parent processes (sudo drops `SSH_CONNECTION`). Unknown counts as remote.
fn remote_session() -> bool {
    let mut pid = std::process::id();
    for _ in 0..MAX_ANCESTORS {
        let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
            return true;
        };
        let field = |key: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .map(str::trim)
        };
        if field("Name:").is_some_and(|name| REMOTE_LOGIN_PROCESSES.contains(&name)) {
            return true;
        }
        match field("PPid:").and_then(|ppid| ppid.parse().ok()) {
            Some(0 | 1) => return false,
            Some(parent) => pid = parent,
            None => return true,
        }
    }
    true
}

fn number(text: &str) -> Result<u64, Error> {
    text.parse()
        .map_err(|_| Error::State(tr!("“{text}” is not a generation number", text = text)))
}

fn require_root(command: &str) -> Result<(), Error> {
    if system::is_root()? {
        Ok(())
    } else {
        Err(Error::State(tr!(
            "this command needs root: sudo bigfirewall {command}",
            command = command
        )))
    }
}

fn init(paths: &Paths) -> Result<ExitCode, Error> {
    require_root("init")?;
    fs::create_dir_all(&paths.config)
        .map_err(|e| Error::io(tr!("creating {path}", path = paths.config.display()), e))?;
    let path = config::config_path(&paths.config);
    let mut file = match OpenOptions::new().write(true).create_new(true).open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            return Err(Error::State(tr!(
                "{path} already exists; it was left as it is",
                path = path.display()
            )));
        }
        Err(e) => return Err(Error::io(tr!("creating {path}", path = path.display()), e)),
    };
    file.write_all(DEFAULT_CONFIG.as_bytes())
        .map_err(|e| Error::io(tr!("writing {path}", path = path.display()), e))?;
    say(&tr!(
        "Wrote {path}. Review it, then run “sudo bigfirewall apply”.",
        path = path.display()
    ));
    Ok(ExitCode::SUCCESS)
}

fn check(config_dir: &Path, system: &dyn System) -> Result<ExitCode, Error> {
    let prepared = apply::prepare(config_dir, system)?;
    let config = &prepared.config;
    say(&tr!(
        "The configuration is valid and the kernel accepts it."
    ));
    say(&tr!(
        "Rules: {rules} · Sets: {sets} · Raw blocks: {raw}",
        rules = config.rules.len(),
        sets = config.sets.len(),
        raw = config.raw.len()
    ));
    Ok(ExitCode::SUCCESS)
}

fn compile(config_dir: &Path, system: &dyn System) -> Result<ExitCode, Error> {
    let source = Source::read(config_dir)?;
    let config = source.parse(config_dir)?;
    write_out(&ruleset::loadable(
        &ruleset::ruleset(&config),
        &system.lan()?,
    ));
    Ok(ExitCode::SUCCESS)
}

fn apply_change(paths: &Paths, system: &dyn System, wait: bool) -> Result<ExitCode, Error> {
    require_root("apply")?;
    let prepared = apply::prepare(&paths.config, system)?;
    let generation = apply::apply(paths, system, &prepared)?;
    let seconds = prepared.config.guard_timeout;
    print_loaded(generation, seconds);
    if remote_session() {
        say(&tr!(
            "You are connected remotely: open a new connection and run “sudo bigfirewall confirm” there. If it cannot connect, the change undoes itself."
        ));
        return Ok(ExitCode::SUCCESS);
    }
    if !wait || !io::stdin().is_terminal() {
        print_keep_hint();
        return Ok(ExitCode::SUCCESS);
    }
    // Translators: the word a person types to keep new firewall rules.
    let answer_word = tr!("yes");
    write_out(&tr!("Type “{answer}” to keep it: ", answer = answer_word));
    settle_by_answer(paths, system, generation, seconds, &answer_word)
}

/// Keeps `generation` when the next line of standard input is the keep word
/// in time, and undoes it otherwise.
fn settle_by_answer(
    paths: &Paths,
    system: &dyn System,
    generation: u64,
    seconds: u32,
    answer_word: &str,
) -> Result<ExitCode, Error> {
    let deadline = Duration::from_secs(u64::from(seconds.saturating_sub(PROMPT_MARGIN_SECONDS)));
    match answer_within(deadline) {
        Some(answer) if [answer_word, KEEP_ANSWER].contains(&answer.trim()) => {
            let kept = apply::confirm(paths, system, Some(generation))?;
            say(&tr!(
                "Kept generation {generation}; it loads at boot from now on.",
                generation = kept
            ));
            Ok(ExitCode::SUCCESS)
        }
        Some(_) => {
            say(&tr!("Undoing the change."));
            rollback(paths, system, Some(generation))
        }
        None => {
            say(&format!(
                "\n{}",
                tr!("No answer in time; undoing the change.")
            ));
            rollback(paths, system, Some(generation))
        }
    }
}

/// The window's apply: the `firewall.toml` on standard input is validated and
/// checked like the file, written to the configuration directory, then loaded
/// waiting for confirmation. Raw blocks stay as they are in the directory.
///
/// The text ends at end of input, or at a NUL byte (TOML never holds one):
/// after a NUL the same input answers like the terminal prompt does, so the
/// window keeps or undoes the change without a second authorization.
fn apply_from_stdin(paths: &Paths, system: &dyn System) -> Result<ExitCode, Error> {
    require_root("apply")?;
    let mut bytes = Vec::new();
    io::stdin()
        .lock()
        .take(MAX_CONFIG_BYTES.saturating_add(1))
        .read_until(0, &mut bytes)
        .map_err(|e| Error::io(tr!("reading the standard input"), e))?;
    let answers_follow = bytes.last() == Some(&0);
    if answers_follow {
        bytes.pop();
    }
    let source = Source::with_config(&paths.config, bytes)?;
    let prepared = apply::prepare_source(&paths.config, source, system)?;
    let generation = apply::apply_and_save(paths, system, &prepared)?;
    let seconds = prepared.config.guard_timeout;
    print_loaded(generation, seconds);
    if !answers_follow {
        print_keep_hint();
        return Ok(ExitCode::SUCCESS);
    }
    settle_by_answer(paths, system, generation, seconds, KEEP_ANSWER)
}

fn print_loaded(generation: u64, seconds: u32) {
    say(&tr!(
        "Generation {generation} is loaded. The previous rules come back in {seconds} seconds unless you keep it.",
        generation = generation,
        seconds = seconds
    ));
}

fn print_keep_hint() {
    say(&tr!(
        "Keep it with “bigfirewall confirm”, or undo it with “bigfirewall rollback”."
    ));
}

/// A line from standard input, or none when `deadline` passes first. The
/// reading thread is left blocked on a timeout; the process exits soon after.
fn answer_within(deadline: Duration) -> Option<String> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        if io::stdin().lock().read_line(&mut line).is_ok() {
            let _ = sender.send(line);
        }
    });
    receiver.recv_timeout(deadline).ok()
}

fn rollback(paths: &Paths, system: &dyn System, only: Option<u64>) -> Result<ExitCode, Error> {
    require_root("rollback")?;
    match apply::rollback(paths, system, only)? {
        Some(settled) => Ok(report_settled(&settled)),
        None => {
            say(&tr!(
                "Nothing waits for confirmation; the running rules stay."
            ));
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn report_settled(settled: &Settled) -> ExitCode {
    match settled {
        Settled::Confirmed(generation) => {
            say(&tr!(
                "The confirmed rules (generation {generation}) are loaded.",
                generation = generation
            ));
        }
        Settled::Safe => say(&tr!("The safe rules are loaded (safe mode is on).")),
        Settled::Removed => {
            say(&tr!(
                "No rules were ever confirmed, so the bigfirewall rules were removed."
            ));
        }
        Settled::SafeAfterFailure(error) => {
            say_error(&tr!(
                "The confirmed rules could not be loaded, so the safe rules are: {error}",
                error = error
            ));
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

fn status(paths: &Paths, system: &dyn System) -> Result<ExitCode, Error> {
    let state = apply::status(paths, system)?;
    say(&if state.table_loaded {
        tr!("Rules loaded: yes")
    } else {
        tr!("Rules loaded: no")
    });
    match state.confirmed {
        Some(generation) => say(&tr!(
            "Loaded at boot: generation {generation}",
            generation = generation
        )),
        None => say(&tr!(
            "Loaded at boot: nothing (no change was confirmed yet)"
        )),
    }
    match state.pending {
        Some(generation) => say(&tr!(
            "Waiting for confirmation: generation {generation} (“bigfirewall confirm” keeps it, “bigfirewall rollback” undoes it)",
            generation = generation
        )),
        None => say(&tr!("Waiting for confirmation: nothing")),
    }
    if state.safe_mode {
        say(&tr!(
            "Safe mode: on; the safe rules load at boot until a change is confirmed"
        ));
    }
    Ok(ExitCode::SUCCESS)
}

fn history(paths: &Paths) -> Result<ExitCode, Error> {
    let store = Store::new(paths.state.clone());
    let (confirmed, pending) = (store.confirmed()?, store.pending()?);
    let generations = store.generations()?;
    if generations.is_empty() {
        say(&tr!(
            "No generations yet: “sudo bigfirewall apply” stores the first."
        ));
    }
    let now = SystemTime::now();
    for generation in generations.iter().rev() {
        let mark = if Some(generation.number) == pending {
            tr!("waiting for confirmation")
        } else if Some(generation.number) == confirmed {
            tr!("loaded at boot")
        } else {
            String::new()
        };
        let age = now.duration_since(generation.created).unwrap_or_default();
        say(&format!("{:>5}  {}  {mark}", generation.number, ago(age)));
    }
    Ok(ExitCode::SUCCESS)
}

fn ago(age: Duration) -> String {
    let seconds = age.as_secs();
    match seconds {
        0..60 => ntr!("{n} second ago", "{n} seconds ago", seconds, n = seconds),
        60..3600 => ntr!(
            "{n} minute ago",
            "{n} minutes ago",
            seconds / 60,
            n = seconds / 60
        ),
        3600..86_400 => ntr!(
            "{n} hour ago",
            "{n} hours ago",
            seconds / 3600,
            n = seconds / 3600
        ),
        _ => ntr!(
            "{n} day ago",
            "{n} days ago",
            seconds / 86_400,
            n = seconds / 86_400
        ),
    }
}

fn boot(paths: &Paths, system: &dyn System) -> Result<ExitCode, Error> {
    let cmdline = fs::read_to_string("/proc/cmdline")
        .map_err(|e| Error::io(tr!("reading {path}", path = "/proc/cmdline"), e))?;
    let safe = cmdline
        .split_whitespace()
        .any(|word| word == SAFE_BOOT_WORD);
    if safe {
        say(&tr!(
            "{word} is on the kernel command line.",
            word = SAFE_BOOT_WORD
        ));
    }
    Ok(report_settled(&apply::boot(paths, system, safe)?))
}

#[cfg(test)]
mod tests {
    use super::allowed_from;

    /// Guards: security refusal: through pkexec only the window's commands run.
    #[test]
    fn pkexec_allows_window_commands() {
        for words in [&["apply", "--from-stdin"][..], &["confirm"], &["rollback"]] {
            assert!(
                allowed_from(true, words),
                "{words:?} must run through pkexec"
            );
            assert!(
                allowed_from(false, words),
                "{words:?} must run through sudo"
            );
        }
        for words in [
            &["check", "/home/someone/x"][..],
            &["compile", "/home/someone/x"],
            &["check"],
            &["apply"],
            &["apply", "--from-stdin", "extra"],
            &["rollback", "--if-pending", "3"],
            &["restore", "1"],
            &["safe"],
            &["init"],
            &[],
        ] {
            assert!(
                !allowed_from(true, words),
                "{words:?} must be refused through pkexec"
            );
        }
        assert!(allowed_from(false, &["compile", "/etc/bigfirewall"]));
    }
}
