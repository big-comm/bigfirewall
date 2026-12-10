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
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc;
use std::time::{Duration, SystemTime};

use bigfirewall_core::Error;
use bigfirewall_core::apply::{self, Paths, Settled};
use bigfirewall_core::config::{self, DEFAULT_CONFIG, Source};
use bigfirewall_core::ruleset;
use bigfirewall_core::store::Store;
use bigfirewall_core::system::{self, LiveSystem, System};

const USAGE: &str = "usage: bigfirewall <command>

Commands:
  init              write /etc/bigfirewall/firewall.toml with desktop defaults
  check [dir]       validate the configuration (or the one in dir) and test it without applying
  compile [dir]     print the nftables the configuration (or the one in dir) becomes
  apply [--no-wait] load the configuration; the previous rules come back unless confirmed
  confirm           keep the rules that wait for confirmation
  rollback          bring back the confirmed rules now
  restore <n>       load generation <n> again, waiting for confirmation
  status            show what is loaded and what waits for confirmation
  history           list stored generations
  safe              load the safe rules until a change is confirmed
  refresh-lan       update the local network after a network change
  reload            load again what should run (after nftables.service replaced the rules)
  boot              load the confirmed rules (run by bigfirewall.service)";

/// Answer that keeps an applied change.
const KEEP_ANSWER: &str = "yes";
/// The prompt gives up this long before the guard fires, so the command line
/// undoes the change itself and reports it.
const PROMPT_MARGIN_SECONDS: u32 = 3;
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
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match run(&words) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("bigfirewall: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(words: &[&str]) -> Result<ExitCode, Error> {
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
        ["confirm"] => {
            require_root("confirm")?;
            let generation = apply::confirm(&paths, &live()?, None)?;
            println!("Kept generation {generation}; it loads at boot from now on.");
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
            println!(
                "Generation {generation} is loaded. Run “bigfirewall confirm” within {} seconds to keep it.",
                apply::RESTORE_GUARD_SECONDS
            );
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
            println!(
                "The safe rules are loaded: only answers, ping, containers, virtual machines and SSH from private networks come in."
            );
            println!(
                "They load at every boot until you confirm a change: “bigfirewall restore <n>” then “bigfirewall confirm” (“bigfirewall history” lists the generations)."
            );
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
            println!("{USAGE}");
            Ok(ExitCode::SUCCESS)
        }
        _ => {
            eprintln!("{USAGE}");
            Ok(ExitCode::from(2))
        }
    }
}

/// The program the guard runs: the installed path when this is the installed
/// command, else this file (a development build).
fn guard_executable() -> Result<PathBuf, Error> {
    let running =
        std::env::current_exe().map_err(|e| Error::io("finding the bigfirewall executable", e))?;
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
        .map_err(|_| Error::State(format!("“{text}” is not a generation number")))
}

fn require_root(command: &str) -> Result<(), Error> {
    if system::is_root()? {
        Ok(())
    } else {
        Err(Error::State(format!(
            "changing the firewall needs root: sudo bigfirewall {command}"
        )))
    }
}

fn init(paths: &Paths) -> Result<ExitCode, Error> {
    require_root("init")?;
    fs::create_dir_all(&paths.config)
        .map_err(|e| Error::io(format!("creating {}", paths.config.display()), e))?;
    let path = config::config_path(&paths.config);
    let mut file = match OpenOptions::new().write(true).create_new(true).open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            return Err(Error::State(format!(
                "{} already exists; it was left as it is",
                path.display()
            )));
        }
        Err(e) => return Err(Error::io(format!("creating {}", path.display()), e)),
    };
    file.write_all(DEFAULT_CONFIG.as_bytes())
        .map_err(|e| Error::io(format!("writing {}", path.display()), e))?;
    println!(
        "Wrote {}. Review it, then run “sudo bigfirewall apply”.",
        path.display()
    );
    Ok(ExitCode::SUCCESS)
}

fn check(config_dir: &Path, system: &dyn System) -> Result<ExitCode, Error> {
    let prepared = apply::prepare(config_dir, system)?;
    let config = &prepared.config;
    println!(
        "The configuration is valid and the kernel accepts it: {} rules, {} sets, {} raw blocks.",
        config.rules.len(),
        config.sets.len(),
        config.raw.len()
    );
    Ok(ExitCode::SUCCESS)
}

fn compile(config_dir: &Path, system: &dyn System) -> Result<ExitCode, Error> {
    let source = Source::read(config_dir)?;
    let config = source.parse(config_dir)?;
    print!(
        "{}",
        ruleset::loadable(&ruleset::ruleset(&config), &system.lan()?)
    );
    Ok(ExitCode::SUCCESS)
}

fn apply_change(paths: &Paths, system: &dyn System, wait: bool) -> Result<ExitCode, Error> {
    require_root("apply")?;
    let prepared = apply::prepare(&paths.config, system)?;
    let generation = apply::apply(paths, system, &prepared)?;
    let seconds = prepared.config.guard_timeout;
    println!(
        "Generation {generation} is loaded. The previous rules come back in {seconds} seconds unless you keep it."
    );
    if remote_session() {
        println!(
            "You are connected remotely: open a new connection and run “sudo bigfirewall confirm” there. If it cannot connect, the change undoes itself."
        );
        return Ok(ExitCode::SUCCESS);
    }
    if !wait || !io::stdin().is_terminal() {
        println!("Keep it with “bigfirewall confirm”, or undo it with “bigfirewall rollback”.");
        return Ok(ExitCode::SUCCESS);
    }
    print!("Type “{KEEP_ANSWER}” to keep it: ");
    io::stdout()
        .flush()
        .map_err(|e| Error::io("writing the prompt", e))?;
    let deadline = Duration::from_secs(u64::from(seconds.saturating_sub(PROMPT_MARGIN_SECONDS)));
    match answer_within(deadline) {
        Some(answer) if answer.trim() == KEEP_ANSWER => {
            let kept = apply::confirm(paths, system, Some(generation))?;
            println!("Kept generation {kept}; it loads at boot from now on.");
            Ok(ExitCode::SUCCESS)
        }
        Some(_) => {
            println!("Undoing the change.");
            rollback(paths, system, Some(generation))
        }
        None => {
            println!("\nNo answer in time; undoing the change.");
            rollback(paths, system, Some(generation))
        }
    }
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
            println!("Nothing waits for confirmation; the running rules stay.");
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn report_settled(settled: &Settled) -> ExitCode {
    match settled {
        Settled::Confirmed(generation) => {
            println!("The confirmed rules (generation {generation}) are loaded.");
        }
        Settled::Safe => println!("The safe rules are loaded (safe mode is on)."),
        Settled::Removed => {
            println!("No rules were ever confirmed, so the bigfirewall rules were removed.");
        }
        Settled::SafeAfterFailure(error) => {
            eprintln!("The confirmed rules could not be loaded, so the safe rules are: {error}");
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

fn status(paths: &Paths, system: &dyn System) -> Result<ExitCode, Error> {
    let state = apply::status(paths, system)?;
    println!(
        "Rules loaded: {}",
        if state.table_loaded { "yes" } else { "no" }
    );
    match state.confirmed {
        Some(generation) => println!("Loaded at boot: generation {generation}"),
        None => println!("Loaded at boot: nothing (no change was confirmed yet)"),
    }
    match state.pending {
        Some(generation) => println!(
            "Waiting for confirmation: generation {generation} (“bigfirewall confirm” keeps it, “bigfirewall rollback” undoes it)"
        ),
        None => println!("Waiting for confirmation: nothing"),
    }
    if state.safe_mode {
        println!("Safe mode: on; the safe rules load at boot until a change is confirmed");
    }
    Ok(ExitCode::SUCCESS)
}

fn history(paths: &Paths) -> Result<ExitCode, Error> {
    let store = Store::new(paths.state.clone());
    let (confirmed, pending) = (store.confirmed()?, store.pending()?);
    let generations = store.generations()?;
    if generations.is_empty() {
        println!("No generations yet: “sudo bigfirewall apply” stores the first.");
    }
    let now = SystemTime::now();
    for generation in generations.iter().rev() {
        let mark = if Some(generation.number) == pending {
            "  waiting for confirmation"
        } else if Some(generation.number) == confirmed {
            "  loaded at boot"
        } else {
            ""
        };
        let age = now.duration_since(generation.created).unwrap_or_default();
        println!("{:>5}  {}{mark}", generation.number, ago(age));
    }
    Ok(ExitCode::SUCCESS)
}

fn ago(age: Duration) -> String {
    let seconds = age.as_secs();
    let (amount, unit) = match seconds {
        0..60 => (seconds, "s"),
        60..3600 => (seconds / 60, "min"),
        3600..86_400 => (seconds / 3600, "h"),
        _ => (seconds / 86_400, "d"),
    };
    format!("{amount} {unit} ago")
}

fn boot(paths: &Paths, system: &dyn System) -> Result<ExitCode, Error> {
    let cmdline =
        fs::read_to_string("/proc/cmdline").map_err(|e| Error::io("reading /proc/cmdline", e))?;
    let safe = cmdline
        .split_whitespace()
        .any(|word| word == SAFE_BOOT_WORD);
    if safe {
        println!("{SAFE_BOOT_WORD} is on the kernel command line.");
    }
    Ok(report_settled(&apply::boot(paths, system, safe)?))
}
