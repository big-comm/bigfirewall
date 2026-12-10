//! The guarded apply: a change is stored as a generation, a systemd timer that
//! brings the settled rules back is armed, and only then is the change loaded.
//! Confirming disarms the timer and makes the generation the one boot loads.
//!
//! The settled rules are what runs when nothing is pending: the safe rules while
//! safe mode is on, else the confirmed generation, else no bigfirewall table.
//! Every path that restores them falls back to the safe rules when reading or
//! loading fails, so a broken state never leaves unconfirmed rules running.
//!
//! Every function that changes state holds [`Store::lock`] for its whole run.

use std::path::{Path, PathBuf};

use crate::Error;
use crate::config::{Config, Source, safe_config};
use crate::lan::Lan;
use crate::ruleset::{self, TABLE};
use crate::store::Store;
use crate::system::System;

/// Seconds a restored generation waits for confirmation.
pub const RESTORE_GUARD_SECONDS: u32 = 60;

/// Where the configuration and the state live.
#[derive(Clone, Debug)]
pub struct Paths {
    /// Configuration directory (`firewall.toml`, `raw/`).
    pub config: PathBuf,
    /// State directory (generations and their pointers).
    pub state: PathBuf,
}

impl Paths {
    /// The installed locations.
    #[must_use]
    pub fn installed() -> Self {
        Self {
            config: PathBuf::from("/etc/bigfirewall"),
            state: PathBuf::from("/var/lib/bigfirewall"),
        }
    }
}

/// A configuration read, validated, compiled and checked by the kernel.
#[derive(Clone, Debug)]
pub struct Prepared {
    /// The text it was read from.
    pub source: Source,
    /// The validated configuration.
    pub config: Config,
    /// The compiled batch, without local network addresses.
    pub ruleset: String,
}

/// Reads, validates and compiles the configuration in `config_dir`, and has
/// the kernel check the result, with the current local network, in a
/// throwaway namespace.
///
/// # Errors
/// [`Error::Config`] for an invalid configuration, [`Error::Command`] when the
/// kernel refuses the batch or the local network cannot be read.
pub fn prepare(config_dir: &Path, system: &dyn System) -> Result<Prepared, Error> {
    prepare_source(config_dir, Source::read(config_dir)?, system)
}

/// [`prepare`] for a source read elsewhere, such as text the window edited;
/// `config_dir` names files in messages.
///
/// # Errors
/// As [`prepare`].
pub fn prepare_source(
    config_dir: &Path,
    source: Source,
    system: &dyn System,
) -> Result<Prepared, Error> {
    let config = source.parse(config_dir)?;
    let ruleset = ruleset::ruleset(&config);
    system.check(&ruleset::loadable(&ruleset, &system.lan()?))?;
    Ok(Prepared {
        source,
        config,
        ruleset,
    })
}

/// Stores `prepared` as a new generation, arms the guard and loads it. The
/// generation stays pending until [`confirm`]; otherwise the guard (or
/// [`rollback`]) brings back the settled rules.
///
/// # Errors
/// [`Error::State`] when another generation is still pending; any error from
/// storing, arming the guard or loading, after which the running rules are
/// the ones from before the call.
pub fn apply(paths: &Paths, system: &dyn System, prepared: &Prepared) -> Result<u64, Error> {
    apply_and_maybe_save(paths, system, prepared, false)
}

/// [`apply`] for a configuration edited elsewhere (the window): once it is
/// loaded, its `firewall.toml` replaces the one in the configuration
/// directory, durably, since the administrator may also edit it by hand.
/// Nothing is written when the apply is refused.
///
/// # Errors
/// As [`apply`], and [`Error::Io`] when writing the file fails; the guard
/// then undoes the change.
pub fn apply_and_save(
    paths: &Paths,
    system: &dyn System,
    prepared: &Prepared,
) -> Result<u64, Error> {
    apply_and_maybe_save(paths, system, prepared, true)
}

fn apply_and_maybe_save(
    paths: &Paths,
    system: &dyn System,
    prepared: &Prepared,
    save: bool,
) -> Result<u64, Error> {
    let store = Store::new(paths.state.clone());
    let _lock = store.lock()?;
    refuse_pending(&store)?;
    let generation = store.create(&prepared.source, &prepared.ruleset)?;
    let seconds = prepared.config.guard_timeout;
    guarded_load(&store, system, generation, seconds, &prepared.ruleset)?;
    if save {
        crate::store::write_atomic(
            &paths.config,
            crate::config::CONFIG_FILE,
            prepared.source.config.as_bytes(),
            true,
        )?;
    }
    Ok(generation)
}

/// Loads a stored generation again, guarded like [`apply`].
///
/// # Errors
/// [`Error::State`] when a generation is pending or `generation` does not
/// exist; errors from arming the guard or loading.
pub fn restore(paths: &Paths, system: &dyn System, generation: u64) -> Result<(), Error> {
    let store = Store::new(paths.state.clone());
    let _lock = store.lock()?;
    refuse_pending(&store)?;
    let stored = store.ruleset(generation)?;
    guarded_load(&store, system, generation, RESTORE_GUARD_SECONDS, &stored)
}

fn refuse_pending(store: &Store) -> Result<(), Error> {
    match store.pending()? {
        Some(pending) => Err(Error::State(crate::tr!(
            "generation {generation} still waits for confirmation: run “bigfirewall confirm” to keep it or “bigfirewall rollback” to undo it",
            generation = pending
        ))),
        None => Ok(()),
    }
}

/// Marks `generation` pending, arms the guard, then loads `ruleset` with the
/// local network as it is now. On failure the pending mark is cleared; a guard
/// left armed then finds nothing pending.
fn guarded_load(
    store: &Store,
    system: &dyn System,
    generation: u64,
    seconds: u32,
    ruleset: &str,
) -> Result<(), Error> {
    store.set_pending(Some(generation))?;
    if let Err(error) = system.arm_guard(generation, seconds) {
        let _ = store.set_pending(None);
        return Err(error);
    }
    if let Err(error) = system.load(&ruleset::loadable(ruleset, &lan_or_link_local(system))) {
        let _ = store.set_pending(None);
        let _ = system.disarm_guard();
        return Err(error);
    }
    Ok(())
}

/// Keeps the pending generation: boot loads it from now on, and safe mode ends.
/// `expected` names the generation the caller applied, so a confirmation never
/// keeps one another process applied in between.
///
/// # Errors
/// [`Error::State`] when nothing is pending or another generation is;
/// [`Error::Io`] when the state cannot be written; [`Error::Command`] when the
/// guard is still active (the state is already confirmed, and the guard's
/// rollback then finds nothing pending).
pub fn confirm(paths: &Paths, system: &dyn System, expected: Option<u64>) -> Result<u64, Error> {
    let store = Store::new(paths.state.clone());
    let _lock = store.lock()?;
    let generation = store
        .pending()?
        .ok_or_else(|| Error::State(crate::tr!("nothing waits for confirmation")))?;
    if let Some(expected) = expected
        && expected != generation
    {
        return Err(Error::State(crate::tr!(
            "generation {generation} waits for confirmation, not {expected}; check “bigfirewall status”",
            generation = generation,
            expected = expected
        )));
    }
    store.set_confirmed(generation)?;
    store.set_safe_mode(false)?;
    store.set_pending(None)?;
    system.disarm_guard()?;
    Ok(generation)
}

/// The rules that run when nothing is pending, as loaded.
#[derive(Debug)]
pub enum Settled {
    /// The confirmed generation.
    Confirmed(u64),
    /// The safe rules, because safe mode is on.
    Safe,
    /// No bigfirewall table: no generation was ever confirmed.
    Removed,
    /// The safe rules, because the state could not be read or the settled
    /// rules failed to load.
    SafeAfterFailure(Error),
}

/// Brings back the settled rules if a generation is pending, or only if `only`
/// is the pending one (the guard names the generation it was armed for).
/// Returns `None` when nothing was pending.
///
/// # Errors
/// When even the safe rules fail to load (the generation then stays pending),
/// or the state cannot be read or written.
pub fn rollback(
    paths: &Paths,
    system: &dyn System,
    only: Option<u64>,
) -> Result<Option<Settled>, Error> {
    let store = Store::new(paths.state.clone());
    let _lock = store.lock()?;
    let Some(pending) = store.pending()? else {
        return Ok(None);
    };
    if only.is_some_and(|wanted| wanted != pending) {
        return Ok(None);
    }
    let settled = load_settled(&store, system)?;
    store.set_pending(None)?;
    system.disarm_guard()?;
    Ok(Some(settled))
}

fn load_settled(store: &Store, system: &dyn System) -> Result<Settled, Error> {
    match try_load_settled(store, system) {
        Ok(settled) => Ok(settled),
        Err(error) => {
            load_safe(system)?;
            Ok(Settled::SafeAfterFailure(error))
        }
    }
}

fn try_load_settled(store: &Store, system: &dyn System) -> Result<Settled, Error> {
    if store.safe_mode()? {
        load_safe(system)?;
        return Ok(Settled::Safe);
    }
    match store.confirmed()? {
        Some(generation) => {
            let stored = store.ruleset(generation)?;
            system.load(&ruleset::loadable(&stored, &lan_or_link_local(system)))?;
            Ok(Settled::Confirmed(generation))
        }
        None => {
            system.load(&format!("destroy table inet {TABLE}\n"))?;
            Ok(Settled::Removed)
        }
    }
}

/// The local network, or only IPv6 link-local when the interfaces cannot be
/// read: loading rules must not fail on it, and the narrower set only makes
/// local-network rules stricter until the next refresh.
fn lan_or_link_local(system: &dyn System) -> Lan {
    system.lan().unwrap_or_else(|_| Lan::link_local_only())
}

/// Loads the rules at boot: the safe rules when `safe` is set, else the
/// settled rules. A generation pending before the reboot was never confirmed
/// and is dropped.
///
/// # Errors
/// Only when even the safe rules fail to load.
pub fn boot(paths: &Paths, system: &dyn System, safe: bool) -> Result<Settled, Error> {
    let store = Store::new(paths.state.clone());
    // Nothing else of bigfirewall runs this early, and a read-only or damaged
    // state directory must not stop the rules from loading.
    let _lock = store.lock().ok();
    let _ = store.set_pending(None);
    if safe {
        load_safe(system)?;
        return Ok(Settled::Safe);
    }
    load_settled(&store, system)
}

/// Loads again what should be running, after another program replaced the
/// ruleset (`nftables.service` starting with `flush ruleset`): the pending
/// generation while its guard runs, else the settled rules.
///
/// # Errors
/// When the pending generation fails to load, or even the safe rules do.
pub fn reload(paths: &Paths, system: &dyn System) -> Result<(), Error> {
    let store = Store::new(paths.state.clone());
    let _lock = store.lock()?;
    match store.pending()? {
        Some(generation) => {
            let stored = store.ruleset(generation)?;
            system.load(&ruleset::loadable(&stored, &lan_or_link_local(system)))
        }
        None => load_settled(&store, system).map(drop),
    }
}

/// Turns safe mode on: the safe rules run now and at every boot until a change
/// is confirmed. A pending generation is dropped. For when a change went wrong
/// and the guard is not enough.
///
/// # Errors
/// When the safe rules fail to load or the state cannot be written.
pub fn safe_mode(paths: &Paths, system: &dyn System) -> Result<(), Error> {
    let store = Store::new(paths.state.clone());
    let _lock = store.lock()?;
    // Marked first: if loading fails, a guard that fires restores the safe rules.
    store.set_safe_mode(true)?;
    load_safe(system)?;
    store.set_pending(None)?;
    system.disarm_guard()
}

fn load_safe(system: &dyn System) -> Result<(), Error> {
    let batch = ruleset::loadable(
        &ruleset::ruleset(&safe_config()),
        &lan_or_link_local(system),
    );
    system.load(&batch)
}

/// Refreshes the local network sets of the loaded table; does nothing when
/// the table is not loaded. Returns whether it refreshed.
///
/// # Errors
/// When the interfaces cannot be read or nft refuses the batch.
pub fn refresh_lan(paths: &Paths, system: &dyn System) -> Result<bool, Error> {
    let store = Store::new(paths.state.clone());
    let _lock = store.lock()?;
    if !system.table_loaded()? {
        return Ok(false);
    }
    system.load(&ruleset::lan_refresh(&system.lan()?))?;
    Ok(true)
}

/// The state as the command line reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    /// The generation boot loads when safe mode is off.
    pub confirmed: Option<u64>,
    /// The generation waiting for confirmation.
    pub pending: Option<u64>,
    /// Whether safe mode is on.
    pub safe_mode: bool,
    /// Whether the bigfirewall table is loaded now.
    pub table_loaded: bool,
}

/// Reads the state without changing it.
///
/// # Errors
/// When the state or the kernel cannot be read.
pub fn status(paths: &Paths, system: &dyn System) -> Result<Status, Error> {
    let store = Store::new(paths.state.clone());
    Ok(Status {
        confirmed: store.confirmed()?,
        pending: store.pending()?,
        safe_mode: store.safe_mode()?,
        table_loaded: system.table_loaded()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::fs;

    /// Stands in for the kernel and systemd: records loads and the guard.
    #[derive(Default)]
    struct Fake {
        loaded: RefCell<Vec<String>>,
        armed: Cell<Option<u64>>,
        refuse_load: Cell<bool>,
        refuse_arm: Cell<bool>,
    }

    impl System for Fake {
        fn check(&self, _batch: &str) -> Result<(), Error> {
            Ok(())
        }
        fn load(&self, batch: &str) -> Result<(), Error> {
            if self.refuse_load.get() {
                return Err(Error::Command {
                    program: "nft".to_owned(),
                    stderr: "refused".to_owned(),
                });
            }
            self.loaded.borrow_mut().push(batch.to_owned());
            Ok(())
        }
        fn table_loaded(&self) -> Result<bool, Error> {
            Ok(!self.loaded.borrow().is_empty())
        }
        fn lan(&self) -> Result<Lan, Error> {
            Ok(Lan::default())
        }
        fn arm_guard(&self, generation: u64, _seconds: u32) -> Result<(), Error> {
            if self.refuse_arm.get() {
                return Err(Error::Command {
                    program: "systemd-run".to_owned(),
                    stderr: "refused".to_owned(),
                });
            }
            self.armed.set(Some(generation));
            Ok(())
        }
        fn disarm_guard(&self) -> Result<(), Error> {
            self.armed.set(None);
            Ok(())
        }
    }

    impl Fake {
        fn last_load(&self) -> String {
            self.loaded.borrow().last().cloned().unwrap_or_default()
        }
    }

    const SAFE_MARK: &str = "bf:safe-ssh";
    const REJECT_MARK: &str = "reject with tcp reset";

    fn setup(name: &str) -> (Paths, Fake) {
        let root =
            std::env::temp_dir().join(format!("bigfirewall-apply-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let paths = Paths {
            config: root.join("etc"),
            state: root.join("state"),
        };
        fs::create_dir_all(&paths.config).expect("config dir");
        (paths, Fake::default())
    }

    fn write_config(paths: &Paths, input: &str) -> Prepared {
        fs::write(
            paths.config.join("firewall.toml"),
            format!("[policy]\ninput = \"{input}\"\n"),
        )
        .expect("config");
        prepare(&paths.config, &Fake::default()).expect("prepares")
    }

    fn cleanup(paths: &Paths) {
        let root = paths.state.parent().expect("temp root");
        fs::remove_dir_all(root).expect("cleanup");
    }

    fn store(paths: &Paths) -> Store {
        Store::new(paths.state.clone())
    }

    #[test]
    fn apply_then_confirm() {
        let (paths, system) = setup("confirm");
        let prepared = write_config(&paths, "drop");
        let generation = apply(&paths, &system, &prepared).expect("applies");
        assert_eq!(
            system.armed.get(),
            Some(generation),
            "guard armed for the generation"
        );
        assert!(system.last_load().contains("policy drop"));
        let state = status(&paths, &system).expect("status");
        assert_eq!((state.confirmed, state.pending), (None, Some(generation)));

        let other = generation.saturating_add(1);
        assert!(matches!(
            confirm(&paths, &system, Some(other)),
            Err(Error::State(_))
        ));
        assert_eq!(
            confirm(&paths, &system, Some(generation)).expect("confirms"),
            generation
        );
        assert_eq!(system.armed.get(), None, "guard disarmed");
        let state = status(&paths, &system).expect("status");
        assert_eq!((state.confirmed, state.pending), (Some(generation), None));
        cleanup(&paths);
    }

    #[test]
    fn unconfirmed_change_rolls_back() {
        let (paths, system) = setup("rollback");
        let first = apply(&paths, &system, &write_config(&paths, "drop")).expect("first");
        confirm(&paths, &system, None).expect("confirm first");
        let second = apply(&paths, &system, &write_config(&paths, "reject")).expect("second");
        assert!(system.last_load().contains(REJECT_MARK));

        let wrong = Some(second.saturating_add(1));
        assert!(rollback(&paths, &system, wrong).expect("ran").is_none());
        let settled = rollback(&paths, &system, Some(second)).expect("ran");
        assert!(
            matches!(settled, Some(Settled::Confirmed(g)) if g == first),
            "{settled:?}"
        );
        assert!(
            !system.last_load().contains(REJECT_MARK),
            "the first generation is back"
        );
        assert_eq!(system.armed.get(), None);
        assert_eq!(status(&paths, &system).expect("status").pending, None);
        assert!(rollback(&paths, &system, None).expect("ran").is_none());
        cleanup(&paths);
    }

    #[test]
    fn first_change_rolls_back_to_nothing() {
        let (paths, system) = setup("first");
        apply(&paths, &system, &write_config(&paths, "drop")).expect("applies");
        let settled = rollback(&paths, &system, None).expect("ran");
        assert!(matches!(settled, Some(Settled::Removed)), "{settled:?}");
        assert_eq!(system.last_load(), "destroy table inet bigfirewall\n");
        cleanup(&paths);
    }

    /// Guards: recovery: a damaged state must not leave unconfirmed rules running.
    #[test]
    fn broken_rollback_loads_safe_rules() {
        let (paths, system) = setup("broken-rollback");
        apply(&paths, &system, &write_config(&paths, "drop")).expect("first");
        confirm(&paths, &system, None).expect("confirm");
        apply(&paths, &system, &write_config(&paths, "reject")).expect("second");
        fs::write(paths.state.join("confirmed"), "damaged").expect("damage");
        let settled = rollback(&paths, &system, None).expect("ran");
        assert!(
            matches!(settled, Some(Settled::SafeAfterFailure(_))),
            "{settled:?}"
        );
        assert!(system.last_load().contains(SAFE_MARK));
        assert_eq!(store(&paths).pending().expect("read"), None);
        cleanup(&paths);
    }

    #[test]
    fn pending_change_blocks_another() {
        let (paths, system) = setup("blocks");
        apply(&paths, &system, &write_config(&paths, "drop")).expect("applies");
        let again = apply(&paths, &system, &write_config(&paths, "reject"));
        assert!(matches!(again, Err(Error::State(_))), "{again:?}");
        cleanup(&paths);
    }

    #[test]
    fn failed_steps_leave_nothing_pending() {
        let (paths, system) = setup("failures");
        let prepared = write_config(&paths, "drop");
        system.refuse_arm.set(true);
        assert!(apply(&paths, &system, &prepared).is_err());
        assert!(
            system.loaded.borrow().is_empty(),
            "nothing loads without a guard"
        );
        assert_eq!(status(&paths, &system).expect("status").pending, None);

        system.refuse_arm.set(false);
        system.refuse_load.set(true);
        assert!(apply(&paths, &system, &prepared).is_err());
        assert_eq!(
            system.armed.get(),
            None,
            "guard disarmed after a refused load"
        );
        assert_eq!(status(&paths, &system).expect("status").pending, None);
        cleanup(&paths);
    }

    #[test]
    fn boot_loads_confirmed_and_drops_pending() {
        let (paths, system) = setup("boot");
        assert!(matches!(boot(&paths, &system, false), Ok(Settled::Removed)));
        let first = apply(&paths, &system, &write_config(&paths, "drop")).expect("first");
        confirm(&paths, &system, None).expect("confirm");
        apply(&paths, &system, &write_config(&paths, "reject")).expect("second, never confirmed");

        let booted = Fake::default();
        assert!(matches!(boot(&paths, &booted, false), Ok(Settled::Confirmed(g)) if g == first));
        assert!(!booted.last_load().contains(REJECT_MARK));
        assert_eq!(status(&paths, &booted).expect("status").pending, None);

        assert!(matches!(boot(&paths, &booted, true), Ok(Settled::Safe)));
        assert!(booted.last_load().contains(SAFE_MARK));
        cleanup(&paths);
    }

    /// Guards: recovery: boot loads rules even when the state is damaged.
    #[test]
    fn damaged_state_boots_safe() {
        let (paths, system) = setup("broken");
        let first = apply(&paths, &system, &write_config(&paths, "drop")).expect("first");
        confirm(&paths, &system, None).expect("confirm");
        fs::remove_file(store(&paths).generation_dir(first).join("ruleset.nft")).expect("damage");
        let booted = Fake::default();
        assert!(matches!(
            boot(&paths, &booted, false),
            Ok(Settled::SafeAfterFailure(_))
        ));
        assert!(booted.last_load().contains(SAFE_MARK));

        fs::write(paths.state.join("confirmed"), "damaged").expect("damage pointer");
        let booted = Fake::default();
        assert!(matches!(
            boot(&paths, &booted, false),
            Ok(Settled::SafeAfterFailure(_))
        ));
        assert!(booted.last_load().contains(SAFE_MARK));
        cleanup(&paths);
    }

    #[test]
    fn safe_mode_lasts_until_confirm() {
        let (paths, system) = setup("safe-mode");
        apply(&paths, &system, &write_config(&paths, "drop")).expect("first");
        confirm(&paths, &system, None).expect("confirm");
        let second = apply(&paths, &system, &write_config(&paths, "reject")).expect("second");
        safe_mode(&paths, &system).expect("safe mode");
        assert!(system.last_load().contains(SAFE_MARK));
        assert_eq!(system.armed.get(), None);
        assert!(
            rollback(&paths, &system, Some(second))
                .expect("ran")
                .is_none(),
            "the guard finds nothing"
        );

        let booted = Fake::default();
        assert!(
            matches!(boot(&paths, &booted, false), Ok(Settled::Safe)),
            "safe mode survives a reboot"
        );

        let third = apply(&paths, &system, &write_config(&paths, "drop")).expect("third");
        let settled = rollback(&paths, &system, Some(third)).expect("ran");
        assert!(
            matches!(settled, Some(Settled::Safe)),
            "an unconfirmed change returns to safe mode"
        );
        apply(&paths, &system, &write_config(&paths, "drop")).expect("fourth");
        confirm(&paths, &system, None).expect("confirm ends safe mode");
        assert!(!status(&paths, &system).expect("status").safe_mode);
        cleanup(&paths);
    }

    #[test]
    fn reload_restores_what_should_run() {
        let (paths, system) = setup("reload");
        apply(&paths, &system, &write_config(&paths, "drop")).expect("first");
        confirm(&paths, &system, None).expect("confirm");
        apply(&paths, &system, &write_config(&paths, "reject")).expect("pending");
        reload(&paths, &system).expect("reloads");
        assert!(
            system.last_load().contains(REJECT_MARK),
            "the pending generation while its guard runs"
        );
        rollback(&paths, &system, None).expect("rollback");
        reload(&paths, &system).expect("reloads");
        assert!(
            system.last_load().contains("policy drop") && !system.last_load().contains(REJECT_MARK)
        );
        cleanup(&paths);
    }

    #[test]
    fn restore_is_guarded() {
        let (paths, system) = setup("restore");
        let first = apply(&paths, &system, &write_config(&paths, "drop")).expect("first");
        confirm(&paths, &system, None).expect("confirm");
        apply(&paths, &system, &write_config(&paths, "reject")).expect("second");
        confirm(&paths, &system, None).expect("confirm");
        assert!(matches!(restore(&paths, &system, 99), Err(Error::State(_))));
        assert_eq!(
            system.armed.get(),
            None,
            "a missing generation arms nothing"
        );
        restore(&paths, &system, first).expect("restores");
        assert_eq!(system.armed.get(), Some(first));
        assert_eq!(
            status(&paths, &system).expect("status").pending,
            Some(first)
        );
        cleanup(&paths);
    }
}
