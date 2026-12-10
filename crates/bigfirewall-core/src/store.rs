//! Generations: every applied configuration kept as an immutable, numbered copy
//! with the batch it compiled to, plus which one is confirmed (loaded at boot)
//! and which one waits for confirmation.
//!
//! ```text
//! <state>/generations/<n>/firewall.toml, raw/*.nft, ruleset.nft
//! <state>/confirmed   number of the generation loaded at boot
//! <state>/pending     number of the generation waiting for confirmation
//! <state>/safe-mode   present while the safe rules replace the confirmed ones
//! <state>/lock        held by every operation that changes the state
//! ```

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::Error;
use crate::config::{CONFIG_FILE, RAW_DIR, Source};

const GENERATIONS_DIR: &str = "generations";
const CONFIRMED_FILE: &str = "confirmed";
const PENDING_FILE: &str = "pending";
const SAFE_MODE_FILE: &str = "safe-mode";
const LOCK_FILE: &str = "lock";
const RULESET_FILE: &str = "ruleset.nft";
/// The files in the state directory whose change changes how the computer is
/// protected; a watcher of the directory reacts to these names only.
pub const PROTECTION_FILES: [&str; 3] = [CONFIRMED_FILE, PENDING_FILE, SAFE_MODE_FILE];
const MAX_NUMBER_FILE_BYTES: u64 = 32;
const MAX_RULESET_BYTES: u64 = 16 << 20;

/// The state directory.
pub struct Store {
    root: PathBuf,
}

/// Holds the state directory's lock until dropped.
pub struct StoreLock {
    _file: File,
}

/// A stored generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Generation {
    /// Its number.
    pub number: u64,
    /// When it was stored.
    pub created: SystemTime,
}

impl Store {
    /// A store in `root`, which is created when first written.
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    /// Waits for and takes the exclusive lock every state change holds, so an
    /// apply, a confirmation and the guard's rollback never interleave.
    ///
    /// # Errors
    /// [`Error::Io`] when the directory or lock file cannot be created or locked.
    pub fn lock(&self) -> Result<StoreLock, Error> {
        create_dirs(&self.root)
            .map_err(|e| Error::io(crate::tr!("creating {path}", path = self.root.display()), e))?;
        let path = self.root.join(LOCK_FILE);
        // Only root may open the lock: anyone who can open a file can flock it,
        // and a lock held by another account would stall the guard and boot.
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(&path)
            .and_then(|file| {
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
                Ok(file)
            })
            .map_err(|e| Error::io(crate::tr!("opening {path}", path = path.display()), e))?;
        file.lock()
            .map_err(|e| Error::io(crate::tr!("locking {path}", path = path.display()), e))?;
        Ok(StoreLock { _file: file })
    }

    /// The generation loaded at boot, if any was confirmed.
    ///
    /// # Errors
    /// [`Error::Io`] when the file cannot be read; [`Error::State`] when it does
    /// not hold a number.
    pub fn confirmed(&self) -> Result<Option<u64>, Error> {
        self.read_number(CONFIRMED_FILE)
    }

    /// The generation waiting for confirmation, if any.
    ///
    /// # Errors
    /// As [`Store::confirmed`].
    pub fn pending(&self) -> Result<Option<u64>, Error> {
        self.read_number(PENDING_FILE)
    }

    /// Records the generation loaded at boot, durably: losing this after a
    /// confirmation would bring back rules the person replaced.
    ///
    /// # Errors
    /// [`Error::Io`] when writing fails.
    pub fn set_confirmed(&self, generation: u64) -> Result<(), Error> {
        write_atomic(
            &self.root,
            CONFIRMED_FILE,
            generation.to_string().as_bytes(),
            true,
        )
    }

    /// Records or clears the generation waiting for confirmation. Not synced:
    /// after a power cut, boot drops a pending generation anyway.
    ///
    /// # Errors
    /// [`Error::Io`] when writing or removing fails.
    pub fn set_pending(&self, generation: Option<u64>) -> Result<(), Error> {
        match generation {
            Some(number) => write_atomic(
                &self.root,
                PENDING_FILE,
                number.to_string().as_bytes(),
                false,
            ),
            None => {
                let path = self.root.join(PENDING_FILE);
                match fs::remove_file(&path) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(Error::io(
                        crate::tr!("removing {path}", path = path.display()),
                        e,
                    )),
                }
            }
        }
    }

    /// Whether safe mode is on.
    ///
    /// # Errors
    /// [`Error::Io`] when the state directory cannot be read.
    pub fn safe_mode(&self) -> Result<bool, Error> {
        let path = self.root.join(SAFE_MODE_FILE);
        path.try_exists()
            .map_err(|e| Error::io(crate::tr!("reading {path}", path = path.display()), e))
    }

    /// Turns safe mode on, durably, so boot keeps loading the safe rules; or off.
    ///
    /// # Errors
    /// [`Error::Io`] when writing or removing fails.
    pub fn set_safe_mode(&self, on: bool) -> Result<(), Error> {
        if on {
            return write_atomic(&self.root, SAFE_MODE_FILE, b"", true);
        }
        let path = self.root.join(SAFE_MODE_FILE);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Error::io(
                crate::tr!("removing {path}", path = path.display()),
                e,
            )),
        }
    }

    /// Stores `source` and its compiled `ruleset` as the next generation, synced
    /// to disk before it becomes visible, since boot may load it.
    ///
    /// # Errors
    /// [`Error::Io`] when writing fails; [`Error::State`] when the numbering
    /// would overflow.
    pub fn create(&self, source: &Source, ruleset: &str) -> Result<u64, Error> {
        let generations = self.root.join(GENERATIONS_DIR);
        create_dirs(&generations).map_err(|e| {
            Error::io(
                crate::tr!("creating {path}", path = generations.display()),
                e,
            )
        })?;
        let last = self.generations()?.last().map_or(0, |g| g.number);
        let number = last
            .checked_add(1)
            .ok_or_else(|| Error::State(crate::tr!("too many generations")))?;
        let staging = generations.join(format!(".new-{number}"));
        if staging.exists() {
            fs::remove_dir_all(&staging).map_err(|e| {
                Error::io(crate::tr!("removing {path}", path = staging.display()), e)
            })?;
        }
        let raw = staging.join(RAW_DIR);
        create_dirs(&raw)
            .map_err(|e| Error::io(crate::tr!("creating {path}", path = raw.display()), e))?;
        write_atomic(&staging, CONFIG_FILE, source.config.as_bytes(), true)?;
        for (name, text) in &source.raw {
            write_atomic(&raw, name, text.as_bytes(), true)?;
        }
        write_atomic(&staging, RULESET_FILE, ruleset.as_bytes(), true)?;
        sync_dir(&raw)
            .map_err(|e| Error::io(crate::tr!("syncing {path}", path = raw.display()), e))?;
        let target = generations.join(number.to_string());
        fs::rename(&staging, &target)
            .map_err(|e| Error::io(crate::tr!("publishing {path}", path = target.display()), e))?;
        sync_dir(&generations).map_err(|e| {
            Error::io(
                crate::tr!("syncing {path}", path = generations.display()),
                e,
            )
        })?;
        Ok(number)
    }

    /// The compiled batch of a generation.
    ///
    /// # Errors
    /// [`Error::State`] when the generation does not exist; [`Error::Io`] when
    /// reading fails.
    pub fn ruleset(&self, generation: u64) -> Result<String, Error> {
        let path = self.generation_dir(generation).join(RULESET_FILE);
        if !path.exists() {
            return Err(Error::State(crate::tr!(
                "there is no generation {generation}",
                generation = generation
            )));
        }
        let mut text = String::new();
        File::open(&path)
            .and_then(|f| f.take(MAX_RULESET_BYTES).read_to_string(&mut text))
            .map_err(|e| Error::io(crate::tr!("reading {path}", path = path.display()), e))?;
        Ok(text)
    }

    /// The directory holding a generation's files.
    #[must_use]
    pub fn generation_dir(&self, generation: u64) -> PathBuf {
        self.root.join(GENERATIONS_DIR).join(generation.to_string())
    }

    /// Every stored generation, oldest first.
    ///
    /// # Errors
    /// [`Error::Io`] when the directory cannot be read.
    pub fn generations(&self) -> Result<Vec<Generation>, Error> {
        let dir = self.root.join(GENERATIONS_DIR);
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(Error::io(
                    crate::tr!("reading {path}", path = dir.display()),
                    e,
                ));
            }
        };
        let mut generations = Vec::new();
        for entry in entries {
            let entry = entry
                .map_err(|e| Error::io(crate::tr!("reading {path}", path = dir.display()), e))?;
            let Some(number) = entry
                .file_name()
                .to_str()
                .and_then(|n| n.parse::<u64>().ok())
            else {
                continue;
            };
            let created = entry.metadata().and_then(|m| m.modified()).map_err(|e| {
                Error::io(
                    crate::tr!("reading {path}", path = entry.path().display()),
                    e,
                )
            })?;
            generations.push(Generation { number, created });
        }
        generations.sort_by_key(|g| g.number);
        Ok(generations)
    }

    fn read_number(&self, name: &str) -> Result<Option<u64>, Error> {
        let path = self.root.join(name);
        let mut text = String::new();
        match File::open(&path) {
            Ok(file) => file
                .take(MAX_NUMBER_FILE_BYTES)
                .read_to_string(&mut text)
                .map_err(|e| Error::io(crate::tr!("reading {path}", path = path.display()), e))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(Error::io(
                    crate::tr!("opening {path}", path = path.display()),
                    e,
                ));
            }
        };
        text.trim().parse().map(Some).map_err(|_| {
            Error::State(crate::tr!(
                "{path} does not hold a generation number",
                path = path.display()
            ))
        })
    }
}

/// Creates `path` and its missing parents as `rwxr-xr-x`. The mode is set
/// after creation because the umask of whoever started the command (pkexec
/// keeps the caller's) could otherwise open them to everyone or hide them from
/// the window.
fn create_dirs(path: &Path) -> io::Result<()> {
    let missing: Vec<&Path> = path.ancestors().take_while(|dir| !dir.exists()).collect();
    fs::create_dir_all(path)?;
    for dir in missing {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

/// Writes `name` in `dir` through a temporary file renamed over it, readable by
/// every account (the window reads the state and the configuration unprivileged);
/// `durable` syncs the file and the directory.
pub(crate) fn write_atomic(
    dir: &Path,
    name: &str,
    bytes: &[u8],
    durable: bool,
) -> Result<(), Error> {
    let path = dir.join(name);
    let temporary = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    let written = (|| {
        create_dirs(dir)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&temporary)?;
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
        file.write_all(bytes)?;
        if durable {
            file.sync_all()?;
        }
        fs::rename(&temporary, &path)?;
        if durable {
            sync_dir(dir)?;
        }
        Ok(())
    })();
    written.map_err(|e| {
        let _ = fs::remove_file(&temporary);
        Error::io(crate::tr!("writing {path}", path = path.display()), e)
    })
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temporary_store(name: &str) -> (Store, PathBuf) {
        let root =
            std::env::temp_dir().join(format!("bigfirewall-store-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        (Store::new(root.clone()), root)
    }

    #[test]
    fn generation_round_trip() {
        let (store, root) = temporary_store("round-trip");
        let source = Source {
            config: "[policy]\ninput = \"drop\"\n".to_owned(),
            raw: vec![("10-limit.nft".to_owned(), "# anchor: table\n".to_owned())],
        };
        let first = store
            .create(&source, "batch one\n")
            .expect("first generation");
        let second = store
            .create(&source, "batch two\n")
            .expect("second generation");
        assert_eq!((first, second), (1, 2));
        assert_eq!(store.ruleset(2).expect("stored"), "batch two\n");
        let copied = fs::read_to_string(store.generation_dir(1).join(RAW_DIR).join("10-limit.nft"))
            .expect("raw copied");
        assert_eq!(copied, "# anchor: table\n");
        assert!(matches!(store.ruleset(3), Err(Error::State(_))));
        let numbers: Vec<u64> = store
            .generations()
            .expect("listed")
            .iter()
            .map(|g| g.number)
            .collect();
        assert_eq!(numbers, [1, 2]);
        fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn pointers_round_trip() {
        let (store, root) = temporary_store("pointers");
        assert_eq!(store.confirmed().expect("absent"), None);
        store.set_confirmed(7).expect("written");
        store.set_pending(Some(8)).expect("written");
        assert_eq!(
            (
                store.confirmed().expect("read"),
                store.pending().expect("read")
            ),
            (Some(7), Some(8))
        );
        store.set_pending(None).expect("cleared");
        store.set_pending(None).expect("clearing twice is fine");
        assert_eq!(store.pending().expect("read"), None);
        fs::write(root.join(CONFIRMED_FILE), "seven").expect("damage");
        assert!(
            matches!(store.confirmed(), Err(Error::State(_))),
            "a damaged pointer is refused"
        );
        fs::remove_dir_all(root).expect("cleanup");
    }
}
