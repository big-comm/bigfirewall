//! What runs now, read from the state directory without privileges: the
//! command line writes its pointers and generations readable by every account.

use std::fs;
use std::io;

use bigfirewall_core::apply::Paths;
use bigfirewall_core::config::CONFIG_FILE;
use bigfirewall_core::store::Store;
use bigfirewall_core::{Error, tr};

/// How this computer is protected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protection {
    /// No change was ever confirmed: the bigfirewall table is not loaded.
    Never,
    /// The confirmed generation runs.
    Confirmed(u64),
    /// A generation runs and waits for confirmation.
    Pending(u64),
    /// The safe rules run until a change is confirmed.
    Safe,
}

/// The running state and the configuration it was built from.
#[derive(Clone, Debug)]
pub struct Running {
    /// How this computer is protected.
    pub protection: Protection,
    /// `firewall.toml` of the generation in effect; none for [`Protection::Never`]
    /// and [`Protection::Safe`].
    pub config_text: Option<String>,
}

impl Running {
    /// Reads the pointers and the configuration of the generation in effect.
    ///
    /// # Errors
    /// When a pointer or the generation's configuration cannot be read.
    pub fn read(paths: &Paths) -> Result<Self, Error> {
        let store = Store::new(paths.state.clone());
        let (pending, confirmed) = (store.pending()?, store.confirmed()?);
        let protection = match (pending, store.safe_mode()?, confirmed) {
            (Some(generation), _, _) => Protection::Pending(generation),
            (None, true, _) => Protection::Safe,
            (None, false, Some(generation)) => Protection::Confirmed(generation),
            (None, false, None) => Protection::Never,
        };
        let generation = match protection {
            Protection::Pending(generation) | Protection::Confirmed(generation) => Some(generation),
            Protection::Never | Protection::Safe => None,
        };
        let config_text = match generation {
            Some(generation) => {
                let path = store.generation_dir(generation).join(CONFIG_FILE);
                match fs::read_to_string(&path) {
                    Ok(text) => Some(text),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                    Err(e) => {
                        return Err(Error::io(tr!("reading {path}", path = path.display()), e));
                    }
                }
            }
            None => None,
        };
        Ok(Self {
            protection,
            config_text,
        })
    }
}
