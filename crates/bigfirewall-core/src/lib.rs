//! The firewall engine shared by the command line, the system service and the
//! window: configuration, compilation to nftables, generations and the guarded
//! apply that brings the previous rules back unless a change is confirmed.
//!
//! Everything that reaches nftables text is parsed and validated in [`config`]
//! first; [`ruleset`] only formats validated values, so no configuration value
//! can inject nftables syntax. Hand-written nftables lives in raw blocks, which
//! only an administrator can write.
//!
//! - [`config`]: `firewall.toml` and `raw/*.nft`, validated into [`config::Config`]
//! - [`ruleset`]: the nftables batch a configuration becomes
//! - [`lan`]: the networks of the physical interfaces
//! - [`store`]: generations and the confirmed and pending pointers
//! - [`apply`]: the guarded apply, confirm, rollback, restore, boot and safe mode
//! - [`system`]: the programs it runs, behind the [`system::System`] seam
//! - [`translation`]: gettext setup and the [`tr!`] and [`ntr!`] macros

#![warn(missing_docs)]
#![deny(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

pub mod apply;
pub mod config;
pub mod lan;
pub mod ruleset;
pub mod store;
pub mod system;
pub mod translation;

use std::fmt;
use std::io;
use std::path::PathBuf;

/// A failure of the firewall engine, with what the person needs to act on it.
#[derive(Debug)]
pub enum Error {
    /// The configuration cannot be read or does not describe a valid firewall.
    Config {
        /// File the problem is in.
        path: PathBuf,
        /// What is wrong, naming the rule, set or key.
        message: String,
    },
    /// Reading or writing a file failed.
    Io {
        /// What was being done, with the path.
        context: String,
        /// The operating system's error.
        source: io::Error,
    },
    /// A program the engine runs (nft, systemd-run, ip) failed.
    Command {
        /// The program and its main argument.
        program: String,
        /// Its error output, as printed.
        stderr: String,
    },
    /// The requested operation does not fit the current state (a change still
    /// waits for confirmation, a generation does not exist).
    State(String),
}

impl Error {
    /// An [`Error::Io`] saying what was being done.
    pub fn io(context: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config { path, message } => write!(f, "{}: {message}", path.display()),
            Self::Io { context, source } => write!(f, "{context}: {source}"),
            Self::Command { program, stderr } => {
                f.write_str(&tr!("{program} failed", program = program))?;
                if stderr.trim().is_empty() {
                    Ok(())
                } else {
                    write!(f, ":\n{}", stderr.trim_end())
                }
            }
            Self::State(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Config { .. } | Self::Command { .. } | Self::State(_) => None,
        }
    }
}
