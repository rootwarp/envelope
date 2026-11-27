//! The session and the commands of Envelope: split, restore, verify, bind and the input sets.
//!
//! Only the `envelope` crate depends on this crate.
//!
//! A [`Session`] owns the state of one command: at this stage, the
//! [`Cancel`] token. Each command is a method of the session.
//!
//! - [`Session::keygen`] makes a new identity file. The Go source is
//!   `internal/pipeline/keygen.go`.
//! - [`Session::recipient`] gives the recipient of a file identity. The Go
//!   source is `internal/pipeline/recipient.go`, the file identity part.
//!
//! A feature of a built command that a later phase adds gives
//! [`Error::NotBuilt`] and exit code 1: `recipient` with a bundle, a hybrid
//! key or a plugin identity.

use std::ffi::OsStr;
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use envelope_key::{IdentityFile, LineKind};

/// The cancellation token of one run. The signal handlers of the binary set
/// the flag (AD-11). A command reads it immediately before an irreversible
/// step.
#[derive(Debug, Clone, Default)]
pub struct Cancel {
    flag: Arc<AtomicBool>,
}

impl Cancel {
    /// The token that reads `flag`.
    pub fn new(flag: Arc<AtomicBool>) -> Cancel {
        Cancel { flag }
    }

    /// Tells if the flag is set.
    pub fn is_set(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }
}

/// The state of one command. The binary makes one session for each run.
#[derive(Debug)]
pub struct Session {
    cancel: Cancel,
}

/// A feature of a built command that a later phase adds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Feature {
    /// `recipient` of an identity bundle.
    RecipientBundle,
    /// Hybrid `mlkem768x25519` keys.
    HybridKeys,
    /// Plugin identity stubs.
    PluginIdentities,
}

impl Feature {
    /// The text of the error: `<feature> is not built yet`.
    fn text(self) -> &'static str {
        match self {
            Feature::RecipientBundle => "recipient with a bundle is not built yet",
            Feature::HybridKeys => "hybrid keys are not built yet",
            Feature::PluginIdentities => "plugin identities are not built yet",
        }
    }
}

/// The error of a command.
#[derive(Debug)]
pub enum Error {
    /// An identity operation failed. The text is the Go text.
    Key(envelope_key::Error),
    /// The input needs a feature that is not built yet. The command changed
    /// no file. The exit code is 1.
    NotBuilt(Feature),
}

impl Error {
    /// The Go text of the error, as bytes. A path can hold bytes that are not
    /// UTF-8, and the binary writes them as they are.
    pub fn render(&self) -> Vec<u8> {
        match self {
            Error::Key(error) => error.render(),
            Error::NotBuilt(feature) => feature.text().as_bytes().to_vec(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&OsStr::from_bytes(&self.render()).to_string_lossy())
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Key(error) => Some(error),
            Error::NotBuilt(_) => None,
        }
    }
}

impl From<envelope_key::Error> for Error {
    fn from(error: envelope_key::Error) -> Error {
        Error::Key(error)
    }
}

impl Session {
    /// Starts the session of one run.
    pub fn new(cancel: Cancel) -> Session {
        Session { cancel }
    }

    /// The cancellation token of the run.
    pub fn cancel(&self) -> &Cancel {
        &self.cancel
    }

    /// Makes a new identity file at `identity_path`, mode 0600. The command
    /// prints nothing on success. As in Go, the command does not read the
    /// token: the identity file is complete or absent.
    ///
    /// # Errors
    ///
    /// The errors of [`envelope_key::create`]: for example "identity file
    /// already exists" for an existing path, which does not change.
    pub fn keygen(&self, identity_path: &Path) -> Result<(), Error> {
        // keygen prints nothing on success. Do not add a status line.
        envelope_key::create(identity_path)?;
        Ok(())
    }

    /// Gives the recipient strings of the identity file at `identity_path`:
    /// one `age1` line for a file identity. The command reads the file one
    /// time and does not change it.
    ///
    /// # Errors
    ///
    /// - The errors of [`IdentityFile::read`] and [`IdentityFile::single`].
    ///   No error holds a part of an identity line.
    /// - [`Error::NotBuilt`] for a bundle, and for a file with a hybrid or a
    ///   plugin identity line. The checks come after the read and before the
    ///   parse.
    pub fn recipient(&self, identity_path: &Path) -> Result<Vec<String>, Error> {
        let file = IdentityFile::read(identity_path)?;
        if file.is_bundle() {
            return Err(Error::NotBuilt(Feature::RecipientBundle));
        }
        for kind in file.line_kinds() {
            match kind {
                LineKind::Hybrid => return Err(Error::NotBuilt(Feature::HybridKeys)),
                LineKind::Plugin => return Err(Error::NotBuilt(Feature::PluginIdentities)),
                LineKind::X25519 | LineKind::Other => {}
            }
        }
        let identity = file.single()?;
        Ok(vec![identity.recipient_string()?])
    }
}

#[cfg(test)]
mod tests;
