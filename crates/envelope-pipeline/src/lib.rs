//! The session and the commands of Envelope: split, restore, verify, bind and the input sets.
//!
//! Only the `envelope` crate depends on this crate.
//!
//! A [`Session`] owns the state of one command: the [`Cancel`] token and
//! the seams of the run. Each command is a method of the session.
//!
//! - [`Session::keygen`] makes a new identity file. The Go source is
//!   `internal/pipeline/keygen.go`.
//! - [`Session::recipient`] gives the recipient of a file identity. The Go
//!   source is `internal/pipeline/recipient.go`, the file identity part.
//! - [`Session::restore`] restores the file of a v1 shard set from one or
//!   more directories. The Go sources are `internal/pipeline/restore.go` and
//!   `internal/pipeline/inset.go`. Every v1 set that the Go binary wrote
//!   restores byte for byte.
//! - [`Session::verify`] checks a v1 shard set from one or more directories
//!   and gives the report of the Go binary. The Go source is
//!   `internal/pipeline/verify.go`. It writes no file.
//! - [`Session::bind`] makes or updates an identity bundle. The Go source
//!   is `internal/pipeline/bind.go`. The command is not built yet.
//! - [`Session::split`] encrypts one file and writes a v1 shard set that the
//!   Go binary restores byte for byte. [`validate_kn`] checks the shard
//!   counts of `split` with the Go rules. The Go source is
//!   `internal/pipeline/split.go`.
//!
//! A feature of a built command that a later phase adds gives
//! [`Error::NotBuilt`] and exit code 1, before any file changes: `split`,
//! `recipient`, `restore` and `verify` with a bundle, a hybrid key, a
//! plugin identity, and `split` with a valid `-recipient` set.
//!
//! # Memory
//!
//! `restore` and `verify` hold at most `k` kept shards and `d` reconstructed
//! shards, where `d` is the number of data shards with no usable copy (I-12,
//! architecture section 11). They join nothing: the decrypt reads a chain of
//! the data shards. `split` holds one ciphertext buffer of `k · stripe` bytes
//! and one parity row.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use envelope_key::{IdentityFile, LineKind};

mod bind;
mod deps;
mod error;
mod inset;
mod keys;
mod restore;
mod split;
mod verify;

pub use bind::{BindMode, BindOptions};
pub use error::{Error, Feature};
pub use split::{SplitOptions, SplitReport, validate_kn};
pub use verify::{
    PayloadCheck, ShardState, ShardStatus, VerifyOptions, VerifyOutcome, VerifyReport, VerifyResult,
};

use deps::Deps;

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

    /// The flag of the token.
    pub(crate) fn flag(&self) -> &Arc<AtomicBool> {
        &self.flag
    }
}

/// The state of one command. The binary makes one session for each run.
#[derive(Debug)]
pub struct Session {
    cancel: Cancel,
    deps: Deps,
}

/// The options of [`Session::restore`]. The Go source is `RestoreOptions`
/// in `internal/pipeline/restore.go`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreOptions {
    /// The identity files, in the order of `-identity`.
    pub identity_paths: Vec<PathBuf>,
    /// The shard directories, in the order of `-in`.
    pub in_dirs: Vec<PathBuf>,
    /// The output file.
    pub out_path: PathBuf,
}

impl Session {
    /// Starts the session of one run.
    pub fn new(cancel: Cancel) -> Session {
        Session {
            cancel,
            deps: Deps::production(),
        }
    }

    /// Starts a session with the seams `deps`, for a test.
    #[cfg(test)]
    pub(crate) fn with_deps(cancel: Cancel, deps: Deps) -> Session {
        Session { cancel, deps }
    }

    /// The seams of the run.
    pub(crate) fn deps(&self) -> &Deps {
        &self.deps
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

    /// Restores the file of the shard set in `options.in_dirs` to
    /// `options.out_path`, mode 0600. The status lines go to `status`: each
    /// "unusable" line, then each "failed digest" line, then `restored <n>
    /// bytes to <out>`. With two or more directories after the dedup, the
    /// failures of the other manifest copies come first, and each shard line
    /// names its path. The directories are searched in `-in` order, and the
    /// first usable copy of each shard wins.
    ///
    /// The plaintext goes to `<out>.partial` and appears at `<out>` by rename
    /// only after the decrypt and the sync succeed. On a failure, the
    /// command removes the `.partial` that it made, and `<out>` does not
    /// change.
    ///
    /// # Errors
    ///
    /// - [`Error::PartialExists`] for a leftover `.partial`, which does not
    ///   change.
    /// - [`Error::NoInDirectory`], and the errors of the check of the
    ///   directories, before any file is read.
    /// - The manifest errors, [`Error::ConflictingManifests`] before any
    ///   shard is read, the identity errors and the errors of the selection,
    ///   of the reconstruction, of the decrypt and of the commit, each with
    ///   the Go text.
    pub fn restore(&self, options: &RestoreOptions, status: &mut dyn Write) -> Result<(), Error> {
        restore::restore(self, options, status)
    }

    /// Encrypts `options.in_path` to the identity of
    /// `options.identity_path` and writes a v1 shard set to
    /// `options.out_dir`. The status lines go to `status`: `encrypted <c>
    /// bytes`, then `wrote <n> shards to <out>`. The steps are in the
    /// module `split`.
    ///
    /// `-out` must be absent or empty. The split makes it with mode 0700,
    /// writes each shard with `O_EXCL` and mode 0644, and writes
    /// `manifest.age` last, by rename (I-8). A cancel removes each file that
    /// the split made.
    ///
    /// # Errors
    ///
    /// - [`Error::Erasure`] for a bad `(k, n)`, and [`Error::Canceled`] for
    ///   a set token, before any file is read.
    /// - The identity errors, and [`Error::NotBuilt`] with
    ///   [`Feature::SplitBundle`], [`Feature::HybridKeys`] or
    ///   [`Feature::PluginIdentities`], before `-out` is touched.
    /// - For a `-recipient` set, after the identity file and before `-out`
    ///   is touched: the errors of [`envelope_key::parse_recipients`], for
    ///   which [`Error::is_bad_recipient`] can be true. A valid set gives
    ///   [`Error::NotBuilt`] with [`Feature::SplitRecipient`].
    /// - [`Error::OutDirNotEmpty`] for an `-out` with an entry.
    /// - [`Error::CiphertextTooShort`], [`Error::DirSync`], [`Error::Canceled`]
    ///   and the errors of each file step, each with the Go text.
    pub fn split(
        &self,
        options: &SplitOptions,
        status: &mut dyn Write,
    ) -> Result<SplitReport, Error> {
        split::split(self, options, status)
    }

    /// Makes or updates the identity bundle of `options.mode`. The status
    /// lines go to `status`. Go `Bind`.
    ///
    /// # Errors
    ///
    /// [`Error::NotBuilt`] with [`Feature::Bind`] in each mode: the bundles
    /// come in a later phase. No file changes.
    pub fn bind(&self, options: &BindOptions, status: &mut dyn Write) -> Result<(), Error> {
        bind::bind(self, options, status)
    }

    /// Checks the shard set in `options.in_dirs` and gives its report. The
    /// status lines go to `status`: each "unusable" line, then each "failed
    /// digest" line. The command reads each copy of each shard file in each
    /// directory, and writes no file. It selects the copy that `restore`
    /// selects, and its stderr also names each bad copy that `restore` does
    /// not read (ADR 0011).
    ///
    /// The outcome has the report and, for `damaged` and `unrestorable`, the
    /// error of the result. The binary prints the report also in these
    /// cases, as the Go binary does.
    ///
    /// # Errors
    ///
    /// An error with no report:
    ///
    /// - [`Error::NoInDirectory`] and the errors of the check of the
    ///   directories, before any file is read.
    /// - [`Error::NotBuilt`] with [`Feature::VerifyBundle`] for an identity
    ///   bundle.
    /// - The manifest errors, the identity errors and the errors of the
    ///   selection, and [`Error::ConflictingManifests`], each with the Go
    ///   text and the same text as `restore`.
    /// - A cancel: [`Error::Canceled`] in the selection, and `payload:
    ///   context canceled` in the decrypt.
    pub fn verify(
        &self,
        options: &VerifyOptions,
        status: &mut dyn Write,
    ) -> Result<VerifyOutcome, Error> {
        verify::verify(self, options, status)
    }
}

#[cfg(test)]
mod tests;
