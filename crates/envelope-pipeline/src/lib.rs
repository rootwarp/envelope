//! The session and the commands of Envelope: split, restore, verify, bind and the input sets.
//!
//! Only the `envelope` crate depends on this crate.
//!
//! A [`Session`] owns the state of one command: the [`Cancel`] token and
//! the seams of the run. Each command is a method of the session. The binary
//! gives the session its [`plugin::Transport`] with
//! [`Session::with_transport`], because this crate cannot start a process.
//!
//! The binary also gives the source of the terminal with
//! [`Session::with_terminal`]. A run with a plugin identity and no native
//! X25519 identity needs the terminal, and stops before any plugin starts
//! if there is none. `restore` and `verify` with a plugin identity write
//! `using <path>` and the interaction budget on the status writer before
//! any plugin starts (module `identity`).
//!
//! - [`Session::keygen`] makes a new identity file. The Go source is
//!   `internal/pipeline/keygen.go`.
//! - [`Session::recipient`] gives the recipient of a file identity, or the
//!   recorded set of a bundle. The Go source is
//!   `internal/pipeline/recipient.go`.
//! - [`Session::restore`] restores the file of a v1 or a v2 shard set from
//!   one or more directories. The Go sources are
//!   `internal/pipeline/restore.go` and `internal/pipeline/inset.go`. Every
//!   set that the Go binary wrote with native keys restores byte for byte.
//! - [`Session::verify`] checks a v1 or a v2 shard set from one or more
//!   directories and gives the report of the Go binary. The Go source is
//!   `internal/pipeline/verify.go`. It writes no file.
//! - [`Session::bind`] makes or updates an identity bundle. The Go source
//!   is `internal/pipeline/bind.go`.
//! - [`Session::split`] encrypts one file and writes a v1 or a v2 shard set
//!   that the Go binary restores byte for byte. [`validate_kn`] checks the
//!   shard counts of `split` with the Go rules. The Go source is
//!   `internal/pipeline/split.go`.
//!
//! `bind` and `split` encrypt to a plugin recipient through the transport
//! of the session. Each encrypt starts the plugin one time, in the phase
//! `recipient-v1`, and needs no card. `split` warns before any plugin
//! starts if its set is one plugin recipient only.
//!
//! `restore` and `verify` get manifest v2 through
//! [`envelope_key::ManifestKeys`], with no code of their own. The identity
//! set of `restore`, `verify`, `split` and `bind -add-recipient` has the
//! transport of the session. Each attempt of a plugin identity starts the
//! plugin one time, in the phase `identity-v1`, and a failure gives the Go
//! diagnosis of `envelope-key`. A hybrid identity has no scalar, so it
//! restores a v2 set through the pin of its bundle.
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

use envelope_key::{IdentityFile, Kind, Set};

mod bind;
mod deps;
mod error;
mod identity;
mod inset;
mod keys;
mod restore;
mod split;
mod verify;

pub use bind::{BindMode, BindOptions, BindReport};
pub use envelope_key::plugin;
/// The terminal of the user, its source and the secret type of a read, for
/// the binary (D2).
pub use envelope_key::{Secret, Terminal, TerminalSource};
pub use error::Error;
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

    /// Gives the session the transport that starts each plugin. The binary
    /// gives its process transport. A session with no transport starts no
    /// plugin.
    #[must_use]
    pub fn with_transport(mut self, transport: Arc<dyn plugin::Transport>) -> Session {
        self.deps.transport = Some(transport);
        self
    }

    /// Gives the session the source of the terminal of the run. The binary
    /// gives its `/dev/tty`. The check of [`Session::restore`],
    /// [`Session::verify`], [`Session::split`] and [`Session::bind`] opens
    /// the terminal before a plugin starts, and the identity set writes the
    /// messages of each plugin and the wait notice on it. A session with no
    /// terminal stops a run that needs one with [`Error::NoPinTerminal`].
    #[must_use]
    pub fn with_terminal(mut self, terminal: TerminalSource) -> Session {
        self.deps.terminal = Some(terminal);
        self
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

    /// The transport that starts each plugin of the run. A session with no
    /// transport gives [`plugin::NoTransport`], which starts no plugin.
    pub(crate) fn transport(&self) -> Arc<dyn plugin::Transport> {
        match &self.deps.transport {
            Some(transport) => Arc::clone(transport),
            None => Arc::new(plugin::NoTransport),
        }
    }

    /// The terminal source of the run. A session with no terminal gives a
    /// source with no terminal. Each clone shares the terminal, so the run
    /// opens it one time.
    pub(crate) fn terminal(&self) -> TerminalSource {
        self.deps.terminal.clone().unwrap_or_default()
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
    /// one `age1` line for a file identity, and the recorded set of a
    /// bundle, in bundle order. The command reads the file one time, starts
    /// no process and does not change the file. Go `Recipient`.
    ///
    /// # Errors
    ///
    /// - The errors of [`IdentityFile::read`] and [`IdentityFile::single`],
    ///   and of the parse of a bundle. No error holds a part of an identity
    ///   line.
    /// - [`Error::NoLocalRecipient`] for a plugin identity that is not in a
    ///   bundle: the stub holds no public key.
    pub fn recipient(&self, identity_path: &Path) -> Result<Vec<String>, Error> {
        let file = IdentityFile::read(identity_path)?;
        if file.is_bundle() {
            return Ok(file.bundle()?.recipients().to_vec());
        }
        let error = match file.single() {
            Ok(identity) => return Ok(vec![identity.recipient_string()?]),
            Err(error @ envelope_key::Error::InvalidIdentity) => error,
            Err(error) => return Err(error.into()),
        };
        // single refuses a plugin line. The set parses it, and starts no
        // process. A set that does not load gives the error of single.
        let flag = Arc::clone(self.cancel.flag());
        if let Ok(set) = Set::from_files(std::slice::from_ref(&file), flag)
            && set
                .identities()
                .iter()
                .any(|identity| identity.kind() == Kind::Plugin)
        {
            return Err(Error::NoLocalRecipient);
        }
        Err(error.into())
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

    /// Encrypts `options.in_path` and writes a shard set to
    /// `options.out_dir`. The status lines go to `status`: the warning for a
    /// set of one plugin recipient, the warning for a `-recipient` set that
    /// shares no string with the bundle, then `encrypted <c> bytes`, then
    /// `wrote <n> shards to <out>`. The steps are in the module `split`.
    ///
    /// The set is v1 if and only if the identity is a bare file identity and
    /// `options.recipients` is empty (I-9). Else it is v2: the payload is
    /// encrypted to `options.recipients`, or to the recorded set of the
    /// bundle, and the manifest is authenticated by the pin.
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
    /// - The identity errors, before `-out` is touched. A bare file of
    ///   hybrid identities gives the Go results: the error of Go `Single`
    ///   with no `-recipient`, and `ErrNoPin` at the pin step with one.
    /// - After the identity file and before `-out` is touched: the errors of
    ///   [`envelope_key::parse_recipients`], for which
    ///   [`Error::is_bad_recipient`] can be true, and the errors of
    ///   [`envelope_key::RecipientSet::check_labels`]. A mixed set of
    ///   native recipients gives
    ///   [`envelope_key::Error::IncompatibleRecipients`].
    /// - After `-out` is made: the error of a plugin that does not wrap the
    ///   file key, with the Go text `failed to wrap key for recipient #<i>`,
    ///   and the label error of a set with a plugin recipient, in list
    ///   order, as in Go.
    /// - [`Error::Canceled`] for a wrap that fails with the token set: a
    ///   Ctrl-C also stops the plugin. The abort removes each file that the
    ///   split made.
    /// - For v2, after the encrypt and before the first shard write: the
    ///   error of the pin unwrap. No shard and no manifest is written.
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

    /// Makes or updates the identity bundle of `options.mode`, and gives the
    /// report. The command writes no status line. Go `Bind`.
    ///
    /// # Errors
    ///
    /// - [`Error::Canceled`] for a set token, before any file is read, and
    ///   for a token that is set before the commit. No file then changes.
    /// - The errors of the read of the identity files and of the bundle, of
    ///   [`envelope_key::parse_recipients`] (for which
    ///   [`Error::is_bad_recipient`] can be true), of the pin unwrap, and of
    ///   the write, each with the Go text. A failure changes no bundle.
    pub fn bind(&self, options: &BindOptions, status: &mut dyn Write) -> Result<BindReport, Error> {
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
