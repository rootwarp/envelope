//! `bind`: make or update an identity bundle. The Go source is
//! `BindOptions`, `BindReport` and `Bind` of `internal/pipeline/bind.go`.
//!
//! - create reads the identity lines, parses the recipients, makes a new
//!   bundle with a new seed, and writes it with `O_EXCL` and mode 0600.
//! - add-recipient unwraps the pin with the identities of the bundle, a
//!   native identity or a plugin identity, and wraps the same seed to the
//!   larger set. Each plugin identity that the unwrap tries costs one
//!   interaction. The MAC key id does not change.
//! - replace-identity replaces the identity lines and keeps the pin byte for
//!   byte, so it starts no plugin.
//!
//! The two update modes write `<bundle>.tmp` and commit it by rename. The
//! cancel token is read immediately before the rename. create reads the
//! token immediately before the create of `-out`. Only create makes a seed.
//! A wrap that fails with the token set gives the cancel, because a Ctrl-C
//! also stops the plugin of the wrap.

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use envelope_key::{Bundle, IdentityFile, Secret, Set, new_bundle, parse_recipients};

use crate::Session;
use crate::error::Error;

/// The options of [`Session::bind`]. The Go source is `BindOptions` in
/// `internal/pipeline/bind.go`, with no `Terminal`: the plugin of a wrap
/// needs no terminal, and the session gives the transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindOptions {
    /// The mode and its inputs.
    pub mode: BindMode,
}

/// The mode of `bind`. The binary selects exactly one mode from the flags.
/// Each recipient string is as the operator gave it: the pipeline trims and
/// parses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindMode {
    /// `-identity FILE -recipient AGE1 -out FILE`: make a new bundle. Go
    /// `BindCreate`.
    Create {
        /// The identity files of `-identity`, in the order given.
        identity_paths: Vec<PathBuf>,
        /// The recipient strings of `-recipient`, in the order given.
        recipients: Vec<OsString>,
        /// The new bundle of `-out`.
        out_path: PathBuf,
    },
    /// `-bundle FILE -add-recipient AGE1`: wrap the same seed to more
    /// recipients. Go `BindAddRecipient`.
    AddRecipient {
        /// The bundle of `-bundle`.
        bundle_path: PathBuf,
        /// The recipient strings of `-add-recipient`, in the order given.
        recipients: Vec<OsString>,
    },
    /// `-bundle FILE -replace-identity FILE`: replace the identity lines and
    /// keep the pin. Go `BindReplaceIdentity`.
    ReplaceIdentity {
        /// The bundle of `-bundle`.
        bundle_path: PathBuf,
        /// The identity files of `-replace-identity`, in the order given.
        identity_paths: Vec<PathBuf>,
    },
}

/// What a bind wrote. It holds public values only: no seed and no identity
/// line. Go `BindReport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindReport {
    /// The bundle that the bind wrote.
    pub path: PathBuf,
    /// The recorded recipients, in bundle order.
    pub recipients: Vec<String>,
    /// The public MAC key id, as 32 lowercase hex characters.
    pub mac_key_id: String,
    /// The number of identity lines.
    pub identities: usize,
}

/// Makes or updates the bundle of `options`. Go `Bind`. The command writes
/// no status line.
pub(crate) fn bind(
    session: &Session,
    options: &BindOptions,
    status: &mut dyn Write,
) -> Result<BindReport, Error> {
    if session.cancel().is_set() {
        return Err(Error::Canceled);
    }
    let _ = status;
    match &options.mode {
        BindMode::Create {
            identity_paths,
            recipients,
            out_path,
        } => create(session, identity_paths, recipients, out_path),
        BindMode::AddRecipient {
            bundle_path,
            recipients,
        } => add_recipient(session, bundle_path, recipients),
        BindMode::ReplaceIdentity {
            bundle_path,
            identity_paths,
        } => replace_identity(session, bundle_path, identity_paths),
    }
}

/// Makes a new bundle at `out`. Go `bindCreate`.
fn create(
    session: &Session,
    identity_paths: &[PathBuf],
    recipients: &[OsString],
    out: &Path,
) -> Result<BindReport, Error> {
    let lines = identity_lines(identity_paths)?;
    let recipients = parse_recipients(recipients, &session.transport())?;
    // Go NewBundle refuses an empty set before it checks the lines, so an
    // empty set wins over a line that is not UTF-8.
    if recipients.is_empty() {
        return Err(envelope_key::Error::BundleNoRecipient { listing: true }.into());
    }
    let mut bundle =
        new_bundle(&as_strs(&lines)?, &recipients).map_err(|e| canceled_or(session, e.into()))?;
    before_commit(session);
    // The O_EXCL create of write_new is the commit. A cancel seen here
    // returns before -out exists.
    if session.cancel().is_set() {
        return Err(Error::Canceled);
    }
    bundle.write_new(out)?;
    Ok(report(out, &bundle))
}

/// Wraps the same seed to the recorded set and `recipients`. Go
/// `bindAddRecipient`.
fn add_recipient(
    session: &Session,
    path: &Path,
    recipients: &[OsString],
) -> Result<BindReport, Error> {
    // One read. The stat comes first, so a missing bundle gives "stat …",
    // and the unwrap cannot see a file that replaced this one.
    let file = IdentityFile::read_bundle_file(path)?;
    let mut bundle = file.bundle()?;
    let transport = session.transport();
    let extra = parse_recipients(recipients, &transport)?;
    if extra.is_empty() {
        return Err(envelope_key::Error::BundleNoRecipient { listing: false }.into());
    }
    // The full set is parsed before the set is loaded, as in Go. The parse
    // starts no plugin.
    let all: Vec<&str> = bundle
        .recipients()
        .iter()
        .chain(extra.strings())
        .map(String::as_str)
        .collect();
    parse_recipients(&all, &transport)?;
    // The pin unwraps through the plugin transport of the session, and the
    // new pin wraps through it (Go uses the UI of the set).
    let set = Set::from_files(
        std::slice::from_ref(&file),
        Arc::clone(session.cancel().flag()),
    )?
    .with_transport(Arc::clone(&transport))
    .with_terminal(session.terminal());
    // A bundle of plugin identities only stops here with no terminal,
    // before the pin unwrap and before any wrap.
    crate::identity::refuse_without_terminal(&set, session)?;
    bundle
        .add_recipients(&set, &extra)
        .map_err(|e| canceled_or(session, e.into()))?;
    commit(session, &mut bundle, path)
}

/// Replaces the identity lines of the bundle at `path`. Go
/// `bindReplaceIdentity`. The pin is not unwrapped.
fn replace_identity(
    session: &Session,
    path: &Path,
    identity_paths: &[PathBuf],
) -> Result<BindReport, Error> {
    let mut bundle = Bundle::read(path)?;
    let lines = identity_lines(identity_paths)?;
    bundle.replace_identities(&as_strs(&lines)?)?;
    commit(session, &mut bundle, path)
}

/// Writes the updated bundle to `<path>.tmp` and commits it by rename onto
/// `path`. The rename reads the cancel token of the session immediately
/// before it runs, so a cancel changes nothing.
fn commit(session: &Session, bundle: &mut Bundle, path: &Path) -> Result<BindReport, Error> {
    before_commit(session);
    bundle
        .replace(session.cancel().flag(), path, session.deps().txn_options())
        .map_err(|error| match error {
            // Go gives context.Canceled itself.
            envelope_key::Error::File(envelope_filetxn::Error::Canceled) => Error::Canceled,
            other => Error::Key(other),
        })?;
    Ok(report(path, bundle))
}

/// Gives the cancel if the token is set, else `error`. A Ctrl-C of the
/// terminal also stops the plugin of a wrap, so the wrap fails with an
/// error of the plugin. The token tells the cancel from a failure of the
/// plugin. The bind made no file at this point.
fn canceled_or(session: &Session, error: Error) -> Error {
    if session.cancel().is_set() {
        Error::Canceled
    } else {
        error
    }
}

/// Runs the seam `before_bundle_commit`. A test sets the token there.
fn before_commit(session: &Session) {
    #[cfg(test)]
    if let Some(before) = &session.deps().before_bundle_commit {
        before(session.cancel());
    }
    #[cfg(not(test))]
    let _ = session;
}

/// The report of the bundle at `path`. Go `bindReport`.
fn report(path: &Path, bundle: &Bundle) -> BindReport {
    BindReport {
        path: path.to_path_buf(),
        recipients: bundle.recipients().to_vec(),
        mac_key_id: bundle
            .mac_key_id()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
        identities: bundle.identity_lines().len(),
    }
}

/// Reads the identity lines of each file of `paths`, in path order. Go
/// `readIdentityLines`. Each line is a [`Secret`], so it is cleared on drop
/// and its `Debug` output shows no part of it.
///
/// # Errors
///
/// - [`envelope_key::Error::InvalidIdentity`] for no path, and for a file
///   with no identity line.
/// - The errors of [`IdentityFile::read`] and [`IdentityFile::lines`].
fn identity_lines(paths: &[PathBuf]) -> Result<Vec<Secret<Vec<u8>>>, Error> {
    if paths.is_empty() {
        return Err(envelope_key::Error::InvalidIdentity.into());
    }
    let mut lines = Vec::new();
    for path in paths {
        let got = IdentityFile::read(path)?.lines()?;
        if got.is_empty() {
            return Err(envelope_key::Error::InvalidIdentity.into());
        }
        lines.extend(got);
    }
    Ok(lines)
}

/// Borrows each line as a `&str`, with no copy of a secret. Go refuses a
/// line that is not UTF-8 at this point: in `normalizeIdentityLines`, after
/// the recipients are parsed.
///
/// # Errors
///
/// [`envelope_key::Error::InvalidIdentity`] for a line that is not UTF-8.
/// The error holds no part of the line.
fn as_strs(lines: &[Secret<Vec<u8>>]) -> Result<Vec<&str>, Error> {
    lines
        .iter()
        .map(|line| {
            std::str::from_utf8(line.expose())
                .map_err(|_| envelope_key::Error::InvalidIdentity.into())
        })
        .collect()
}

#[cfg(test)]
mod tests;
