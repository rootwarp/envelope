//! `bind`: make or update an identity bundle. The Go source is
//! `BindOptions` and `Bind` of `internal/pipeline/bind.go`.
//!
//! The bundles come in a later phase of the port. This module has the
//! options of the three modes, and [`bind`] is a stub that changes no file.

use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;

use crate::Session;
use crate::error::{Error, Feature};

/// The options of [`Session::bind`]. The Go source is `BindOptions` in
/// `internal/pipeline/bind.go`, with no `Terminal`: the Rust binary starts
/// no plugin.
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

/// Makes or updates the bundle of `options`. The command is not built yet:
/// it gives [`Feature::Bind`], writes no status line and changes no file.
pub(crate) fn bind(
    session: &Session,
    options: &BindOptions,
    status: &mut dyn Write,
) -> Result<(), Error> {
    let _ = (session, options, status);
    Err(Error::NotBuilt(Feature::Bind))
}

#[cfg(test)]
mod tests;
