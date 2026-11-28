//! The `bind` command.
//!
//! The Go source is `cmd/envelope/bind.go`. `bind` has three modes, and no
//! flag of a mode can be required, so each flag is optional and the handler
//! selects the mode. A command line that selects no mode, or more than one,
//! is a usage error with the Go text and the three usage lines. A recipient
//! string that the pipeline refuses is also a usage error, as in Go.
//!
//! The pipeline of `bind` comes with the bundles. Until then a valid command
//! line gives `bind is not built yet`, exit code 1, and no file changes.

use std::io::Write;
use std::sync::Arc;

use envelope_pipeline::{BindMode, BindOptions, Cancel, Session};

use crate::app::{Action, Command, Io, paths, strings};
use crate::error::{Error, UsageReason, usage_fail};
use crate::parser::{Flag, FlagKind, Invocation};
use crate::usage::{DESCRIPTION_BIND, SUMMARY_BIND, USAGE_BIND};

/// The flag of the identity files of a new bundle.
const IDENTITY: &str = "identity";

/// The flag of the recipient strings of a new bundle.
const RECIPIENT: &str = "recipient";

/// The flag of the bundle to update.
const BUNDLE: &str = "bundle";

/// The flag of the recipient strings to add to a bundle.
const ADD_RECIPIENT: &str = "add-recipient";

/// The flag of the identity files that replace the lines of a bundle.
const REPLACE_IDENTITY: &str = "replace-identity";

/// The flag of the new bundle.
const OUT: &str = "out";

/// The text of a command line that selects no mode or more than one. Go
/// `errBindFlags`.
const BIND_FLAGS: &str = "bind needs exactly one of -identity/-out, -bundle/-add-recipient, or \
                          -bundle/-replace-identity";

/// The row of `bind` in the command table. The flags are in the Go order.
pub(crate) const BIND: Command = Command {
    name: "bind",
    summary: SUMMARY_BIND,
    usage: USAGE_BIND,
    description: DESCRIPTION_BIND,
    flags: &[
        Flag::optional(IDENTITY, FlagKind::PathList).with_help("identity `FILE`"),
        Flag::optional(RECIPIENT, FlagKind::StringList).with_help("public age recipient"),
        Flag::optional(BUNDLE, FlagKind::Path).with_help("identity bundle `FILE`"),
        Flag::optional(ADD_RECIPIENT, FlagKind::StringList)
            .with_help("public age recipient to add"),
        Flag::optional(REPLACE_IDENTITY, FlagKind::PathList)
            .with_help("replacement identity `FILE`"),
        Flag::optional(OUT, FlagKind::Path).with_help("bundle `FILE`"),
    ],
    action: Action::Run(bind),
};

/// Makes or updates the bundle of the mode that the flags select.
fn bind(invocation: &Invocation, io: &mut Io<'_>) -> Result<(), Error> {
    let session = Session::new(Cancel::new(Arc::clone(io.cancel)));
    bind_with(invocation, io, |options, status| {
        session.bind(options, status)
    })
}

/// Selects the mode, then calls `run` with the options. The status lines of
/// `run` go to stderr. The handler gives the pipeline function as `run`, and
/// a test gives a fake.
///
/// A command line with no mode, or with more than one, gives the usage error
/// of `bind` with the Go text, and `run` is not called. An error of `run`
/// that [`envelope_pipeline::Error::is_bad_recipient`] finds is also a usage
/// error, with the text of the error and no prefix, as in Go.
fn bind_with(
    invocation: &Invocation,
    io: &mut Io<'_>,
    run: impl FnOnce(&BindOptions, &mut dyn Write) -> Result<(), envelope_pipeline::Error>,
) -> Result<(), Error> {
    let Some(mode) = bind_mode(invocation) else {
        let reason = UsageReason::Rejected(BIND_FLAGS.as_bytes().to_vec());
        return Err(usage_fail(io.stderr, USAGE_BIND, Some(reason)));
    };
    match run(&BindOptions { mode }, io.stderr) {
        Err(error) if error.is_bad_recipient() => {
            let reason = UsageReason::Rejected(error.render());
            Err(usage_fail(io.stderr, USAGE_BIND, Some(reason)))
        }
        result => Ok(result?),
    }
}

/// The mode that the flags select, with the rules of Go `bindOptions`:
///
/// - create: `-out` and `-identity`, with no `-bundle`, `-add-recipient`
///   or `-replace-identity`. `-recipient` is optional here, as in Go.
/// - add-recipient: `-bundle` and `-add-recipient`, with no other flag.
/// - replace-identity: `-bundle` and `-replace-identity`, with no other
///   flag.
///
/// The three rules exclude each other. `None` if no rule matches.
fn bind_mode(invocation: &Invocation) -> Option<BindMode> {
    let out = invocation.path(OUT);
    let bundle = invocation.path(BUNDLE);
    let identity = paths(invocation, IDENTITY);
    let recipients = strings(invocation, RECIPIENT);
    let add = strings(invocation, ADD_RECIPIENT);
    let replace = paths(invocation, REPLACE_IDENTITY);

    let only_bundle = out.is_none() && identity.is_empty() && recipients.is_empty();
    match (out, bundle) {
        (Some(out), None) if !identity.is_empty() && add.is_empty() && replace.is_empty() => {
            Some(BindMode::Create {
                identity_paths: identity,
                recipients,
                out_path: out.to_path_buf(),
            })
        }
        (_, Some(bundle)) if only_bundle && !add.is_empty() && replace.is_empty() => {
            Some(BindMode::AddRecipient {
                bundle_path: bundle.to_path_buf(),
                recipients: add,
            })
        }
        (_, Some(bundle)) if only_bundle && !replace.is_empty() && add.is_empty() => {
            Some(BindMode::ReplaceIdentity {
                bundle_path: bundle.to_path_buf(),
                identity_paths: replace,
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests;
