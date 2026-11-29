//! The diagnosis of one attempt of a plugin identity.
//!
//! The Go sources are `diagnose` and `pluginProtocol` of
//! `internal/key/diagnose.go`, and `pluginIdentity` of
//! `internal/key/decrypt.go`. The set gives each plugin identity its own
//! decrypt call. A [`PluginAttempt`] wraps the [`PluginIdentity`] of that
//! call, records the outcome of its unwrap, and counts one interaction.
//! Then [`PluginAttempt::diagnose`] gives the error of the attempt.
//!
//! The class comes from the outcome of the unwrap, never from the number of
//! calls:
//!
//! 1. A cancel stays the cancel, as Go keeps `context.Canceled`.
//! 2. No unwrap: the header was refused before the identity was asked. The
//!    error is the malformed age file.
//! 3. An unwrap that gave a file key: the error comes after the unwrap, for
//!    example a payload chunk. The error goes on unchanged.
//! 4. No stanza for the identity: [`Error::PluginNoMatch`].
//! 5. A plugin binary that is not on `PATH`: [`Error::PluginNotInstalled`].
//! 6. A protocol failure: [`Error::PluginProtocol`]. As in Go, the full
//!    text of the client error tells the class: it holds `couldn't start
//!    plugin`, `failed to read line` or `malformed stanza`, also after the
//!    one line ([`PluginError::has_protocol_text`]).
//! 7. Each other plugin error: [`Error::PluginFailed`], with the one line of
//!    the client error.
//!
//! No diagnosis holds a part of the identity line other than the plugin
//! name (I-17). The line of a plugin error has 240 bytes or less, and it
//! stops at the first line break (`PluginError`).

use std::cell::RefCell;
use std::sync::atomic::{AtomicUsize, Ordering};

use envelope_age::plugin::PluginIdentity;
use envelope_age::{FileKey, PluginClass, PluginError, Stanza, UnwrapError};

use crate::error::Error;
use crate::identity::Identity;

/// The outcome of the unwrap of one attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    /// The decrypt did not call the unwrap.
    NotAttempted,
    /// The unwrap gave a file key, or a key that cannot pass the header MAC
    /// check.
    Unwrapped,
    /// The plugin found no stanza for the identity.
    NoMatch,
    /// The plugin or the client failed.
    Failed(PluginError),
}

/// One attempt of a plugin identity: the identity of one decrypt call, the
/// record of its unwrap and the interaction counter of the set. Go
/// `pluginIdentity`.
pub(crate) struct PluginAttempt<'a> {
    identity: &'a Identity,
    plugin: PluginIdentity,
    outcome: RefCell<Outcome>,
    interactions: &'a AtomicUsize,
}

impl<'a> PluginAttempt<'a> {
    /// Makes the attempt of `identity` with the plugin identity `plugin`.
    pub(crate) fn new(
        identity: &'a Identity,
        plugin: PluginIdentity,
        interactions: &'a AtomicUsize,
    ) -> PluginAttempt<'a> {
        PluginAttempt {
            identity,
            plugin,
            outcome: RefCell::new(Outcome::NotAttempted),
            interactions,
        }
    }

    /// Gives the error of the attempt for `error`, the error of the decrypt
    /// call. Go `diagnose`.
    pub(crate) fn diagnose(&self, error: Error) -> Error {
        if error.any_crypt(&|e| matches!(e, envelope_crypt::Error::Canceled)) {
            return error;
        }
        let name = self.plugin.name().to_owned();
        match self.outcome.replace(Outcome::NotAttempted) {
            Outcome::NotAttempted => envelope_crypt::Error::MalformedAge.into(),
            Outcome::Unwrapped => error,
            Outcome::NoMatch => Error::PluginNoMatch { name },
            Outcome::Failed(failure) => classify(&failure, name, self.identity),
        }
    }
}

impl envelope_age::Identity for PluginAttempt<'_> {
    fn unwrap(&self, stanzas: &[Stanza]) -> Result<FileKey, UnwrapError> {
        // The count comes before the plugin starts: a plugin that fails is
        // one interaction too.
        self.interactions.fetch_add(1, Ordering::SeqCst);
        let result = self.plugin.unwrap(stanzas);
        let outcome = match &result {
            Ok(_) | Err(UnwrapError::Invalid(_)) => Outcome::Unwrapped,
            Err(UnwrapError::NoMatch) => Outcome::NoMatch,
            Err(UnwrapError::Plugin(error)) => Outcome::Failed(error.clone()),
        };
        self.outcome.replace(outcome);
        result
    }
}

/// Gives the diagnosis of the plugin error `failure` of the plugin `name`.
fn classify(failure: &PluginError, name: String, identity: &Identity) -> Error {
    if failure.class() == PluginClass::NotFound {
        return Error::PluginNotInstalled { name };
    }
    if failure.has_protocol_text() {
        return Error::PluginProtocol { name };
    }
    Error::PluginFailed {
        name,
        source: identity.source().map(std::path::Path::to_path_buf),
        line: failure.line().to_owned(),
    }
}

#[cfg(test)]
mod tests;
