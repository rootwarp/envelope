//! Identities, recipients, bundles, the identity set and the MAC keys of Envelope.
//!
//! The Go source is `internal/key`. The crate has the file identity of
//! Phase 1 of the Go history, the hybrid identity and recipient, the
//! identity bundle format v1, and the identity set that opens a v1 manifest
//! and a v2 manifest.
//!
//! - [`create`] makes a new identity file with the durability sequence of the
//!   Go binary: `O_EXCL` with mode 0600, write, sync, close, chmod 0600 and a
//!   sync of the directory. It never changes an existing file.
//! - [`IdentityFile::read`] reads an identity file with one bounded read.
//!   [`IdentityFile::single`] parses exactly one X25519 identity. [`load`]
//!   does the two steps.
//! - [`Identity::recipient_string`] gives the `age1` recipient.
//!   [`new_recipient_set`] gives the recipient set of a v1 split.
//!   [`RecipientSet::seal`] seals the header of the payload, and
//!   [`RecipientSet::encrypt_bytes`] encrypts the manifest body.
//! - [`parse_recipients`] trims the recipient strings, removes the
//!   duplicates and finds the class of each string from its bech32
//!   human-readable part. It parses X25519, hybrid and plugin recipients,
//!   and it starts no process. Each encrypt of a set with a plugin
//!   recipient starts the plugin through the [`plugin::Transport`] of the
//!   parse. [`RecipientSet::sole_plugin`] tells if the set is one plugin
//!   recipient only. [`RecipientSet::check_labels`] and each encrypt of the
//!   set refuse a mixed set of hybrid and X25519 recipients with
//!   [`Error::IncompatibleRecipients`], as age does. For a set with a plugin
//!   recipient, only the encrypt checks the labels, in list order.
//! - [`new_bundle`] makes an identity bundle of format v1 (ADR-0013): a new
//!   seed from `getrandom`, its public MAC key id, and the pin, that is the
//!   seed wrapped to the recipients. [`Bundle::parse`] and
//!   [`Bundle::marshal`] read and write the format of the Go binary byte for
//!   byte. The parser accepts a plugin recipient and a plugin identity line
//!   of a Go bundle, and starts no process. [`Bundle::add_recipients`] wraps
//!   the same seed to a larger set, and [`Bundle::replace_identities`] keeps
//!   the pin byte for byte. [`Bundle::write_new`] and [`Bundle::replace`]
//!   write a bundle. [`is_bundle`] finds the header.
//! - [`Set::load`] reads the identities of each `-identity` path: the
//!   native identities first, then the plugin identities, each group in
//!   path order. A bundle gives its identity lines and its pin. A line with
//!   the prefix `AGE-PLUGIN-` gives a [`Kind::Plugin`] identity that keeps
//!   the full line as a secret. The load starts no plugin. A line with the
//!   prefix `AGE-SECRET-KEY-PQ-1` gives a native hybrid identity with no
//!   X25519 scalar: its v1 MAC key is [`Error::NoScalar`], so it needs the
//!   pin of a bundle (ADR-0013). [`Set::decrypt_bytes`] and
//!   [`Set::decrypt_to`] call `envelope_age::decrypt` one time for each
//!   identity, with that identity only (AD-3, ADR-0015, I-13), and join the
//!   errors, so one identity cannot hide the diagnosis of another (AD-7).
//!   The attempt of a plugin identity starts the plugin through the
//!   transport of [`Set::with_transport`], and counts one interaction
//!   ([`Set::interactions`]). Its error is the Go diagnosis:
//!   [`Error::PluginNotInstalled`], [`Error::PluginProtocol`],
//!   [`Error::PluginFailed`] or [`Error::PluginNoMatch`]. The set reads the
//!   cancel token before each attempt.
//! - A plugin attempt needs the terminal of the run
//!   ([`Set::with_terminal`]). The set opens it through a
//!   [`TerminalSource`] at the first plugin attempt. With no terminal, the
//!   attempt gives [`Error::NoTerminal`] and starts no plugin. The plugin
//!   UI writes each `msg` of the plugin and the wait notice
//!   `waiting on age-plugin-<name>...` on the [`Terminal`].
//! - [`ManifestKeys`] is the view of a set for one manifest. Its MAC key for
//!   version 1 is the key of the identity that opened the manifest (I-10).
//!   Its MAC key for version 2 is the key of the pin.
//!   [`ManifestKeys::key_id_for`] reads the recorded key id and decrypts
//!   nothing. The pin is unwrapped at the first [`Set::key_for`] of the pin
//!   source only, and the key is kept for the set (I-11).
//!
//! # MAC keys
//!
//! The v1 manifest MAC key is HKDF-SHA256 of the X25519 scalar, with the
//! salt `envelope` and the info `envelope v1 manifest mac`, as in Go
//! ([`Identity::manifest_mac_key`]). The v2 manifest MAC key and the MAC key
//! id are HKDF-SHA256 of the seed of a pin, with the same salt and the infos
//! `envelope v2 manifest mac` and `envelope v2 manifest mac key id`.
//!
//! # Secrets
//!
//! The bytes of an identity file, the identity, the identity lines of a
//! bundle and the seed of a pin are secrets (AD-6). They
//! are cleared on drop, and their `Debug` output shows no content. No error
//! holds a part of an identity line (I-17): each parse failure of
//! `envelope-age` becomes [`Error::InvalidIdentity`], and the crate never
//! shows the text of [`envelope_age::KeyError`] for a parse failure.
#![forbid(unsafe_code)]

mod bundle;
mod clientui;
mod diagnose;
mod error;
mod gostr;
mod identity;
mod identity_file;
mod isprint;
mod mac;
mod recipients;
mod set;
mod terminal;

pub use bundle::{Bundle, new_bundle};
/// The secret type of `envelope-age`, for the crates that do not depend on
/// `envelope-age` (D2). Its `Debug` output shows no part of the value.
pub use envelope_age::Secret;
pub use error::{BadRecipient, Error};
pub use identity::{Identity, Kind, create, load};
pub use identity_file::{IDENTITY_FILE_MAX_BYTES, IdentityFile, is_bundle};
pub use mac::{MAC_KEY_ID_LEN, MAC_KEY_LEN, MacKey};
pub use recipients::{RecipientSet, new_recipient_set, parse_recipients};
pub use set::{ManifestKeys, Set};
pub use terminal::{Terminal, TerminalSource};

/// The plugin transport of `envelope-age`, for the crates that do not depend
/// on `envelope-age` (D2). The pipeline holds a [`plugin::Transport`], and
/// the binary implements it with a process.
pub mod plugin {
    pub use envelope_age::plugin::{Connection, Phase, Shutdown, Transport, valid_plugin_name};
    pub use envelope_age::{PluginClass, PluginError};

    /// A transport that starts no plugin. Each spawn fails with the class
    /// [`PluginClass::NotFound`]. A run with no transport of the binary, for
    /// example a test, uses it. The set of a v1 split also holds it, because
    /// that set has no plugin recipient.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct NoTransport;

    impl Transport for NoTransport {
        fn spawn(&self, name: &str, _phase: Phase) -> Result<Connection, PluginError> {
            Err(PluginError::new(
                PluginClass::NotFound,
                name,
                "couldn't start plugin: this run has no plugin transport",
            ))
        }
    }
}
