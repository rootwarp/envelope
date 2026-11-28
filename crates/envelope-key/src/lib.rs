//! Identities, recipients, bundles, the identity set and the MAC keys of Envelope.
//!
//! The Go source is `internal/key`. At this stage the crate has the file
//! identity of Phase 1 of the Go history, and the native identity set that
//! opens a v1 manifest.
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
//!   human-readable part. It parses X25519 recipients. It refuses a plugin
//!   recipient with [`BadRecipient::Plugin`], because this build has no
//!   plugin support, and a hybrid recipient with [`Error::HybridKeys`]. It
//!   starts no process.
//! - [`Set::load`] reads the X25519 identities of each `-identity` path, in
//!   path order. [`Set::decrypt_bytes`] and [`Set::decrypt_to`] call
//!   `envelope_age::decrypt` one time for each identity (AD-3, ADR-0015),
//!   and join the errors, so one identity cannot hide the diagnosis of
//!   another (AD-7). The set reads the cancel token before each attempt.
//! - [`ManifestKeys`] is the view of a set for one manifest. Its MAC key for
//!   version 1 is the key of the identity that opened the manifest (I-10).
//!   [`ManifestKeys::key_id_for`] decrypts nothing (I-11).
//!
//! # MAC keys
//!
//! The v1 manifest MAC key is HKDF-SHA256 of the X25519 scalar, with the
//! salt `envelope` and the info `envelope v1 manifest mac`, as in Go
//! ([`Identity::manifest_mac_key`]).
//!
//! # Secrets
//!
//! The bytes of an identity file and the identity are secrets (AD-6). They
//! are cleared on drop, and their `Debug` output shows no content. No error
//! holds a part of an identity line (I-17): each parse failure of
//! `envelope-age` becomes [`Error::InvalidIdentity`], and the crate never
//! shows the text of [`envelope_age::KeyError`] for a parse failure.
#![forbid(unsafe_code)]

mod error;
mod gostr;
mod identity;
mod identity_file;
mod isprint;
mod mac;
mod recipients;
mod set;

pub use error::{BadRecipient, Error};
pub use identity::{Identity, create, load};
pub use identity_file::{IDENTITY_FILE_MAX_BYTES, IdentityFile, LineKind};
pub use mac::{MAC_KEY_LEN, MacKey};
pub use recipients::{RecipientSet, new_recipient_set, parse_recipients};
pub use set::{ManifestKeys, Set};
