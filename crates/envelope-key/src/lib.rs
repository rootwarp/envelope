//! Identities, recipients, bundles, the identity set and the MAC keys of Envelope.
//!
//! The Go source is `internal/key`. At this stage the crate has the file
//! identity of Phase 1 of the Go history: exactly one X25519 identity in one
//! file.
//!
//! - [`create`] makes a new identity file with the durability sequence of the
//!   Go binary: `O_EXCL` with mode 0600, write, sync, close, chmod 0600 and a
//!   sync of the directory. It never changes an existing file.
//! - [`IdentityFile::read`] reads an identity file with one bounded read.
//!   [`IdentityFile::single`] parses exactly one X25519 identity. [`load`]
//!   does the two steps.
//! - [`Identity::recipient_string`] gives the `age1` recipient.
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
mod identity;
mod identity_file;

pub use error::Error;
pub use identity::{Identity, create, load};
pub use identity_file::{IDENTITY_FILE_MAX_BYTES, IdentityFile, LineKind};
