//! The recipient set of a split. The Go source is `RecipientSet`,
//! `NewRecipientSet` and `ParseRecipients` of `internal/key/recipients.go`.
//!
//! The class of a recipient string comes from its bech32 human-readable
//! part, in this order, as in Go:
//!
//! 1. `age` is a native X25519 recipient.
//! 2. `age1pq` is a native hybrid recipient, not the plugin `pq`. Hybrid keys
//!    come in a later phase of the port: [`Error::HybridKeys`].
//! 3. `age1<name>`, with a valid plugin name, is a plugin recipient. This
//!    build has no plugin support (FR-RS-11), so it refuses the string with
//!    [`BadRecipient::Plugin`]. It starts no process (I-13).
//!
//! Each other string is not an age recipient: [`BadRecipient::Malformed`].
//! Each refusal comes from the parse, before a set exists. Thus no header is
//! sealed for a set with a refused string.
//!
//! The pipeline does not depend on `envelope-age` (D2). Thus the set holds
//! the age recipients, and it gives the two steps of the encrypt of
//! `envelope-crypt` to the pipeline.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fmt;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;

use envelope_age::{Recipient, x25519};

use crate::error::{BadRecipient, Error};
use crate::gostr::trim_space;
use crate::identity::Identity;
use crate::identity_file::{PLUGIN_PREFIX, X25519_HRP};

/// The human-readable part of an X25519 recipient.
const X25519_RECIPIENT_HRP: &str = "age";

/// The human-readable part of a hybrid recipient. Go checks it before the
/// plugin class, because `pq` is a valid plugin name.
const HYBRID_RECIPIENT_HRP: &str = "age1pq";

/// The first part of the human-readable part of a plugin recipient, before
/// the plugin name.
const PLUGIN_RECIPIENT_PREFIX: &str = "age1";

/// The recipients of one split: the strings and the parsed recipients, in
/// the same order. A recipient is public, so the `Debug` output shows the
/// strings.
pub struct RecipientSet {
    strings: Vec<String>,
    recipients: Vec<x25519::Recipient>,
}

impl fmt::Debug for RecipientSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecipientSet")
            .field("strings", &self.strings)
            .finish()
    }
}

/// Makes the set of the recipient of `identity`. Go `NewRecipientSet`. A v1
/// split encrypts to this set.
///
/// # Errors
///
/// [`Error::NoNativeRecipient`] for an identity with no recipient string.
pub fn new_recipient_set(identity: &Identity) -> Result<RecipientSet, Error> {
    let recipient = identity.x25519_recipient()?;
    Ok(RecipientSet {
        strings: vec![recipient.to_string()],
        recipients: vec![recipient],
    })
}

/// Parses recipient strings into a set. Go `ParseRecipients`.
///
/// The function trims the white space of each string, as Go
/// `strings.TrimSpace` does. It removes a duplicate of a trimmed string and
/// keeps the order of first use. The dedup compares strings, not keys, as in
/// Go. Then it finds the class of each string and parses it. An empty list
/// gives an empty set, as in Go. The encrypt of an empty set fails.
///
/// # Errors
///
/// The error of the first string that is refused, in list order:
///
/// - [`Error::BadRecipient`] with [`BadRecipient::Malformed`] for a string
///   that is not a bech32 age recipient, with the Go text.
/// - [`Error::BadRecipient`] with [`BadRecipient::Plugin`] for a plugin
///   recipient.
/// - [`Error::BadRecipient`] with [`BadRecipient::IdentityLine`] for a
///   string that holds an identity line. The error holds no part of it.
/// - [`Error::HybridKeys`] for a hybrid recipient.
pub fn parse_recipients<S: AsRef<OsStr>>(strs: &[S]) -> Result<RecipientSet, Error> {
    let mut set = RecipientSet {
        strings: Vec::with_capacity(strs.len()),
        recipients: Vec::with_capacity(strs.len()),
    };
    let mut seen: HashSet<&[u8]> = HashSet::with_capacity(strs.len());
    for raw in strs {
        let s = trim_space(raw.as_ref().as_bytes());
        if seen.contains(s) {
            continue;
        }
        let (string, recipient) = parse_recipient(s)?;
        seen.insert(s);
        set.strings.push(string);
        set.recipients.push(recipient);
    }
    Ok(set)
}

/// Finds the class of one trimmed string and parses it. Go `parseRecipient`.
fn parse_recipient(s: &[u8]) -> Result<(String, x25519::Recipient), Error> {
    // Before any decode, so that no copy of a secret goes into an error.
    if holds_identity_line(s) {
        return Err(Error::BadRecipient(BadRecipient::IdentityLine));
    }
    let malformed = || Error::BadRecipient(BadRecipient::Malformed(s.to_vec()));
    let text = str::from_utf8(s).map_err(|_| malformed())?;
    let hrp = envelope_age::decode_hrp(text).map_err(|_| malformed())?;
    match hrp.as_str() {
        X25519_RECIPIENT_HRP => {
            let recipient = text.parse::<x25519::Recipient>().map_err(|_| malformed())?;
            Ok((text.to_owned(), recipient))
        }
        HYBRID_RECIPIENT_HRP => Err(Error::HybridKeys),
        other => match other.strip_prefix(PLUGIN_RECIPIENT_PREFIX) {
            Some(name) if valid_plugin_name(name) => {
                Err(Error::BadRecipient(BadRecipient::Plugin(text.to_owned())))
            }
            _ => Err(malformed()),
        },
    }
}

/// Tells if `name` is a plugin name, as `validPluginName` of
/// `filippo.io/age/plugin` does: not empty, and only ASCII letters, digits
/// and `+-._`.
pub(crate) fn valid_plugin_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-._".contains(&b))
}

/// Tells if `s` holds the prefix of an identity line, in each case. An X25519
/// and a hybrid line start with the X25519 prefix, and a plugin line starts
/// with the plugin prefix. The search makes no copy of `s`.
fn holds_identity_line(s: &[u8]) -> bool {
    [X25519_HRP, PLUGIN_PREFIX].iter().any(|prefix| {
        s.windows(prefix.len())
            .any(|window| window.eq_ignore_ascii_case(prefix.as_bytes()))
    })
}

impl RecipientSet {
    /// The recipient strings, in order. Go `Strings`.
    pub fn strings(&self) -> &[String] {
        &self.strings
    }

    /// The number of recipients. Go `Len`.
    pub fn len(&self) -> usize {
        self.recipients.len()
    }

    /// Tells if the set has no recipient.
    pub fn is_empty(&self) -> bool {
        self.recipients.is_empty()
    }

    /// The recipients for one call of `envelope-crypt`.
    fn age(&self) -> Vec<&dyn Recipient> {
        self.recipients
            .iter()
            .map(|recipient| recipient as &dyn Recipient)
            .collect()
    }

    /// Seals the header of a payload for the set: the first step of
    /// [`envelope_crypt::Sealed::encrypt_into`]. The caller then knows the
    /// ciphertext length and sizes its buffer one time.
    ///
    /// # Errors
    ///
    /// [`Error::Crypt`] if the header cannot be sealed, for example for an
    /// empty set.
    pub fn seal(&self) -> Result<envelope_crypt::Sealed, Error> {
        envelope_crypt::seal(&self.age()).map_err(Error::Crypt)
    }

    /// Encrypts `src` to the set into `dst`, and gives the count of the bytes
    /// that it wrote. Go `Encrypt`.
    ///
    /// # Errors
    ///
    /// [`Error::Crypt`] with the error of [`envelope_crypt::encrypt`].
    pub fn encrypt<R: Read, W: Write + ?Sized>(&self, dst: &mut W, src: R) -> Result<u64, Error> {
        envelope_crypt::encrypt(dst, src, &self.age()).map_err(Error::Crypt)
    }

    /// Encrypts a small blob, for example a manifest body, to the set. Go
    /// `EncryptBytes`.
    ///
    /// # Errors
    ///
    /// [`Error::Crypt`] if the header cannot be sealed.
    pub fn encrypt_bytes(&self, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        envelope_crypt::encrypt_bytes(plaintext, &self.age()).map_err(Error::Crypt)
    }
}

#[cfg(test)]
pub(crate) mod tests;
