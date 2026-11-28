//! The recipient set of a split. The Go source is `RecipientSet`,
//! `NewRecipientSet` and `ParseRecipients` of `internal/key/recipients.go`.
//!
//! The class of a recipient string comes from its bech32 human-readable
//! part, in this order, as in Go:
//!
//! 1. `age` is a native X25519 recipient.
//! 2. `age1pq` is a native hybrid recipient, not the plugin `pq`. A key
//!    that is not 1216 bytes is [`BadRecipient::Malformed`], as in Go. The
//!    set holds the string, as in Go. Hybrid keys come in a later phase of the
//!    port, so the label check and each encrypt of the set give
//!    [`Error::HybridKeys`].
//! 3. `age1<name>`, with a valid plugin name, is a plugin recipient. This
//!    build has no plugin support (FR-RS-11), so it refuses the string with
//!    [`BadRecipient::Plugin`]. It starts no process (I-13).
//!
//! Each other string is not an age recipient: [`BadRecipient::Malformed`].
//! Each refusal of a string comes from the parse, before a set exists. Thus
//! no header is sealed for a set with a refused string.
//!
//! The label rule of age comes after the parse, as in Go, where the encrypt
//! applies it. age gives a hybrid recipient the label `postquantum`, and each
//! recipient of a file must have the same labels. Thus a set of a hybrid
//! recipient and an X25519 recipient parses, and
//! [`RecipientSet::check_labels`] and each encrypt refuse it with
//! [`Error::IncompatibleRecipients`]. A caller that must refuse the set
//! before it touches a file calls [`RecipientSet::check_labels`] first.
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

/// The number of characters after the separator of a hybrid recipient: 1946
/// characters of 5 bits for the 1216 bytes of the key, and 6 characters of
/// checksum. The bech32 decode refuses each other padding, so this count is
/// the key length of Go `ParseHybridRecipient`.
const HYBRID_RECIPIENT_DATA_CHARS: usize = 1952;

/// The first part of the human-readable part of a plugin recipient, before
/// the plugin name.
const PLUGIN_RECIPIENT_PREFIX: &str = "age1";

/// The recipients of one split: the strings, in order, and the parsed X25519
/// recipients, in the same order. A hybrid string has no parsed recipient
/// in this phase: the set counts it. A recipient is public, so the `Debug`
/// output shows the strings.
pub struct RecipientSet {
    strings: Vec<String>,
    recipients: Vec<x25519::Recipient>,
    hybrid: usize,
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
        hybrid: 0,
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
/// A hybrid string is not refused here, as in Go. See
/// [`RecipientSet::check_labels`].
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
pub fn parse_recipients<S: AsRef<OsStr>>(strs: &[S]) -> Result<RecipientSet, Error> {
    let mut set = RecipientSet {
        strings: Vec::with_capacity(strs.len()),
        recipients: Vec::with_capacity(strs.len()),
        hybrid: 0,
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
        match recipient {
            Some(recipient) => set.recipients.push(recipient),
            None => set.hybrid += 1,
        }
    }
    Ok(set)
}

/// Finds the class of one trimmed string and parses it. Go `parseRecipient`.
/// A hybrid string gives no parsed recipient in this phase.
fn parse_recipient(s: &[u8]) -> Result<(String, Option<x25519::Recipient>), Error> {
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
            Ok((text.to_owned(), Some(recipient)))
        }
        HYBRID_RECIPIENT_HRP => {
            // Go ParseHybridRecipient refuses a key of another length.
            let data = text.rsplit_once('1').map_or("", |(_, data)| data);
            if data.chars().count() != HYBRID_RECIPIENT_DATA_CHARS {
                return Err(malformed());
            }
            Ok((text.to_owned(), None))
        }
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
        self.strings.len()
    }

    /// Tells if the set has no recipient.
    pub fn is_empty(&self) -> bool {
        self.strings.is_empty()
    }

    /// Checks the label rule of age for the set, before an encrypt. Go
    /// applies the rule in the encrypt. A caller that must refuse the set
    /// before it touches a file calls this function first. Each encrypt of
    /// the set also calls it.
    ///
    /// # Errors
    ///
    /// - [`Error::IncompatibleRecipients`] for a hybrid recipient and an
    ///   X25519 recipient in one set, in each order.
    /// - [`Error::HybridKeys`] for a set of hybrid recipients only. Hybrid
    ///   keys come in a later phase.
    pub fn check_labels(&self) -> Result<(), Error> {
        match (self.hybrid, self.recipients.len()) {
            (0, _) => Ok(()),
            (_, 0) => Err(Error::HybridKeys),
            _ => Err(Error::IncompatibleRecipients),
        }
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
    /// - The errors of [`RecipientSet::check_labels`].
    /// - [`Error::Crypt`] if the header cannot be sealed, for example for an
    ///   empty set.
    pub fn seal(&self) -> Result<envelope_crypt::Sealed, Error> {
        self.check_labels()?;
        envelope_crypt::seal(&self.age()).map_err(Error::Crypt)
    }

    /// Encrypts `src` to the set into `dst`, and gives the count of the bytes
    /// that it wrote. Go `Encrypt`.
    ///
    /// # Errors
    ///
    /// - The errors of [`RecipientSet::check_labels`], before a byte is
    ///   written.
    /// - [`Error::Crypt`] with the error of [`envelope_crypt::encrypt`].
    pub fn encrypt<R: Read, W: Write + ?Sized>(&self, dst: &mut W, src: R) -> Result<u64, Error> {
        self.check_labels()?;
        envelope_crypt::encrypt(dst, src, &self.age()).map_err(Error::Crypt)
    }

    /// Encrypts a small blob, for example a manifest body, to the set. Go
    /// `EncryptBytes`.
    ///
    /// # Errors
    ///
    /// - The errors of [`RecipientSet::check_labels`].
    /// - [`Error::Crypt`] if the header cannot be sealed.
    pub fn encrypt_bytes(&self, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        self.check_labels()?;
        envelope_crypt::encrypt_bytes(plaintext, &self.age()).map_err(Error::Crypt)
    }
}

#[cfg(test)]
pub(crate) mod tests;
