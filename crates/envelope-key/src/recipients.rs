//! The recipient set of a split. The Go source is `RecipientSet`,
//! `NewRecipientSet` and `ParseRecipients` of `internal/key/recipients.go`.
//!
//! The class of a recipient string comes from its bech32 human-readable
//! part, in this order, as in Go:
//!
//! 1. `age` is a native X25519 recipient.
//! 2. `age1pq` is a native hybrid recipient, not the plugin `pq`. A string
//!    that is not a hybrid key of age is not an age recipient.
//! 3. `age1<name>`, with a valid plugin name, is a plugin recipient: an
//!    [`envelope_age::plugin::PluginRecipient`]. The parse starts no
//!    process. Each encrypt of the set starts the plugin `age-plugin-<name>`
//!    through the transport of the set, one time for each header, as Go
//!    `plugin.NewRecipient` does. The plugin needs no card for a wrap.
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
//! before it touches a file calls [`RecipientSet::check_labels`] first. That
//! check starts no plugin. It passes a set with a plugin recipient, because
//! a plugin gives its labels in its wrap. The encrypt checks that set in
//! list order, as age does, so the texts are the Go texts.
//!
//! The pipeline does not depend on `envelope-age` (D2). Thus the set holds
//! the age recipients, and it gives the two steps of the encrypt of
//! `envelope-crypt` to the pipeline.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fmt;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::sync::Arc;

use envelope_age::plugin::{PluginRecipient, Transport};
use envelope_age::{EncryptError, Recipient, hybrid, x25519};

use crate::error::{BadRecipient, Error};
use crate::gostr::trim_space;
use crate::identity::Identity;
use crate::identity_file::{PLUGIN_PREFIX, X25519_HRP};
use crate::plugin::NoTransport;

/// The human-readable part of an X25519 recipient.
const X25519_RECIPIENT_HRP: &str = "age";

/// The human-readable part of a hybrid recipient. Go checks it before the
/// plugin class, because `pq` is a valid plugin name.
const HYBRID_RECIPIENT_HRP: &str = "age1pq";

/// The first part of the human-readable part of a plugin recipient, before
/// the plugin name.
const PLUGIN_RECIPIENT_PREFIX: &str = "age1";

/// The recipients of one split: the strings, in order, and the parsed
/// recipients, in the same order. A recipient is public, so the `Debug`
/// output shows the strings.
///
/// The set keeps the transport of its plugin recipients. Go keeps the UI of
/// the client in each plugin recipient for the same reason.
pub struct RecipientSet {
    strings: Vec<String>,
    recipients: Vec<Parsed>,
    transport: Arc<dyn Transport>,
}

/// One parsed recipient of a set.
enum Parsed {
    /// An X25519 recipient. age gives it no label.
    X25519(x25519::Recipient),
    /// A hybrid recipient of 1216 bytes, in a box. age gives it the label
    /// `postquantum`.
    Hybrid(Box<hybrid::Recipient>),
    /// A plugin recipient. The plugin gives its labels in each wrap.
    Plugin(PluginRecipient),
}

impl Parsed {
    /// The recipient for one call of `envelope-crypt`.
    fn age(&self) -> &dyn Recipient {
        match self {
            Parsed::X25519(recipient) => recipient,
            Parsed::Hybrid(recipient) => recipient.as_ref(),
            Parsed::Plugin(recipient) => recipient,
        }
    }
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
        recipients: vec![Parsed::X25519(recipient)],
        transport: Arc::new(NoTransport),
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
/// A set of a hybrid string and an X25519 string is not refused here, as in
/// Go. See [`RecipientSet::check_labels`].
///
/// Each plugin recipient of the set starts its plugin through `transport`
/// when the set encrypts. The parse starts no plugin. Go
/// `ParseRecipients` takes the UI of the client for the same reason.
///
/// # Errors
///
/// The error of the first string that is refused, in list order:
///
/// - [`Error::BadRecipient`] with [`BadRecipient::Malformed`] for a string
///   that is not a bech32 age recipient, with the Go text. That includes an
///   `age1pq` string that is not a hybrid key of age, and a plugin recipient
///   whose name makes a human-readable part of more than 83 characters.
/// - [`Error::BadRecipient`] with [`BadRecipient::IdentityLine`] for a
///   string that holds an identity line. The error holds no part of it.
pub fn parse_recipients<S: AsRef<OsStr>>(
    strs: &[S],
    transport: &Arc<dyn Transport>,
) -> Result<RecipientSet, Error> {
    let mut set = RecipientSet {
        strings: Vec::with_capacity(strs.len()),
        recipients: Vec::with_capacity(strs.len()),
        transport: Arc::clone(transport),
    };
    let mut seen: HashSet<&[u8]> = HashSet::with_capacity(strs.len());
    for raw in strs {
        let s = trim_space(raw.as_ref().as_bytes());
        if seen.contains(s) {
            continue;
        }
        let (string, recipient) = parse_recipient(s, transport)?;
        seen.insert(s);
        set.strings.push(string);
        set.recipients.push(recipient);
    }
    Ok(set)
}

/// Finds the class of one trimmed string and parses it. Go `parseRecipient`.
fn parse_recipient(s: &[u8], transport: &Arc<dyn Transport>) -> Result<(String, Parsed), Error> {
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
            Ok((text.to_owned(), Parsed::X25519(recipient)))
        }
        HYBRID_RECIPIENT_HRP => {
            let recipient = text.parse::<hybrid::Recipient>().map_err(|_| malformed())?;
            Ok((text.to_owned(), Parsed::Hybrid(Box::new(recipient))))
        }
        other => match other.strip_prefix(PLUGIN_RECIPIENT_PREFIX) {
            Some(name) if valid_plugin_name(name) => {
                let recipient =
                    PluginRecipient::new(text, Arc::clone(transport)).map_err(|_| malformed())?;
                Ok((text.to_owned(), Parsed::Plugin(recipient)))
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

    /// Gives the plugin name if the set is exactly one plugin recipient. Go
    /// `SolePlugin`: `None` for two plugin recipients, for a plugin and a
    /// native recipient, and for native recipients only.
    pub fn sole_plugin(&self) -> Option<&str> {
        match self.recipients.as_slice() {
            [Parsed::Plugin(recipient)] => Some(recipient.name()),
            _ => None,
        }
    }

    /// The transport of the plugin recipients of the set.
    pub(crate) fn transport(&self) -> &Arc<dyn Transport> {
        &self.transport
    }

    /// Checks the label rule of age for the set, before an encrypt. Go
    /// applies the rule in the encrypt. A caller that must refuse the set
    /// before it touches a file calls this function first. Each encrypt of
    /// the set also calls it.
    ///
    /// The check starts no plugin. A set with a plugin recipient passes,
    /// with no work: the encrypt checks that set, as Go does. Thus the
    /// order and the texts are the Go order and texts, for example the wrap
    /// error of a plugin that does not start, or the labels of a plugin at
    /// position 0. A set whose native recipients have one class also
    /// passes, with no work.
    ///
    /// For a mixed set of native recipients only, the function gives the
    /// error of the encrypt of age in Go: `encryptHdr` wraps each recipient
    /// in list order, and compares the labels of each recipient with the
    /// labels of the first one after its wrap. Thus the function seals a
    /// header of the set in memory and drops it. A wrap that fails before
    /// the first label mismatch, for example of a low-order X25519 key,
    /// gives its error with its position, as in Go.
    ///
    /// # Errors
    ///
    /// - [`Error::Crypt`] with the wrap error of age, for the first
    ///   recipient whose wrap fails before the first label mismatch.
    /// - [`Error::IncompatibleRecipients`] for each other set of a hybrid
    ///   recipient and an X25519 recipient, in each order.
    pub fn check_labels(&self) -> Result<(), Error> {
        if self
            .recipients
            .iter()
            .any(|recipient| matches!(recipient, Parsed::Plugin(_)))
        {
            return Ok(());
        }
        let hybrids = self
            .recipients
            .iter()
            .filter(|recipient| matches!(recipient, Parsed::Hybrid(_)))
            .count();
        if hybrids == 0 || hybrids == self.recipients.len() {
            return Ok(());
        }
        match envelope_crypt::seal(&self.age()) {
            Err(envelope_crypt::Error::Encrypt(EncryptError::IncompatibleLabels { .. }))
            | Ok(_) => Err(Error::IncompatibleRecipients),
            Err(error) => Err(Error::Crypt(error)),
        }
    }

    /// The recipients for one call of `envelope-crypt`.
    fn age(&self) -> Vec<&dyn Recipient> {
        self.recipients.iter().map(Parsed::age).collect()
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
