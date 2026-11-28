//! The recipient set of a split. The Go source is `RecipientSet` of
//! `internal/key/recipients.go`, the native set of one identity.
//!
//! The pipeline does not depend on `envelope-age` (D2). Thus the set holds
//! the age recipients, and it gives the two steps of the encrypt of
//! `envelope-crypt` to the pipeline.

use std::fmt;

use envelope_age::{Recipient, x25519};

use crate::error::Error;
use crate::identity::Identity;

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

impl RecipientSet {
    /// Makes the set of the recipient of `identity`. Go `NewRecipientSet`.
    ///
    /// # Errors
    ///
    /// [`Error::NoNativeRecipient`] for an identity with no recipient
    /// string.
    pub fn from_identity(identity: &Identity) -> Result<RecipientSet, Error> {
        let recipient = identity.x25519_recipient()?;
        Ok(RecipientSet {
            strings: vec![recipient.to_string()],
            recipients: vec![recipient],
        })
    }

    /// The recipient strings, in order. Go `Strings`.
    pub fn strings(&self) -> &[String] {
        &self.strings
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
    /// [`Error::Crypt`] if the header cannot be sealed.
    pub fn seal(&self) -> Result<envelope_crypt::Sealed, Error> {
        envelope_crypt::seal(&self.age()).map_err(Error::Crypt)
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
mod tests;
