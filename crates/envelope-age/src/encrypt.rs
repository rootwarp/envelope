//! The encryption of a file to a list of recipients.
//!
//! The Go source is `Encrypt` and `encryptHdr` of `age.go` of
//! `filippo.io/age` v1.3.1. Go writes the header and gives the stream writer
//! in one call. This crate has two steps, [`seal_header`] and
//! [`SealedHeader::into_writer`]. Thus the caller knows the length of the
//! ciphertext before the payload starts, and can size its buffer one time
//! (AD-8).

use core::fmt;
use std::io::{self, Write};

use crate::Secret;
use crate::error::EncryptError;
use crate::format::{Header, MAC_SIZE, SCRYPT_TAG, Stanza};
use crate::primitives::{self, FILE_KEY_SIZE, FileKey, KEY_SIZE, PAYLOAD_NONCE_SIZE, TAG_SIZE};
use crate::stream::{CHUNK_SIZE, StreamWriter};

/// A key that can wrap the file key into stanzas of its type.
///
/// The X25519 and the hybrid recipients of this crate implement the trait.
/// A test can implement it for a recipient that fails or that gives labels.
pub trait Recipient {
    /// Gives the stanzas for the header, and the labels of this recipient.
    ///
    /// [`seal_header`] refuses a list of recipients whose sorted label sets
    /// are not all equal. A hybrid recipient gives the label `postquantum`,
    /// so it cannot be mixed with an X25519 recipient.
    ///
    /// # Errors
    ///
    /// Gives an [`EncryptError`] if the recipient cannot wrap the key.
    fn wrap(&self, file_key: &FileKey) -> Result<(Vec<Stanza>, Vec<String>), EncryptError>;
}

/// A header with its MAC, and the payload key. It knows the length of the
/// ciphertext before the payload starts.
///
/// The payload key is a secret. The type has no `Clone`, and its `Debug`
/// output shows no byte. The key is cleared when the value is dropped.
///
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<envelope_age::SealedHeader>();
/// ```
pub struct SealedHeader {
    /// The encoded header, with the MAC line.
    header: Vec<u8>,
    /// The payload nonce, the first 16 bytes of the payload.
    nonce: [u8; PAYLOAD_NONCE_SIZE],
    /// The payload key, from the file key and the payload nonce.
    payload_key: Secret<[u8; KEY_SIZE]>,
}

// The payload key clears its bytes on drop only if the type of its field
// does (AD-6). With a field type that does not clear on drop, this item does
// not compile.
const _: fn(&SealedHeader) = |sealed| {
    fn clears_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    clears_on_drop(&sealed.payload_key);
};

/// The random source of [`seal_header_with`].
type Fill<'a> = &'a mut dyn FnMut(&mut [u8]) -> Result<(), getrandom::Error>;

/// Makes a new file key, wraps it for each recipient and seals the header
/// with the header MAC. Also makes the payload nonce.
///
/// The file key and the payload nonce come from the random source of the
/// system (AD-15). The file key is cleared when the function returns. The
/// stanzas are in the sequence of the recipients.
///
/// # Errors
///
/// - [`EncryptError::NoRecipients`] for an empty list.
/// - [`EncryptError::Wrap`] if a recipient fails. It holds the position of
///   the recipient and its error.
/// - [`EncryptError::Wrap`] with [`EncryptError::MalformedStanza`] if a
///   recipient gives a stanza line that the reader refuses, or a stanza of
///   the type `scrypt`.
/// - [`EncryptError::IncompatibleLabels`] if the sorted label set of a
///   recipient is not equal to the label set of the first recipient.
/// - [`EncryptError::NoStanza`] if the recipients give no stanza in total.
/// - [`EncryptError::Random`] if the random source fails.
pub fn seal_header(recipients: &[&dyn Recipient]) -> Result<SealedHeader, EncryptError> {
    seal_header_with(recipients, &mut getrandom::fill)
}

/// Seals the header with the random bytes of `fill`: the file key, then
/// the payload nonce. This is the sequence of the Go code.
fn seal_header_with(
    recipients: &[&dyn Recipient],
    fill: Fill<'_>,
) -> Result<SealedHeader, EncryptError> {
    if recipients.is_empty() {
        return Err(EncryptError::NoRecipients);
    }
    let mut bytes = Secret::new([0u8; FILE_KEY_SIZE]);
    fill(bytes.expose_mut()).map_err(EncryptError::Random)?;
    let file_key = FileKey::new(bytes.expose());
    let mut header = Header {
        stanzas: Vec::new(),
        mac: [0; MAC_SIZE],
    };
    let mut first_labels: Option<Vec<String>> = None;
    for (index, recipient) in recipients.iter().enumerate() {
        let wrap_error = |reason| EncryptError::Wrap {
            index,
            reason: Box::new(reason),
        };
        let (stanzas, mut labels) = recipient.wrap(&file_key).map_err(wrap_error)?;
        // A public recipient, for example a plugin, can give any text. The
        // header must stay one that the reader parses and does not refuse:
        // the reader refuses each header with an scrypt stanza.
        if !stanzas
            .iter()
            .all(|stanza| stanza.has_valid_line() && stanza.tag != SCRYPT_TAG)
        {
            return Err(wrap_error(EncryptError::MalformedStanza));
        }
        labels.sort();
        match &first_labels {
            None => first_labels = Some(labels),
            Some(first) if *first != labels => {
                return Err(EncryptError::IncompatibleLabels {
                    first: first.clone(),
                    other: labels,
                });
            }
            Some(_) => {}
        }
        header.stanzas.extend(stanzas);
    }
    if header.stanzas.is_empty() {
        return Err(EncryptError::NoStanza);
    }
    header.mac = primitives::header_mac(&file_key, &header);
    let mut nonce = [0u8; PAYLOAD_NONCE_SIZE];
    fill(&mut nonce).map_err(EncryptError::Random)?;
    Ok(SealedHeader {
        header: header.encode(),
        nonce,
        payload_key: primitives::payload_key(&file_key, &nonce),
    })
}

impl SealedHeader {
    /// Gives the length of the header: the version line, the stanzas and
    /// the MAC line. The payload starts after it.
    #[expect(
        clippy::len_without_is_empty,
        reason = "a header is never empty, it has the version line and the MAC line"
    )]
    pub fn len(&self) -> usize {
        self.header.len()
    }

    /// Gives the length of the full file for a plaintext of `plaintext_len`
    /// bytes: the header, the payload nonce, the plaintext and one tag of
    /// 16 bytes for each chunk. A chunk holds 64 KiB of plaintext, and an
    /// empty plaintext has one empty chunk.
    ///
    /// A length that does not fit in a `u64` gives `u64::MAX`.
    pub fn ciphertext_len(&self, plaintext_len: u64) -> u64 {
        const CHUNK: u64 = CHUNK_SIZE as u64;
        const TAG: u64 = TAG_SIZE as u64;
        let chunks = plaintext_len.div_ceil(CHUNK).max(1);
        let header = u64::try_from(self.header.len()).unwrap_or(u64::MAX);
        header
            .saturating_add(PAYLOAD_NONCE_SIZE as u64)
            .saturating_add(plaintext_len)
            .saturating_add(chunks.saturating_mul(TAG))
    }

    /// Writes the header and the payload nonce to `dst`, and gives the
    /// writer of the payload. The payload key moves into the writer, and
    /// this value is cleared.
    ///
    /// # Errors
    ///
    /// Gives the error of a write to `dst`. The text starts with
    /// `failed to write header` or `failed to write nonce`, as in Go, and
    /// the source of the error is the error of `dst`.
    pub fn into_writer<W: Write>(self, mut dst: W) -> io::Result<StreamWriter<W>> {
        dst.write_all(&self.header)
            .map_err(|error| WriteError::wrap("failed to write header", error))?;
        dst.write_all(&self.nonce)
            .map_err(|error| WriteError::wrap("failed to write nonce", error))?;
        Ok(StreamWriter::new(self.payload_key.expose(), dst))
    }
}

impl fmt::Debug for SealedHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedHeader")
            .field("len", &self.header.len())
            .finish_non_exhaustive()
    }
}

/// A failed write of the header or of the nonce, with the Go text.
#[derive(Debug)]
struct WriteError {
    what: &'static str,
    source: io::Error,
}

impl WriteError {
    /// Gives `source` with the text `what` before it. The kind does not
    /// change.
    fn wrap(what: &'static str, source: io::Error) -> io::Error {
        io::Error::new(source.kind(), WriteError { what, source })
    }
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.what, self.source)
    }
}

impl std::error::Error for WriteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

#[cfg(test)]
mod tests;
