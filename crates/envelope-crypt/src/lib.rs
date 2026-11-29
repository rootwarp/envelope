//! The wrappers of Envelope around `envelope-age`: the byte count, the size cap and the sentinel errors.
//!
//! The Go source is `internal/crypt`.
//!
//! - [`encrypt`] writes the age file of a source to a writer, and gives the
//!   count of the ciphertext bytes that the writer took. The count is read
//!   after the last chunk is written, so it includes the last tag.
//! - [`encrypt_bytes`] encrypts a small blob, for example a manifest, into
//!   one buffer of the exact ciphertext length.
//! - [`open`] reads the header with one identity and gives a reader of the
//!   plaintext.
//! - [`decrypt`] writes the plaintext of a source to a writer.
//! - [`decrypt_bytes`] decrypts a small blob, for example a manifest. The
//!   blob and the plaintext are each limited to [`MAX_BYTES`].
//!
//! # Errors
//!
//! Each function maps the classes of [`envelope_age::DecryptError`] to the
//! Go sentinel errors (architecture section 4.6):
//!
//! - No match gives [`Error::WrongIdentity`].
//! - A header failure, a bad stanza and a bad header MAC give
//!   [`Error::MalformedAge`]. A header with no stanza and a header with an
//!   scrypt stanza are header failures (`known-differences.md`).
//! - A read of the source that the caller cancels gives
//!   [`Error::Canceled`]. The reader of the caller makes this error with
//!   [`Canceled::into_io`].
//! - A payload failure is the [`std::io::Error`] of the reader, unchanged,
//!   as in Go.
//!
//! The text of a header error of `envelope-age` never goes into an error of
//! this crate, because the Go library quotes the input in that text.
//!
//! An encrypt gives the error of `envelope-age` unchanged, as in Go:
//! [`Error::Encrypt`] for a recipient list that cannot be sealed, and
//! [`Error::Io`] for a failed write of the header or a failed copy. A failed
//! write of the last chunk gives [`Error::Close`], with the Go text
//! `age close:`.
//!
//! # The last chunk
//!
//! An age file is valid only after its last chunk is written. If the read of
//! the source fails, [`encrypt`] does not write the last chunk, so the
//! destination holds no valid file. Go writes the last chunk also after a
//! failed copy, so a Go destination then holds a valid file of the first
//! part of the plaintext.
#![forbid(unsafe_code)]

use std::fmt;
use std::io::{self, Read, Write};

use envelope_age::{
    DecryptError, EncryptError, Identity, Recipient, SealedHeader, Secret, StreamReader,
};

/// The cap of [`decrypt_bytes`]: 1 MiB, for the blob and for the plaintext.
/// A payload decrypt streams to a file and has no cap. Go `MaxBytes`.
pub const MAX_BYTES: usize = 1 << 20;

/// The size of the buffer of [`copy`]: one payload chunk.
const COPY_BUFFER: usize = 64 * 1024;

/// An error of an encrypt or of a decrypt. The texts are the Go texts.
#[derive(Debug)]
pub enum Error {
    /// The header cannot be sealed for the recipients. The value is the
    /// error of `envelope-age`, unchanged.
    Encrypt(EncryptError),
    /// The write of the last chunk failed. The text starts with
    /// `age close:`, as in Go.
    Close(io::Error),
    /// The identity matches no stanza of the file. Go `ErrWrongIdentity`.
    WrongIdentity,
    /// The header is not a valid age header, a stanza for the identity is not
    /// valid, or the header MAC is not correct. Go `ErrMalformedAge`.
    MalformedAge,
    /// The blob or its plaintext is larger than [`MAX_BYTES`]. Go
    /// `ErrBlobTooLarge`.
    BlobTooLarge,
    /// The caller canceled the read of the header. Go `context.Canceled`.
    Canceled,
    /// A read of the payload or a write of the plaintext failed. The value
    /// is the error of the reader or the writer, unchanged.
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Encrypt(error) => error.fmt(f),
            Error::Close(error) => write!(f, "age close: {error}"),
            Error::WrongIdentity => f.write_str("no identity matched the file"),
            Error::MalformedAge => f.write_str("malformed age file"),
            Error::BlobTooLarge => f.write_str("age blob exceeds size limit"),
            Error::Canceled => Canceled.fmt(f),
            Error::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Encrypt(error) => Some(error),
            Error::Close(error) | Error::Io(error) => Some(error),
            _ => None,
        }
    }
}

/// The inner error of a read that the caller cancels.
///
/// A reader that checks the cancel token gives [`Canceled::into_io`]. Then
/// [`open`] gives [`Error::Canceled`] for a cancel in the header, not
/// [`Error::MalformedAge`]. In the payload, the error goes to the caller
/// unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Canceled;

impl Canceled {
    /// Gives the cancel as an [`io::Error`].
    pub fn into_io(self) -> io::Error {
        io::Error::other(self)
    }

    /// Tells if `error` is the cancel of a reader.
    pub fn is(error: &io::Error) -> bool {
        error
            .get_ref()
            .is_some_and(|inner| inner.downcast_ref::<Canceled>().is_some())
    }
}

impl fmt::Display for Canceled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("context canceled")
    }
}

impl std::error::Error for Canceled {}

/// Maps an error of [`envelope_age::decrypt`] to a sentinel. The text of the
/// age error is not kept. A plugin error is a malformed file here, as in Go
/// `crypt.Open`: the caller of a plugin identity keeps its own record of the
/// plugin error.
fn map_decrypt_error(error: DecryptError) -> Error {
    match error {
        DecryptError::NoMatch => Error::WrongIdentity,
        DecryptError::Read(error) if Canceled::is(&error) => Error::Canceled,
        DecryptError::Header(_)
        | DecryptError::InvalidStanza(_)
        | DecryptError::Mac
        | DecryptError::Read(_)
        | DecryptError::Plugin(_) => Error::MalformedAge,
    }
}

/// A writer that counts the bytes that its inner writer takes. Go
/// `countingWriter`.
struct CountingWriter<'a, W: ?Sized> {
    inner: &'a mut W,
    count: u64,
}

impl<W: Write + ?Sized> Write for CountingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.count += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Writes the age file of the plaintext of `src` to `dst`, encrypted to each
/// recipient, and gives the count of the ciphertext bytes that `dst` took.
///
/// The stanzas are in the sequence of `recipients`. A recipient can give
/// more than one stanza. The count is read after the last chunk is written,
/// because the last chunk holds the last tag of 16 bytes.
///
/// # Errors
///
/// - [`Error::Encrypt`] if the header cannot be sealed. `dst` gets no byte.
/// - [`Error::Io`] for a failed write of the header, or a failed read or
///   write of the copy. The last chunk is not written, so `dst` holds no
///   valid file.
/// - [`Error::Close`] for a failed write of the last chunk.
pub fn encrypt<R: Read, W: Write + ?Sized>(
    dst: &mut W,
    mut src: R,
    recipients: &[&dyn Recipient],
) -> Result<u64, Error> {
    let sealed = envelope_age::seal_header(recipients).map_err(Error::Encrypt)?;
    let mut counting = CountingWriter {
        inner: dst,
        count: 0,
    };
    let mut writer = sealed.into_writer(&mut counting).map_err(Error::Io)?;
    copy(&mut src, &mut writer).map_err(Error::Io)?;
    writer.finish().map_err(Error::Close)?;
    Ok(counting.count)
}

/// The first step of an encrypt into memory: the header, sealed for the
/// recipients. The ciphertext length is known before the payload starts, so
/// the caller can size its buffer one time (AD-8). `split` uses the two
/// steps.
///
/// The value holds the payload key. It has no `Clone`, its `Debug` output
/// shows no key byte, and the key is cleared on drop.
#[derive(Debug)]
pub struct Sealed(SealedHeader);

/// Makes a new file key, wraps it for each recipient and seals the header.
///
/// # Errors
///
/// [`Error::Encrypt`] if the header cannot be sealed for the recipients.
pub fn seal(recipients: &[&dyn Recipient]) -> Result<Sealed, Error> {
    envelope_age::seal_header(recipients)
        .map(Sealed)
        .map_err(Error::Encrypt)
}

impl Sealed {
    /// Gives the length of the file for a plaintext of `plaintext_len`
    /// bytes. A length that does not fit in a `u64` gives `u64::MAX`.
    pub fn ciphertext_len(&self, plaintext_len: u64) -> u64 {
        self.0.ciphertext_len(plaintext_len)
    }

    /// Appends the age file of the plaintext of `src` to `dst`, and gives
    /// the count of the bytes that it appended.
    ///
    /// The plaintext is read directly into the spare capacity of `dst` and
    /// each chunk is sealed there. If the capacity is enough for
    /// [`Sealed::ciphertext_len`], `dst` does not reallocate. Else it grows,
    /// and each old buffer is cleared before it is released.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] with the error of `src`, unchanged, as Go gives the
    /// error of `io.Copy`. The last chunk is then not written, so `dst`
    /// holds no valid file.
    pub fn encrypt_into<R: Read>(self, dst: &mut Vec<u8>, src: R) -> Result<u64, Error> {
        let start = dst.len();
        let writer = self.0.into_writer(&mut *dst).map_err(Error::Io)?;
        writer.finish_from(src).map_err(Error::Io)?;
        Ok((dst.len() - start) as u64)
    }
}

/// Encrypts `plaintext` in memory to each recipient, for a caller that holds
/// a small blob, for example a manifest.
///
/// The buffer is sized one time, to the exact ciphertext length, and each
/// chunk is sealed in place in it.
///
/// # Errors
///
/// [`Error::Encrypt`] if the header cannot be sealed.
pub fn encrypt_bytes(plaintext: &[u8], recipients: &[&dyn Recipient]) -> Result<Vec<u8>, Error> {
    let sealed = envelope_age::seal_header(recipients).map_err(Error::Encrypt)?;
    let len = sealed.ciphertext_len(plaintext.len() as u64);
    // A length that does not fit in usize cannot be allocated. The vector
    // then grows as the chunks come.
    let capacity = usize::try_from(len).unwrap_or(0);
    let writer = sealed
        .into_writer(Vec::with_capacity(capacity))
        .map_err(Error::Io)?;
    writer.finish_from(plaintext).map_err(Error::Close)
}

/// Gives a reader of the plaintext of `src`, decrypted with `identity`.
///
/// Success means that the header is authentic under the unwrapped file key.
/// The reader checks each chunk when it reads it, so success is not a claim
/// that the payload is intact.
///
/// # Errors
///
/// [`Error::WrongIdentity`], [`Error::MalformedAge`] or [`Error::Canceled`].
pub fn open<R: Read>(src: R, identity: &dyn Identity) -> Result<StreamReader<R>, Error> {
    envelope_age::decrypt(src, identity).map_err(map_decrypt_error)
}

/// Writes the plaintext of `src` to `dst` and gives the number of plaintext
/// bytes. The errors include the failures of payload chunks in the copy,
/// not only the failures of the header.
///
/// # Errors
///
/// The errors of [`open`], and [`Error::Io`] for a failure of the copy.
pub fn decrypt<R: Read, W: Write + ?Sized>(
    dst: &mut W,
    src: R,
    identity: &dyn Identity,
) -> Result<u64, Error> {
    let mut reader = open(src, identity)?;
    copy(&mut reader, dst).map_err(Error::Io)
}

/// Copies `src` to `dst` through one buffer of 64 KiB, and gives the number
/// of bytes. The buffer is cleared on drop, because it holds plaintext. An
/// interrupted read is tried again.
///
/// # Errors
///
/// The first error of a read or a write that is not an interrupt.
pub fn copy<R: Read + ?Sized, W: Write + ?Sized>(src: &mut R, dst: &mut W) -> io::Result<u64> {
    let mut buf = Secret::new(vec![0u8; COPY_BUFFER]);
    let mut total = 0u64;
    loop {
        let n = match src.read(buf.expose_mut()) {
            Ok(0) => return Ok(total),
            Ok(n) => n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        dst.write_all(&buf.expose()[..n])?;
        total += n as u64;
    }
}

/// Decrypts a blob in memory with `identity`, for example a manifest.
///
/// The cap applies before the header parser runs, so a hostile blob cannot
/// make a large header buffer. The plaintext comes back only after the full
/// read succeeds: the reader checks each 64 KiB chunk when it reads it, so
/// an earlier return would give unauthenticated bytes. The plaintext is a
/// [`Secret`]: it is cleared on drop, and its `Debug` output shows no byte.
///
/// # Errors
///
/// - [`Error::BlobTooLarge`] for a blob or a plaintext larger than
///   [`MAX_BYTES`]. A blob over the cap does not reach the identity.
/// - The errors of [`open`].
/// - [`Error::Io`] for a payload failure.
pub fn decrypt_bytes(blob: &[u8], identity: &dyn Identity) -> Result<Secret<Vec<u8>>, Error> {
    if blob.len() > MAX_BYTES {
        return Err(Error::BlobTooLarge);
    }
    let reader = open(blob, identity)?;
    // The plaintext is shorter than the blob, so the buffer does not grow.
    read_capped(reader, blob.len())
}

/// Reads `reader` to its end with a cap of [`MAX_BYTES`]. The function reads
/// at most one byte more than the cap. `capacity` is the first size of the
/// buffer.
fn read_capped(reader: impl Read, capacity: usize) -> Result<Secret<Vec<u8>>, Error> {
    let mut plain = Secret::new(Vec::with_capacity(capacity.min(MAX_BYTES + 1)));
    reader
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(plain.expose_mut())
        .map_err(Error::Io)?;
    if plain.expose().len() > MAX_BYTES {
        return Err(Error::BlobTooLarge);
    }
    Ok(plain)
}

#[cfg(test)]
mod tests;
