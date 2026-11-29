//! The payload stream: ChaCha20-Poly1305 in chunks of 64 KiB.
//!
//! The Go source is `internal/stream` of `filippo.io/age` v1.3.1. The nonce
//! of a chunk is an 11-byte big-endian counter and a 1-byte flag. The flag
//! is 1 for the last chunk only. The last chunk can be short or full. It is
//! empty only if it is the first chunk.

use core::fmt;
use std::io::{self, ErrorKind, Read, Write};

use chacha20poly1305::ChaCha20Poly1305;
use zeroize::Zeroize;

use crate::Secret;
use crate::error::PayloadError;
use crate::primitives::{self, KEY_SIZE, TAG_SIZE};

/// The plaintext length of a full chunk.
pub(crate) const CHUNK_SIZE: usize = 64 * 1024;

/// The ciphertext length of a full chunk.
const ENC_CHUNK_SIZE: usize = CHUNK_SIZE + TAG_SIZE;

/// The value of the flag byte of the nonce of the last chunk.
const LAST_CHUNK_FLAG: u8 = 0x01;

/// The source of the payload: the bytes that the header parser read past the
/// header, then the rest of the source.
pub(crate) struct Source<R> {
    prefix: Vec<u8>,
    pos: usize,
    inner: R,
}

impl<R: Read> Source<R> {
    pub(crate) fn new(prefix: Vec<u8>, inner: R) -> Source<R> {
        Source {
            prefix,
            pos: 0,
            inner,
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.prefix.len() {
            let n = buf.len().min(self.prefix.len() - self.pos);
            buf[..n].copy_from_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            return Ok(n);
        }
        self.inner.read(buf)
    }

    /// Fills `buf` and stops at the end of the source. Gives the number of
    /// bytes. An interrupted read is tried again, as in `read_exact`.
    pub(crate) fn read_full(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut filled = 0;
        while filled < buf.len() {
            match self.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(filled)
    }
}

/// The state of the reader after its last chunk or its first error.
enum State {
    /// More chunks follow.
    Open,
    /// The last chunk was read and the source has no more bytes.
    End,
    /// The payload is refused. Each later read gives this error again.
    Failed(Failure),
}

/// A refusal that the reader keeps, so that each later read gives it again.
enum Failure {
    Payload(PayloadError),
    Source(ErrorKind, String),
}

impl Failure {
    fn of(error: &io::Error) -> Failure {
        PayloadError::of(error).map_or_else(
            || Failure::Source(error.kind(), error.to_string()),
            Failure::Payload,
        )
    }

    fn to_io(&self) -> io::Error {
        match self {
            Failure::Payload(reason) => reason.into_io(),
            Failure::Source(kind, text) => io::Error::new(*kind, text.as_str()),
        }
    }
}

/// Reads the plaintext of an age payload.
///
/// The reader gives no byte of a chunk before the tag of that chunk is
/// verified (I-1). Thus a reader that stops with an error gave only the
/// bytes of the chunks before the bad chunk.
///
/// A read gives an [`io::Error`] that holds a [`PayloadError`] when:
///
/// - the payload ends with no last chunk ([`PayloadError::Truncated`]),
/// - a tag is not correct ([`PayloadError::Chunk`]),
/// - the last chunk is empty and it is not the first chunk
///   ([`PayloadError::EmptyLastChunk`]),
/// - bytes follow the last chunk ([`PayloadError::TrailingData`]).
///
/// After the first error, each read gives the same error. The plaintext
/// buffer is cleared when the reader is dropped.
pub struct StreamReader<R> {
    src: Source<R>,
    aead: ChaCha20Poly1305,
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
    plaintext: Secret<Vec<u8>>,
    unread: core::ops::Range<usize>,
    state: State,
    /// An error of the source after the last chunk. The reader gives it one
    /// time, after the plaintext of the last chunk.
    pending: Option<io::Error>,
}

impl<R: Read> StreamReader<R> {
    /// Makes a reader of the payload with the payload key `key`. `src`
    /// starts after the payload nonce.
    pub(crate) fn new(key: &[u8; KEY_SIZE], src: Source<R>) -> StreamReader<R> {
        StreamReader {
            src,
            aead: primitives::aead(key),
            nonce: [0; 12],
            ciphertext: vec![0; ENC_CHUNK_SIZE],
            plaintext: Secret::new(vec![0; CHUNK_SIZE]),
            unread: 0..0,
            state: State::Open,
            pending: None,
        }
    }

    /// Reads and opens the next chunk into the plaintext buffer. Gives true
    /// if the chunk is the last chunk.
    fn read_chunk(&mut self) -> io::Result<bool> {
        let n = self.src.read_full(&mut self.ciphertext)?;
        let mut last = false;
        if n == 0 {
            // A payload cannot end with no last chunk.
            return Err(PayloadError::Truncated.into_io());
        }
        if n < ENC_CHUNK_SIZE {
            // A short chunk is the last chunk. It can be empty only if it is
            // also the first chunk.
            if n == TAG_SIZE && !self.is_first_chunk() {
                return Err(PayloadError::EmptyLastChunk.into_io());
            }
            last = true;
            self.nonce[11] = LAST_CHUNK_FLAG;
        }
        let sealed = &self.ciphertext[..n];
        let len = n.saturating_sub(TAG_SIZE);
        let out = &mut self.plaintext.expose_mut()[..len];
        let mut opened = primitives::open(&self.aead, &self.nonce, sealed, out);
        if opened.is_err() && !last {
            // A full chunk can be the last chunk.
            last = true;
            self.nonce[11] = LAST_CHUNK_FLAG;
            opened = primitives::open(&self.aead, &self.nonce, sealed, out);
        }
        opened.map_err(|()| PayloadError::Chunk.into_io())?;
        self.increment_nonce()?;
        self.unread = 0..len;
        Ok(last)
    }

    fn is_first_chunk(&self) -> bool {
        self.nonce == [0; 12]
    }

    /// Adds one to the 11-byte counter of the nonce.
    fn increment_nonce(&mut self) -> io::Result<()> {
        increment_counter(&mut self.nonce)
    }

    /// Checks that the source has no byte after the last chunk.
    fn check_end(&mut self) {
        let mut probe = [0u8; 1];
        self.state = match self.src.read_full(&mut probe) {
            Ok(0) => State::End,
            Ok(_) => State::Failed(Failure::Payload(PayloadError::TrailingData)),
            Err(error) => {
                let failure = Failure::of(&error);
                self.pending = Some(error);
                State::Failed(failure)
            }
        };
    }

    fn give_unread(&mut self, buf: &mut [u8]) -> usize {
        let n = buf.len().min(self.unread.len());
        let start = self.unread.start;
        buf[..n].copy_from_slice(&self.plaintext.expose()[start..start + n]);
        self.unread.start += n;
        n
    }
}

impl<R: Read> Read for StreamReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.unread.is_empty() {
            return Ok(self.give_unread(buf));
        }
        if let Some(error) = self.pending.take() {
            return Err(error);
        }
        match &self.state {
            State::Open => {}
            State::End => return Ok(0),
            State::Failed(failure) => return Err(failure.to_io()),
        }
        if buf.is_empty() {
            return Ok(0);
        }
        match self.read_chunk() {
            Ok(last) => {
                if last {
                    self.check_end();
                }
                let n = self.give_unread(buf);
                if n == 0 {
                    // An empty last chunk gives no byte. Ok(0) is the end of
                    // the stream, so an error of the end check goes out now.
                    // Then a caller does not lose a cancel of its source.
                    if let Some(error) = self.pending.take() {
                        return Err(error);
                    }
                    if let State::Failed(failure) = &self.state {
                        return Err(failure.to_io());
                    }
                }
                Ok(n)
            }
            Err(error) => {
                self.state = State::Failed(Failure::of(&error));
                Err(error)
            }
        }
    }
}

impl<R> fmt::Debug for StreamReader<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamReader").finish_non_exhaustive()
    }
}

/// Adds one to the 11-byte counter of `nonce`.
///
/// # Errors
///
/// Gives [`PayloadError::Counter`] if the counter has no more values.
fn increment_counter(nonce: &mut [u8; 12]) -> io::Result<()> {
    for byte in nonce[..11].iter_mut().rev() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            return Ok(());
        }
    }
    Err(PayloadError::Counter.into_io())
}

// The writer clears the payload key and the plaintext of the current chunk
// on drop only if the types of its fields do (AD-6). With a field type that
// does not clear on drop, this item does not compile.
const _: fn(&StreamWriter<Vec<u8>>) = |writer| {
    fn clears_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    clears_on_drop(&writer.aead);
    clears_on_drop(&writer.chunk);
};

/// Writes an age payload: the plaintext in chunks of 64 KiB, each sealed
/// with ChaCha20-Poly1305.
///
/// The writer keeps the plaintext of the current chunk. It writes a full
/// chunk only when more plaintext follows, because the last chunk has a
/// different nonce. Thus a plaintext that fills its last chunk gives a full
/// last chunk, as in Go.
///
/// Only [`StreamWriter::finish`] and [`StreamWriter::finish_from`] write the
/// last chunk. A writer that is dropped with no call to them leaves a
/// payload with no last chunk, and that payload fails to decrypt. This is
/// the contract of `Close` of the Go writer.
///
/// [`Write::flush`] flushes the destination. It does not write the current
/// chunk. After the first error, each write gives the same error.
///
/// The buffer of the current chunk is cleared when the writer is dropped.
/// The payload key is in the AEAD, which clears it on drop.
pub struct StreamWriter<W> {
    dst: W,
    aead: ChaCha20Poly1305,
    nonce: [u8; 12],
    /// The plaintext of the current chunk. A sealed chunk and its tag are
    /// here only while the writer writes them to `dst`.
    chunk: Secret<Vec<u8>>,
    failed: Option<Failure>,
}

impl<W: Write> StreamWriter<W> {
    /// Makes a writer of the payload with the payload key `key`. The payload
    /// nonce is already in `dst`.
    pub(crate) fn new(key: &[u8; KEY_SIZE], dst: W) -> StreamWriter<W> {
        StreamWriter {
            dst,
            aead: primitives::aead(key),
            nonce: [0; 12],
            chunk: Secret::new(Vec::new()),
            failed: None,
        }
    }

    /// Writes the last chunk and gives back the destination.
    ///
    /// # Errors
    ///
    /// Gives the error of the write of the last chunk, or the first error of
    /// an earlier write. The payload then has no valid last chunk.
    pub fn finish(mut self) -> io::Result<W> {
        self.check()?;
        self.write_chunk(true)?;
        Ok(self.dst)
    }

    /// Gives the error of an earlier write again.
    fn check(&self) -> io::Result<()> {
        self.failed
            .as_ref()
            .map_or(Ok(()), |failure| Err(failure.to_io()))
    }

    /// Seals the current chunk, writes it with its tag, and makes the
    /// counter of the next chunk.
    fn write_chunk(&mut self, last: bool) -> io::Result<()> {
        let chunk = self.chunk.expose_mut();
        if chunk.capacity() == 0 {
            chunk.reserve_exact(ENC_CHUNK_SIZE);
        }
        let tag = seal_chunk(&self.aead, &mut self.nonce, last, chunk);
        chunk.extend_from_slice(&tag);
        let written = self.dst.write_all(chunk);
        chunk.clear();
        written?;
        if !last {
            increment_counter(&mut self.nonce)?;
        }
        Ok(())
    }
}

/// Seals `buf` in place as the chunk of `nonce`, and sets the last-chunk
/// flag first if `last` is true. Gives the tag.
fn seal_chunk(
    aead: &ChaCha20Poly1305,
    nonce: &mut [u8; 12],
    last: bool,
    buf: &mut [u8],
) -> [u8; TAG_SIZE] {
    if last {
        nonce[11] = LAST_CHUNK_FLAG;
    }
    primitives::seal_in_place(aead, nonce, buf)
}

mod private {
    /// The seal of [`VecDestination`](super::VecDestination): no type
    /// outside this crate can implement it.
    pub trait Sealed {}

    impl Sealed for Vec<u8> {}
    impl Sealed for &mut Vec<u8> {}
}

/// A destination of [`StreamWriter::finish_from`]: a `Vec<u8>` or a
/// `&mut Vec<u8>`.
///
/// The trait is sealed. A type that buffers its writes could show bytes to
/// `Write` and to the vector in a different sequence, so only the two
/// vector types implement it.
pub trait VecDestination: Write + private::Sealed {
    /// Gives the vector that `Write` appends to.
    #[doc(hidden)]
    fn vec_mut(&mut self) -> &mut Vec<u8>;
}

impl VecDestination for Vec<u8> {
    fn vec_mut(&mut self) -> &mut Vec<u8> {
        self
    }
}

impl VecDestination for &mut Vec<u8> {
    fn vec_mut(&mut self) -> &mut Vec<u8> {
        self
    }
}

impl<W: VecDestination> StreamWriter<W> {
    /// Reads the rest of the plaintext from `src`, writes the last chunk,
    /// and gives back the destination vector.
    ///
    /// The destination is a `Vec<u8>` or a `&mut Vec<u8>` only. A wrapper
    /// that buffers its writes could put the payload before the header:
    ///
    /// ```compile_fail,E0599
    /// use std::io::{self, Write};
    ///
    /// struct Buffered(Vec<u8>);
    ///
    /// impl Write for Buffered {
    ///     fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
    ///         Ok(buf.len())
    ///     }
    ///     fn flush(&mut self) -> io::Result<()> {
    ///         Ok(())
    ///     }
    /// }
    ///
    /// impl AsMut<Vec<u8>> for Buffered {
    ///     fn as_mut(&mut self) -> &mut Vec<u8> {
    ///         &mut self.0
    ///     }
    /// }
    ///
    /// let identity = envelope_age::x25519::Identity::generate().unwrap();
    /// let sealed = envelope_age::seal_header(&[&identity.to_recipient()]).unwrap();
    /// let writer = sealed.into_writer(Buffered(Vec::new())).unwrap();
    /// let _ = writer.finish_from(&b"x"[..]);
    /// ```
    ///
    /// The writer reads the plaintext directly into the spare capacity of
    /// the vector and seals each chunk there, in place. No chunk is copied.
    /// If the capacity is enough for the ciphertext, the vector does not
    /// reallocate. [`SealedHeader::ciphertext_len`](crate::SealedHeader::ciphertext_len)
    /// gives that capacity. Plaintext from earlier writes is moved into the
    /// vector first.
    ///
    /// If the vector must grow, the writer clears the full old buffer
    /// before it releases it, because the old buffer can hold plaintext. An
    /// interrupted read is tried again.
    ///
    /// # Errors
    ///
    /// Gives the first error of `src` or of an earlier write. The vector then
    /// holds only the header, the payload nonce and the chunks before the
    /// error, and the payload has no last chunk. The rest of the capacity is
    /// cleared. A panic in `src` also clears it.
    pub fn finish_from<R: Read>(mut self, mut src: R) -> io::Result<W> {
        self.check()?;
        let vec = self.dst.vec_mut();
        let sealed = vec.len();
        let mut guard = Unsealed {
            vec,
            sealed,
            armed: true,
        };
        let result = seal_from(
            &self.aead,
            &mut self.nonce,
            &mut self.chunk,
            &mut guard,
            &mut src,
        );
        result?;
        guard.armed = false;
        drop(guard);
        Ok(self.dst)
    }
}

/// The vector of [`StreamWriter::finish_from`] while it can hold plaintext.
///
/// If the guard is dropped armed, after an error or in a panic, only the
/// sealed chunks stay: the rest of the capacity is cleared and the vector
/// is truncated to `sealed`.
struct Unsealed<'a> {
    vec: &'a mut Vec<u8>,
    /// The end of the last sealed chunk.
    sealed: usize,
    armed: bool,
}

impl Drop for Unsealed<'_> {
    fn drop(&mut self) {
        if self.armed {
            let sealed = self.sealed.min(self.vec.len());
            clear_from(self.vec, sealed);
        }
    }
}

/// Clears each byte of the allocation of `vec` from `from` to the end of
/// the capacity, and truncates `vec` to `from`.
///
/// The spare capacity is first filled, so that each byte is initialized
/// and the clear reaches each byte. This does not reallocate.
fn clear_from(vec: &mut Vec<u8>, from: usize) {
    hook::live(&vec[from..]);
    let capacity = vec.capacity();
    vec.resize(capacity, 0);
    vec[from..].zeroize();
    hook::cleared(&vec[from..]);
    vec.truncate(from);
}

/// A test hook that sees each buffer that the writer cleared. In a build
/// that is not a test, it does nothing.
#[cfg(not(test))]
mod hook {
    pub(super) fn live(_: &[u8]) {}
    pub(super) fn cleared(_: &[u8]) {}
    pub(super) fn pending(_: &[u8]) {}
}

/// A test hook that sees each buffer that the writer cleared. It keeps a
/// copy for each thread, so that tests can run in parallel.
#[cfg(test)]
mod hook {
    use std::cell::RefCell;

    thread_local! {
        static CLEARED: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
        static LIVE: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
        static PENDING: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    }

    /// Sees the bytes in the length of a buffer before the clear.
    pub(super) fn live(bytes: &[u8]) {
        LIVE.with(|c| c.borrow_mut().push(bytes.to_vec()));
    }

    pub(super) fn cleared(bytes: &[u8]) {
        CLEARED.with(|c| c.borrow_mut().push(bytes.to_vec()));
    }

    /// Gives the cleared buffers since the last call.
    pub(super) fn take() -> Vec<Vec<u8>> {
        LIVE.with(|c| c.take());
        CLEARED.with(|c| c.take())
    }

    /// Gives the bytes in the length of each cleared buffer, before the
    /// clear, since the last call. Call it before [`take`].
    pub(super) fn take_live() -> Vec<Vec<u8>> {
        LIVE.with(|c| c.take())
    }

    /// Sees the buffer of the plaintext of earlier writes after
    /// [`seal_from`](super::seal_from) moved it into the vector and cleared
    /// its bytes, before the buffer is emptied.
    pub(super) fn pending(bytes: &[u8]) {
        PENDING.with(|c| c.borrow_mut().push(bytes.to_vec()));
    }

    /// Gives the buffers of [`pending`] since the last call.
    pub(super) fn take_pending() -> Vec<Vec<u8>> {
        PENDING.with(|c| c.take())
    }
}

/// The loop of [`StreamWriter::finish_from`].
///
/// The current chunk starts at `start` in `vec`, and its plaintext has
/// `filled` bytes. The plaintext of the chunk is at `vec[start..]`. The
/// spare capacity after it is used only if the chunk and its tag fit in the
/// capacity.
fn seal_from(
    aead: &ChaCha20Poly1305,
    nonce: &mut [u8; 12],
    pending: &mut Secret<Vec<u8>>,
    guard: &mut Unsealed<'_>,
    src: &mut impl Read,
) -> io::Result<()> {
    let vec = &mut *guard.vec;
    let mut start = vec.len();
    // The plaintext of earlier writes moves into the vector.
    grow(vec, start + pending.expose().len() + TAG_SIZE);
    vec.extend_from_slice(pending.expose());
    let mut filled = pending.expose().len();
    // Clear each byte of the buffer first, then empty it. The zeroize of a
    // vector also clears its spare capacity.
    pending.expose_mut().as_mut_slice().zeroize();
    hook::pending(pending.expose());
    pending.zeroize();
    loop {
        let full = fill_chunk(vec, start, &mut filled, src)?;
        let mut probe = Secret::new([0u8; 1]);
        let last = !full || read_one(src, probe.expose_mut())? == 0;
        let end = start + filled;
        let tag = seal_chunk(aead, nonce, last, &mut vec[start..end]);
        vec.extend_from_slice(&tag);
        start = end + TAG_SIZE;
        guard.sealed = start;
        if last {
            return Ok(());
        }
        increment_counter(nonce)?;
        // The probe byte is the first byte of the next chunk.
        grow(vec, start + 1 + TAG_SIZE);
        vec.push(probe.expose()[0]);
        filled = 1;
    }
}

/// Reads plaintext into the chunk at `vec[start..]` until the chunk is full
/// or `src` ends. Gives true for a full chunk. `filled` is the count of
/// plaintext bytes of the chunk. On return, `vec` ends after them.
///
/// The chunk uses the capacity of `vec` and keeps room for the tag. If the
/// capacity has no room for more plaintext, one byte is read first. Then
/// `vec` grows only if `src` has more bytes.
fn fill_chunk(
    vec: &mut Vec<u8>,
    start: usize,
    filled: &mut usize,
    src: &mut impl Read,
) -> io::Result<bool> {
    let result = loop {
        if *filled == CHUNK_SIZE {
            break Ok(true);
        }
        let room = vec
            .capacity()
            .saturating_sub(start + TAG_SIZE)
            .min(CHUNK_SIZE);
        if *filled < room {
            if vec.len() < start + room {
                // The capacity has room, so this does not reallocate.
                vec.resize(start + room, 0);
            }
            match src.read(&mut vec[start + *filled..start + room]) {
                Ok(0) => break Ok(false),
                Ok(n) => *filled += n,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => break Err(error),
            }
        } else {
            vec.truncate(start + *filled);
            let mut probe = Secret::new([0u8; 1]);
            if read_one(src, probe.expose_mut())? == 0 {
                break Ok(false);
            }
            grow(vec, start + CHUNK_SIZE + TAG_SIZE);
            vec.push(probe.expose()[0]);
            *filled += 1;
        }
    };
    if result.is_ok() {
        vec.truncate(start + *filled);
    }
    result
}

/// Reads one byte into `probe`. Gives 0 at the end of `src`. An interrupted
/// read is tried again.
fn read_one(src: &mut impl Read, probe: &mut [u8; 1]) -> io::Result<usize> {
    loop {
        match src.read(probe) {
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

/// Makes the capacity of `vec` at least `needed`. A new buffer gets the
/// bytes, and the old buffer is cleared before it is released, because it
/// can hold plaintext.
fn grow(vec: &mut Vec<u8>, needed: usize) {
    if vec.capacity() >= needed {
        return;
    }
    let mut bigger = Vec::with_capacity(needed.max(vec.capacity().saturating_mul(2)));
    bigger.extend_from_slice(vec);
    let mut old = core::mem::replace(vec, bigger);
    clear_from(&mut old, 0);
}

impl<W: Write> Write for StreamWriter<W> {
    /// Takes the plaintext. The writer writes each chunk when it is full and
    /// more plaintext follows.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.check()?;
        let mut rest = buf;
        while !rest.is_empty() {
            if self.chunk.expose().len() == CHUNK_SIZE
                && let Err(error) = self.write_chunk(false)
            {
                self.failed = Some(Failure::of(&error));
                return Err(error);
            }
            let chunk = self.chunk.expose_mut();
            if chunk.capacity() == 0 {
                chunk.reserve_exact(ENC_CHUNK_SIZE);
            }
            let n = rest.len().min(CHUNK_SIZE - chunk.len());
            chunk.extend_from_slice(&rest[..n]);
            rest = &rest[n..];
        }
        Ok(buf.len())
    }

    /// Flushes the destination. The current chunk stays in the writer.
    fn flush(&mut self) -> io::Result<()> {
        self.check()?;
        self.dst.flush()
    }
}

impl<W> fmt::Debug for StreamWriter<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamWriter").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{plaintext, seal_chunks, seal_payload};

    const KEY: [u8; KEY_SIZE] = [0x11; KEY_SIZE];

    fn reader(payload: &[u8]) -> StreamReader<&[u8]> {
        StreamReader::new(&KEY, Source::new(Vec::new(), payload))
    }

    /// Reads to the end and gives the plaintext and the error, if any.
    fn read_all(payload: &[u8]) -> (Vec<u8>, Option<io::Error>) {
        let mut out = Vec::new();
        let result = reader(payload).read_to_end(&mut out);
        (out, result.err())
    }

    fn payload_error(error: Option<io::Error>) -> Option<PayloadError> {
        PayloadError::of(&error.expect("an error"))
    }

    #[test]
    fn test_read_round_trips_each_length_near_a_chunk_edge() {
        for len in [
            0,
            1,
            CHUNK_SIZE - 1,
            CHUNK_SIZE,
            CHUNK_SIZE + 1,
            2 * CHUNK_SIZE,
            2 * CHUNK_SIZE + 1,
        ] {
            let want = plaintext(len);
            let (got, error) = read_all(&seal_payload(&KEY, &want));
            assert!(error.is_none(), "{len}: {error:?}");
            assert!(got == want, "{len}: the plaintext differs");
        }
    }

    #[test]
    fn test_read_uses_the_prefix_before_the_source() {
        let want = plaintext(CHUNK_SIZE + 10);
        let payload = seal_payload(&KEY, &want);
        let (prefix, rest) = payload.split_at(100);
        let mut got = Vec::new();
        StreamReader::new(&KEY, Source::new(prefix.to_vec(), rest))
            .read_to_end(&mut got)
            .expect("read");
        assert!(got == want, "the plaintext differs");
    }

    /// I-1: a bit flip in chunk 2 of 3 gives exactly the bytes of chunk 1.
    #[test]
    fn test_read_bit_flip_in_chunk_2_of_3_gives_exactly_chunk_1() {
        let want = plaintext(2 * CHUNK_SIZE + 500);
        let mut payload = seal_payload(&KEY, &want);
        payload[ENC_CHUNK_SIZE + 1000] ^= 0x01;
        for size in [1, 1000, CHUNK_SIZE, 3 * CHUNK_SIZE] {
            let mut stream = reader(&payload);
            let mut got = Vec::new();
            let mut buf = vec![0u8; size];
            let error = loop {
                match stream.read(&mut buf) {
                    Ok(0) => panic!("{size}: the read ended with no error"),
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                    Err(error) => break error,
                }
            };
            assert_eq!(
                PayloadError::of(&error),
                Some(PayloadError::Chunk),
                "{size}"
            );
            assert!(
                got == want[..CHUNK_SIZE],
                "{size}: {} bytes came out",
                got.len()
            );
            // A later read gives the same error and no byte of the bad chunk.
            buf.fill(0);
            let again = stream.read(&mut buf).expect_err("the error repeats");
            assert_eq!(
                PayloadError::of(&again),
                Some(PayloadError::Chunk),
                "{size}"
            );
            assert!(buf.iter().all(|&b| b == 0), "{size}: the read wrote bytes");
        }
    }

    #[test]
    fn test_read_bit_flip_in_the_tag_of_chunk_1_gives_no_byte() {
        let mut payload = seal_payload(&KEY, &plaintext(2 * CHUNK_SIZE + 500));
        payload[ENC_CHUNK_SIZE - 1] ^= 0x80;
        let (got, error) = read_all(&payload);
        assert_eq!(payload_error(error), Some(PayloadError::Chunk));
        assert!(got.is_empty(), "{} bytes came out", got.len());
    }

    #[test]
    fn test_read_truncation_at_each_chunk_edge_fails() {
        let want = plaintext(2 * CHUNK_SIZE + 500);
        let payload = seal_payload(&KEY, &want);
        for chunks in 0..=2 {
            let edge = chunks * ENC_CHUNK_SIZE;
            let (got, error) = read_all(&payload[..edge]);
            assert_eq!(
                payload_error(error),
                Some(PayloadError::Truncated),
                "{edge}"
            );
            assert!(got == want[..chunks * CHUNK_SIZE], "{edge}: {}", got.len());
            for cut in [edge + 1, edge + TAG_SIZE, edge + TAG_SIZE + 1] {
                let (got, error) = read_all(&payload[..cut]);
                let want_error = if cut - edge == TAG_SIZE && chunks > 0 {
                    PayloadError::EmptyLastChunk
                } else {
                    PayloadError::Chunk
                };
                assert_eq!(payload_error(error), Some(want_error), "{cut}");
                assert!(got == want[..chunks * CHUNK_SIZE], "{cut}: {}", got.len());
            }
            if edge > 0 {
                let (_, error) = read_all(&payload[..edge - 1]);
                assert_eq!(payload_error(error), Some(PayloadError::Chunk), "{edge}");
            }
        }
    }

    #[test]
    fn test_read_truncation_is_unexpected_eof() {
        let (_, error) = read_all(&[]);
        assert_eq!(error.expect("error").kind(), ErrorKind::UnexpectedEof);
    }

    #[test]
    fn test_read_empty_last_chunk_after_a_full_chunk_is_refused() {
        let full = plaintext(CHUNK_SIZE);
        let payload = seal_chunks(&KEY, &[(&full, false), (&[], true)]);
        let (got, error) = read_all(&payload);
        assert_eq!(payload_error(error), Some(PayloadError::EmptyLastChunk));
        assert!(got == full, "the first chunk comes out");
    }

    #[test]
    fn test_read_empty_first_chunk_is_empty_plaintext() {
        let (got, error) = read_all(&seal_chunks(&KEY, &[(&[], true)]));
        assert!(error.is_none(), "{error:?}");
        assert!(got.is_empty());
    }

    #[test]
    fn test_read_last_chunk_with_no_flag_is_refused() {
        // A short chunk is the last chunk, so it needs the flag.
        let short = seal_chunks(&KEY, &[(b"short", false)]);
        assert_eq!(payload_error(read_all(&short).1), Some(PayloadError::Chunk));
        // A full chunk with no flag needs a chunk after it.
        let full = plaintext(CHUNK_SIZE);
        let payload = seal_chunks(&KEY, &[(&full, false)]);
        let (got, error) = read_all(&payload);
        assert_eq!(payload_error(error), Some(PayloadError::Truncated));
        assert!(got == full, "the full chunk comes out");
    }

    #[test]
    fn test_read_flag_on_a_chunk_that_is_not_last_is_refused() {
        let full = plaintext(CHUNK_SIZE);
        let payload = seal_chunks(&KEY, &[(&full, true), (b"x", true)]);
        let (got, error) = read_all(&payload);
        assert_eq!(payload_error(error), Some(PayloadError::TrailingData));
        assert!(got == full, "the last chunk comes out before the error");
    }

    #[test]
    fn test_read_bytes_after_the_last_chunk_are_refused() {
        let want = plaintext(CHUNK_SIZE);
        for extra in [&b"x"[..], &[0; 100]] {
            let mut payload = seal_payload(&KEY, &want);
            payload.extend_from_slice(extra);
            let (got, error) = read_all(&payload);
            assert_eq!(payload_error(error), Some(PayloadError::TrailingData));
            assert!(got == want, "the last chunk comes out before the error");
        }
        // After a short last chunk, the bytes are part of that chunk.
        let mut payload = seal_payload(&KEY, b"short");
        payload.push(0);
        assert_eq!(
            payload_error(read_all(&payload).1),
            Some(PayloadError::Chunk)
        );
    }

    #[test]
    fn test_read_error_repeats_on_each_later_read() {
        let mut stream = reader(&[]);
        let mut buf = [0u8; 10];
        for _ in 0..3 {
            let error = stream.read(&mut buf).expect_err("refused");
            assert_eq!(PayloadError::of(&error), Some(PayloadError::Truncated));
        }
        let mut stream = reader(&[1, 2, 3]);
        for _ in 0..3 {
            let error = stream.read(&mut buf).expect_err("refused");
            assert_eq!(PayloadError::of(&error), Some(PayloadError::Chunk));
        }
    }

    #[test]
    fn test_read_end_repeats_on_each_later_read() {
        let payload = seal_payload(&KEY, b"abc");
        let mut stream = reader(&payload);
        let mut buf = [0u8; 10];
        assert_eq!(stream.read(&mut buf).expect("read"), 3);
        assert_eq!(stream.read(&mut buf).expect("end"), 0);
        assert_eq!(stream.read(&mut buf).expect("end"), 0);
    }

    #[test]
    fn test_read_empty_buffer_reads_nothing() {
        let mut stream = reader(&[]);
        assert_eq!(stream.read(&mut []).expect("no read"), 0);
        assert!(stream.src.inner.is_empty());
        assert!(matches!(stream.state, State::Open));
    }

    /// The inner error of [`FailAfter`]. A test can find it in the first
    /// error, as a caller finds a cancel of its own source.
    #[derive(Debug)]
    struct Denied;

    impl fmt::Display for Denied {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("denied")
        }
    }

    impl std::error::Error for Denied {}

    fn is_denied(error: &io::Error) -> bool {
        error
            .get_ref()
            .is_some_and(|inner| inner.downcast_ref::<Denied>().is_some())
    }

    /// A source that gives its bytes, then `eofs` ends, then an error for
    /// each read.
    struct FailAfter<'a> {
        bytes: &'a [u8],
        interrupts: usize,
        eofs: usize,
    }

    impl Read for FailAfter<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.interrupts > 0 {
                self.interrupts -= 1;
                return Err(ErrorKind::Interrupted.into());
            }
            if self.bytes.is_empty() && self.eofs > 0 {
                self.eofs -= 1;
                return Ok(0);
            }
            if self.bytes.is_empty() {
                return Err(io::Error::new(ErrorKind::PermissionDenied, Denied));
            }
            let n = self.bytes.read(buf)?;
            Ok(n)
        }
    }

    #[test]
    fn test_read_source_error_after_the_last_chunk_follows_the_plaintext() {
        // A short last chunk, a full last chunk, and the empty first chunk
        // of an empty payload. The read of a short chunk ends at the end of
        // the source. The read of a full chunk does not, so the next read
        // gives the error.
        let full = plaintext(CHUNK_SIZE);
        for (want, eofs) in [(&b"abc"[..], 1), (&full[..], 0), (b"", 1)] {
            let payload = seal_payload(&KEY, want);
            let src = FailAfter {
                bytes: &payload,
                interrupts: 2,
                eofs,
            };
            let mut stream = StreamReader::new(&KEY, Source::new(Vec::new(), src));
            let mut got = Vec::new();
            let error = stream
                .read_to_end(&mut got)
                .expect_err("the error is not lost");
            assert!(got == want, "{}: the plaintext differs", want.len());
            // The first error is the error of the source, with its inner
            // error. Each later read gives an error of the same kind.
            assert!(is_denied(&error), "{}: {error:?}", want.len());
            let again = stream.read(&mut [0; 10]).expect_err("the error repeats");
            assert_eq!(again.kind(), ErrorKind::PermissionDenied);
            assert_eq!(again.to_string(), "denied");
            assert_eq!(PayloadError::of(&again), None);
        }
    }

    /// A source that gives its bytes, one end, and then one more byte.
    struct Resume<'a> {
        bytes: &'a [u8],
        ended: bool,
    }

    impl Read for Resume<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.bytes.is_empty() {
                return self.bytes.read(buf);
            }
            if !self.ended {
                self.ended = true;
                return Ok(0);
            }
            buf[0] = 0;
            Ok(1)
        }
    }

    #[test]
    fn test_read_byte_after_the_end_of_an_empty_payload_is_refused() {
        let payload = seal_payload(&KEY, b"");
        let src = Resume {
            bytes: &payload,
            ended: false,
        };
        let mut stream = StreamReader::new(&KEY, Source::new(Vec::new(), src));
        let error = stream
            .read_to_end(&mut Vec::new())
            .expect_err("the error is not lost");
        assert_eq!(PayloadError::of(&error), Some(PayloadError::TrailingData));
    }

    #[test]
    fn test_read_source_error_in_a_chunk_repeats() {
        let src = FailAfter {
            bytes: &[1, 2, 3],
            interrupts: 0,
            eofs: 0,
        };
        let mut stream = StreamReader::new(&KEY, Source::new(Vec::new(), src));
        let mut buf = [0u8; 10];
        for _ in 0..2 {
            let error = stream.read(&mut buf).expect_err("refused");
            assert_eq!(error.kind(), ErrorKind::PermissionDenied);
            assert_eq!(error.to_string(), "denied");
        }
    }

    #[test]
    fn test_increment_nonce_carries_and_stops_at_the_end() {
        let mut stream = reader(&[]);
        stream.nonce[10] = 0xff;
        stream.increment_nonce().expect("carry");
        assert_eq!(stream.nonce[9..], [1, 0, 0]);
        stream.nonce = [0xff; 12];
        stream.nonce[11] = 0;
        let error = stream.increment_nonce().expect_err("no more values");
        assert_eq!(PayloadError::of(&error), Some(PayloadError::Counter));
    }

    #[test]
    fn test_read_nonce_counter_is_big_endian_in_bytes_3_to_10() {
        // seal_chunks puts the counter of chunk 1 in byte 10.
        let full = plaintext(CHUNK_SIZE);
        let payload = seal_chunks(&KEY, &[(&full, false), (b"x", true)]);
        let (got, error) = read_all(&payload);
        assert!(error.is_none(), "{error:?}");
        assert_eq!(got.len(), CHUNK_SIZE + 1);
    }

    #[test]
    fn test_stream_reader_debug_prints_no_content() {
        assert_eq!(format!("{:?}", reader(&[])), "StreamReader { .. }");
    }

    /// The lengths of `TestRoundTrip` of Go.
    const ROUND_TRIP_LENGTHS: [usize; 8] = [
        0,
        1000,
        CHUNK_SIZE - 1,
        CHUNK_SIZE,
        CHUNK_SIZE + 1,
        CHUNK_SIZE + 100,
        2 * CHUNK_SIZE,
        2 * CHUNK_SIZE + 500,
    ];

    /// The step sizes of `TestRoundTrip` of Go.
    const STEP_SIZES: [usize; 6] = [512, 600, 1000, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1];

    /// Writes `plaintext` in steps of `step` bytes, with an empty write after
    /// each step, and gives the payload.
    fn write_steps(plaintext: &[u8], step: usize) -> Vec<u8> {
        let mut writer = StreamWriter::new(&KEY, Vec::new());
        for part in plaintext.chunks(step) {
            assert_eq!(writer.write(part).expect("write"), part.len());
            assert_eq!(writer.write(&[]).expect("empty write"), 0);
        }
        writer.finish().expect("finish")
    }

    // TestRoundTrip of internal/stream, the writer half. The judge is the
    // independent payload of the testkit, and the reader of this module.
    #[test]
    fn test_round_trip() {
        for len in ROUND_TRIP_LENGTHS {
            let want = plaintext(len);
            let payload = seal_payload(&KEY, &want);
            for step in STEP_SIZES {
                let got = write_steps(&want, step);
                assert!(got == payload, "len={len},step={step}: the payload differs");
            }
            let (got, error) = read_all(&payload);
            assert!(error.is_none() && got == want, "len={len}: the round trip");
        }
        let want = plaintext(2 * CHUNK_SIZE + 500);
        assert!(write_steps(&want, 1) == seal_payload(&KEY, &want), "step=1");
    }

    #[test]
    fn test_finish_from_matches_the_independent_payload() {
        for len in ROUND_TRIP_LENGTHS {
            let want = plaintext(len);
            let payload = seal_payload(&KEY, &want);
            for capacity in [0, payload.len() - 1, payload.len(), payload.len() + 1] {
                let writer = StreamWriter::new(&KEY, Vec::with_capacity(capacity));
                let got = writer.finish_from(&want[..]).expect("finish");
                assert!(got == payload, "len={len},capacity={capacity}");
            }
        }
    }

    /// A source that gives at most `step` bytes for each read, and an
    /// interrupt before each read.
    struct Steps<'a> {
        bytes: &'a [u8],
        step: usize,
        interrupt: bool,
    }

    impl Read for Steps<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.interrupt = !self.interrupt;
            if self.interrupt {
                return Err(ErrorKind::Interrupted.into());
            }
            let n = buf.len().min(self.step);
            self.bytes.read(&mut buf[..n])
        }
    }

    #[test]
    fn test_finish_from_small_reads_match_the_independent_payload() {
        for len in [0, 1, CHUNK_SIZE, CHUNK_SIZE + 1, 2 * CHUNK_SIZE + 500] {
            let want = plaintext(len);
            let payload = seal_payload(&KEY, &want);
            for step in [1, 7, CHUNK_SIZE - 1] {
                let src = Steps {
                    bytes: &want,
                    step,
                    interrupt: false,
                };
                let writer = StreamWriter::new(&KEY, Vec::with_capacity(payload.len()));
                let got = writer.finish_from(src).expect("finish");
                assert!(got == payload, "len={len},step={step}");
            }
        }
    }

    #[test]
    fn test_finish_from_exact_capacity_does_not_reallocate() {
        for len in ROUND_TRIP_LENGTHS {
            let want = plaintext(len);
            let payload = seal_payload(&KEY, &want);
            let vec = Vec::with_capacity(payload.len());
            let (pointer, capacity) = (vec.as_ptr(), vec.capacity());
            let got = StreamWriter::new(&KEY, vec)
                .finish_from(&want[..])
                .expect("finish");
            assert_eq!(got.as_ptr(), pointer, "len={len}: the vector moved");
            assert_eq!(got.capacity(), capacity, "len={len}");
            assert!(got == payload, "len={len}");
        }
    }

    /// A source that records each read of more than one byte whose buffer
    /// is outside `inside`, the allocation of the destination vector.
    struct Spy<'a> {
        bytes: &'a [u8],
        inside: core::ops::Range<usize>,
        outside: usize,
        reads: usize,
    }

    impl Read for Spy<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            // A read of one byte is the probe for the end of the source.
            if buf.len() > 1 {
                self.reads += 1;
                let start = buf.as_ptr().addr();
                if !(self.inside.contains(&start) && start + buf.len() <= self.inside.end) {
                    self.outside += 1;
                }
            }
            self.bytes.read(buf)
        }
    }

    #[test]
    fn test_finish_from_reads_into_the_spare_capacity() {
        for len in [1000, CHUNK_SIZE, 2 * CHUNK_SIZE + 500] {
            let want = plaintext(len);
            let payload = seal_payload(&KEY, &want);
            let vec: Vec<u8> = Vec::with_capacity(payload.len());
            let base = vec.as_ptr().addr();
            let mut spy = Spy {
                bytes: &want,
                inside: base..base + vec.capacity(),
                outside: 0,
                reads: 0,
            };
            let got = StreamWriter::new(&KEY, vec)
                .finish_from(&mut spy)
                .expect("finish");
            assert!(got == payload, "{len}");
            assert!(spy.reads > 0, "{len}: no read");
            assert_eq!(spy.outside, 0, "{len}: a read went outside the vector");
        }
    }

    #[test]
    fn test_finish_from_after_writes_matches_the_independent_payload() {
        let want = plaintext(2 * CHUNK_SIZE + 500);
        let payload = seal_payload(&KEY, &want);
        for split in [0, 1, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1, want.len()] {
            let mut writer = StreamWriter::new(&KEY, Vec::with_capacity(payload.len()));
            writer.write_all(&want[..split]).expect("write");
            let got = writer.finish_from(&want[split..]).expect("finish");
            assert!(got == payload, "split={split}");
        }
    }

    // The plaintext of earlier writes moves into the vector. Each byte of
    // the buffer of the writer is cleared before the buffer is emptied, also
    // when the source fails. The hook sees the buffer between the two steps.
    #[test]
    fn test_finish_from_clears_the_plaintext_of_earlier_writes() {
        let want = plaintext(CHUNK_SIZE + 10);
        for split in [1, CHUNK_SIZE, CHUNK_SIZE + 10] {
            hook::take_pending();
            let mut writer = StreamWriter::new(&KEY, Vec::new());
            writer.write_all(&want[..split]).expect("write");
            writer.finish_from(&want[split..]).expect("finish");
            let pending = hook::take_pending();
            assert_eq!(pending.len(), 1, "split={split}: one call");
            assert!(
                !pending[0].is_empty() && pending[0].iter().all(|&b| b == 0),
                "split={split}: the buffer keeps plaintext"
            );
        }
        hook::take_pending();
        let mut writer = StreamWriter::new(&KEY, Vec::new());
        writer.write_all(&want[..10]).expect("write");
        let src = FailAfter {
            bytes: &want[10..],
            interrupts: 0,
            eofs: 0,
        };
        let error = writer.finish_from(src).expect_err("the source fails");
        assert!(is_denied(&error), "{error:?}");
        let pending = hook::take_pending();
        assert_eq!(pending.len(), 1, "error: one call");
        assert!(
            pending[0].len() == 10 && pending[0].iter().all(|&b| b == 0),
            "error: the buffer keeps plaintext"
        );
    }

    /// A source that gives `bytes` and then panics.
    struct Panics<'a> {
        bytes: &'a [u8],
    }

    impl Read for Panics<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            assert!(!self.bytes.is_empty(), "the source panics");
            self.bytes.read(buf)
        }
    }

    /// Asserts that each buffer that the writer cleared holds only zeros,
    /// and gives the lengths of the cleared buffers.
    fn cleared_lengths() -> Vec<usize> {
        let cleared = hook::take();
        for (i, bytes) in cleared.iter().enumerate() {
            assert!(
                bytes.iter().all(|&b| b == 0),
                "cleared buffer {i} holds bytes that are not zero"
            );
        }
        cleared.iter().map(Vec::len).collect()
    }

    // A panic in the source must not leave plaintext in the vector.
    #[test]
    fn test_finish_from_panic_in_the_source_clears_the_plaintext() {
        let want = plaintext(2 * CHUNK_SIZE + 500);
        let payload = seal_payload(&KEY, &want);
        // A panic in chunk 1, at the probe after chunk 1, and in chunk 2.
        for (len, sealed) in [(10, 0), (CHUNK_SIZE, 0), (CHUNK_SIZE + 10, ENC_CHUNK_SIZE)] {
            hook::take();
            let mut vec = Vec::with_capacity(payload.len());
            let capacity = vec.capacity();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                StreamWriter::new(&KEY, &mut vec)
                    .finish_from(Panics {
                        bytes: &want[..len],
                    })
                    .map(|_| ())
            }));
            assert!(result.is_err(), "{len}: no panic");
            assert_eq!(vec.len(), sealed, "{len}: only the sealed chunks stay");
            assert!(vec[..] == payload[..sealed], "{len}");
            assert_eq!(
                cleared_lengths(),
                [capacity - sealed],
                "{len}: the rest of the capacity is cleared"
            );
            // An owned vector is cleared before the allocator gets it.
            let result = std::panic::catch_unwind(|| {
                StreamWriter::new(&KEY, Vec::with_capacity(capacity)).finish_from(Panics {
                    bytes: &want[..len],
                })
            });
            assert!(result.is_err(), "{len}: no panic");
            assert_eq!(cleared_lengths(), [capacity - sealed], "{len}: owned");
        }
    }

    #[test]
    fn test_finish_from_error_clears_the_rest_of_the_capacity() {
        let want = plaintext(CHUNK_SIZE + 10);
        hook::take();
        let mut vec = Vec::with_capacity(3 * ENC_CHUNK_SIZE);
        let capacity = vec.capacity();
        let src = FailAfter {
            bytes: &want,
            interrupts: 0,
            eofs: 0,
        };
        let error = StreamWriter::new(&KEY, &mut vec)
            .finish_from(src)
            .expect_err("the source fails");
        assert!(is_denied(&error), "{error:?}");
        assert_eq!(vec.len(), ENC_CHUNK_SIZE);
        assert_eq!(cleared_lengths(), [capacity - ENC_CHUNK_SIZE]);
    }

    #[test]
    fn test_finish_from_growth_clears_each_old_buffer() {
        let want = plaintext(2 * CHUNK_SIZE + 500);
        let payload = seal_payload(&KEY, &want);
        const ENC: usize = ENC_CHUNK_SIZE;
        // For each first capacity: the capacity of each old buffer in the
        // sequence of release, and the plaintext that the length of each
        // old buffer held after the sealed chunks, as a range of `want`.
        // The vector grows to the larger of the need and twice the
        // capacity.
        type Case<'a> = (usize, &'a [usize], &'a [core::ops::Range<usize>]);
        let cases: [Case<'_>; 3] = [
            // 16 bytes for the first tag, then one chunk, then two chunks.
            // Each buffer is released with sealed chunks only.
            (0, &[0, 16, ENC, 2 * ENC], &[0..0, 0..0, 0..0, 0..0]),
            // 84 bytes of plaintext fit before the tag, then one chunk.
            (100, &[100, ENC, 2 * ENC], &[0..84, 0..0, 0..0]),
            // 65520 bytes fit, then the second chunk fills 65504 bytes of
            // a buffer of 131072.
            (
                CHUNK_SIZE,
                &[CHUNK_SIZE, 2 * CHUNK_SIZE],
                &[
                    0..CHUNK_SIZE - TAG_SIZE,
                    CHUNK_SIZE..2 * CHUNK_SIZE - 2 * TAG_SIZE,
                ],
            ),
        ];
        for (capacity, released, held) in cases {
            hook::take();
            let got = StreamWriter::new(&KEY, Vec::with_capacity(capacity))
                .finish_from(&want[..])
                .expect("finish");
            assert!(got == payload, "{capacity}");
            let live = hook::take_live();
            assert_eq!(
                cleared_lengths(),
                released,
                "{capacity}: each old buffer is cleared over its full capacity"
            );
            assert_eq!(live.len(), held.len(), "{capacity}");
            for (i, (bytes, plain)) in live.iter().zip(held).enumerate() {
                let sealed = bytes.len() - plain.len();
                assert!(
                    bytes[..sealed] == payload[..sealed],
                    "{capacity}: buffer {i} starts with the sealed chunks"
                );
                assert!(
                    bytes[sealed..] == want[plain.clone()],
                    "{capacity}: buffer {i} held {} bytes of plaintext",
                    plain.len()
                );
            }
            if capacity > 0 {
                assert!(
                    held.iter().any(|plain| !plain.is_empty()),
                    "{capacity}: no old buffer held plaintext"
                );
            }
        }
        // An exact capacity needs no growth, so no buffer is released.
        hook::take();
        let got = StreamWriter::new(&KEY, Vec::with_capacity(payload.len()))
            .finish_from(&want[..])
            .expect("finish");
        assert!(got == payload);
        assert!(hook::take().is_empty(), "a buffer was released");
    }

    #[test]
    fn test_finish_from_source_error_keeps_only_the_sealed_chunks() {
        let want = plaintext(2 * CHUNK_SIZE + 500);
        let payload = seal_payload(&KEY, &want);
        // An error in chunk 1, at the probe after chunk 1, in chunk 2, and
        // in the probe of a vector with no room.
        for (len, capacity, sealed) in [
            (10, payload.len(), 0),
            (CHUNK_SIZE, payload.len(), 0),
            (CHUNK_SIZE + 10, payload.len(), ENC_CHUNK_SIZE),
            (10, 10, 0),
        ] {
            let mut vec = Vec::with_capacity(capacity);
            let src = FailAfter {
                bytes: &want[..len],
                interrupts: 1,
                eofs: 0,
            };
            let error = StreamWriter::new(&KEY, &mut vec)
                .finish_from(src)
                .expect_err("the source fails");
            assert!(is_denied(&error), "{len}: {error:?}");
            assert_eq!(vec.len(), sealed, "{len}: only the sealed chunks stay");
            assert!(vec[..] == payload[..sealed], "{len}");
            let (got, error) = read_all(&vec);
            assert_eq!(payload_error(error), Some(PayloadError::Truncated), "{len}");
            assert!(got == want[..sealed / ENC_CHUNK_SIZE * CHUNK_SIZE], "{len}");
        }
    }

    #[test]
    fn test_finish_from_after_a_write_error_repeats_the_error() {
        let mut writer = StreamWriter::new(&KEY, Short { room: 10 });
        writer
            .write_all(&plaintext(CHUNK_SIZE + 1))
            .expect_err("the destination is full");
        let vec_writer = StreamWriter {
            dst: Vec::new(),
            aead: primitives::aead(&KEY),
            nonce: [0; 12],
            chunk: Secret::new(Vec::new()),
            failed: writer.failed.take(),
        };
        let error = vec_writer.finish_from(&b"x"[..]).expect_err("failed");
        assert_eq!(error.kind(), ErrorKind::WriteZero);
    }

    /// A destination that takes `room` bytes and then fails.
    #[derive(Debug)]
    struct Short {
        room: usize,
    }

    impl Write for Short {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.room == 0 {
                return Err(io::Error::new(ErrorKind::WriteZero, "full"));
            }
            let n = buf.len().min(self.room);
            self.room -= n;
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("flushed"))
        }
    }

    #[test]
    fn test_write_error_repeats_on_each_later_write() {
        let mut writer = StreamWriter::new(&KEY, Short { room: 10 });
        // The first chunk is written when the second chunk starts.
        assert_eq!(
            writer.write(&plaintext(CHUNK_SIZE)).expect("buffer"),
            CHUNK_SIZE
        );
        let error = writer.write(b"x").expect_err("the destination is full");
        assert_eq!(error.kind(), ErrorKind::WriteZero);
        for _ in 0..2 {
            let again = writer.write(b"y").expect_err("the error repeats");
            assert_eq!(
                (again.kind(), again.to_string()),
                (ErrorKind::WriteZero, "full".to_owned())
            );
        }
        assert_eq!(
            writer.flush().expect_err("failed").kind(),
            ErrorKind::WriteZero
        );
        assert_eq!(
            writer.finish().expect_err("failed").kind(),
            ErrorKind::WriteZero
        );
    }

    #[test]
    fn test_finish_write_error_is_the_error_of_the_destination() {
        let mut writer = StreamWriter::new(&KEY, Short { room: 10 });
        writer.write_all(b"abc").expect("buffer");
        let error = writer.finish().expect_err("the destination is full");
        assert_eq!(
            (error.kind(), error.to_string()),
            (ErrorKind::WriteZero, "full".to_owned())
        );
    }

    #[test]
    fn test_flush_flushes_the_destination_and_writes_no_chunk() {
        let mut writer = StreamWriter::new(&KEY, Vec::new());
        writer.write_all(b"abc").expect("buffer");
        writer.flush().expect("flush");
        assert!(writer.dst.is_empty(), "flush wrote a chunk");
        let mut writer = StreamWriter::new(&KEY, Short { room: 10 });
        assert_eq!(writer.flush().expect_err("flush").to_string(), "flushed");
    }

    #[test]
    fn test_write_counter_end_is_refused() {
        let mut writer = StreamWriter::new(&KEY, Vec::new());
        writer.nonce = [0xff; 12];
        writer.nonce[11] = 0;
        writer.write_all(&plaintext(CHUNK_SIZE)).expect("buffer");
        let result = writer.write(b"x");
        assert_eq!(
            result.map_err(|e| PayloadError::of(&e)),
            Err(Some(PayloadError::Counter)),
            "write: no more counter values"
        );
        let mut writer = StreamWriter::new(&KEY, Vec::new());
        writer.nonce = [0xff; 12];
        writer.nonce[11] = 0;
        let result = writer.finish_from(&plaintext(CHUNK_SIZE + 1)[..]);
        assert_eq!(
            result.map(|v| v.len()).map_err(|e| PayloadError::of(&e)),
            Err(Some(PayloadError::Counter)),
            "finish_from: no more counter values"
        );
    }

    #[test]
    fn test_dropped_writer_leaves_no_last_chunk() {
        for len in [0, 1, CHUNK_SIZE, CHUNK_SIZE + 1, 2 * CHUNK_SIZE + 500] {
            let want = plaintext(len);
            let mut payload = Vec::new();
            {
                let mut writer = StreamWriter::new(&KEY, &mut payload);
                writer.write_all(&want).expect("write");
            }
            let (got, error) = read_all(&payload);
            assert_eq!(payload_error(error), Some(PayloadError::Truncated), "{len}");
            assert!(
                got.len() < want.len().max(1),
                "{len}: the plaintext came out"
            );
        }
    }

    #[test]
    fn test_stream_writer_debug_prints_no_content() {
        let writer = StreamWriter::new(&KEY, Vec::new());
        assert_eq!(format!("{writer:?}"), "StreamWriter { .. }");
    }
}
