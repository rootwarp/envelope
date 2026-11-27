//! The payload stream: ChaCha20-Poly1305 in chunks of 64 KiB.
//!
//! The Go source is `internal/stream` of `filippo.io/age` v1.3.1, the reader
//! only. The nonce of a chunk is an 11-byte big-endian counter and a 1-byte
//! flag. The flag is 1 for the last chunk only. The last chunk can be short
//! or full. It is empty only if it is the first chunk.

use core::fmt;
use std::io::{self, ErrorKind, Read};

use chacha20poly1305::ChaCha20Poly1305;
use zeroize::Zeroizing;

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
    plaintext: Zeroizing<Vec<u8>>,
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
            plaintext: Zeroizing::new(vec![0; CHUNK_SIZE]),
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
        let out = &mut self.plaintext[..len];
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
        for byte in self.nonce[..11].iter_mut().rev() {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                return Ok(());
            }
        }
        Err(PayloadError::Counter.into_io())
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
        buf[..n].copy_from_slice(&self.plaintext[start..start + n]);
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
}
