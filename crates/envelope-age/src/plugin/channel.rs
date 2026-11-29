//! The stanza channel of the plugin protocol.
//!
//! The Go source is `format.StanzaReader` and `Stanza.Marshal` of
//! `filippo.io/age` v1.3.1, as `plugin/client.go` uses them. The client and
//! the plugin send age stanzas to each other on a pipe. The command name is
//! in the type position of the stanza:
//!
//! ```text
//! -> wrap-file-key
//! <body: base64 with no padding, lines of 64 columns, a short last line>
//! -> done
//!
//! ```
//!
//! The channel differs from a file header. It has no version line and no
//! MAC line. Each side reads one stanza, then writes its answer, so the
//! reader reads no byte after the stanza that it gives.

use std::io::{self, BufRead, ErrorKind, Read, Write};

use zeroize::Zeroize;

use crate::Secret;
use crate::error::ChannelError;
use crate::format::{self, Line, LineSource, ReadFault, Stanza};
use crate::secret::regrow;

/// The first length of the line buffer of a reader. An identity line of a
/// plugin fits, so the buffer does not move to new memory for it.
const LINE_CAPACITY: usize = 512;

/// The line buffer of a [`StanzaReader`].
///
/// Each byte of the buffer is initialized, and each byte after the used
/// part is zero. A wipe clears only the used part, so the cost of a wipe is
/// the length of the last line, not the size of the buffer. The buffer
/// grows through [`regrow`], which clears the old block before it is
/// released. The drop of the [`Secret`] clears the full buffer.
struct LineBuffer {
    bytes: Secret<Vec<u8>>,
    used: usize,
}

impl LineBuffer {
    fn new() -> LineBuffer {
        LineBuffer {
            bytes: Secret::new(vec![0; LINE_CAPACITY]),
            used: 0,
        }
    }

    /// Appends `src` to the used part.
    fn push(&mut self, src: &[u8]) {
        let need = self.used.saturating_add(src.len());
        let bytes = self.bytes.expose_mut();
        if need > bytes.len() {
            let len = need.max(bytes.len().saturating_mul(2));
            drop(regrow(bytes, len));
            bytes.resize(len, 0);
        }
        bytes[self.used..need].copy_from_slice(src);
        self.used = need;
    }

    /// The used part.
    fn as_slice(&self) -> &[u8] {
        &self.bytes.expose()[..self.used]
    }

    /// Clears the used part, and makes the buffer empty.
    fn wipe(&mut self) {
        self.bytes.expose_mut()[..self.used].zeroize();
        self.used = 0;
    }
}

/// The length of the read buffer of a [`SecretBufReader`]. It is the length
/// of the buffer of [`std::io::BufReader`].
const READ_CAPACITY: usize = 8 * 1024;

/// A buffered reader with its buffer in a [`Secret`].
///
/// The client reads the stdout of a plugin through this reader. The buffer
/// holds the raw lines of the plugin, for example the line of `file-key 0`
/// and the base64 of the file key. A [`std::io::BufReader`] releases its
/// buffer with no clear, so the client does not use it.
///
/// The reader clears each byte when the caller consumes it. Thus the buffer
/// keeps only the bytes that the caller did not consume yet. The drop of
/// the [`Secret`] clears the full buffer. A read error of the source is not
/// retried, as in [`std::io::BufReader`].
pub(crate) struct SecretBufReader<R> {
    src: R,
    buf: Secret<Vec<u8>>,
    /// The first byte that the caller did not consume.
    pos: usize,
    /// The end of the bytes that the source gave.
    filled: usize,
}

impl<R: Read> SecretBufReader<R> {
    /// Makes a buffered reader of `src`.
    pub(crate) fn new(src: R) -> SecretBufReader<R> {
        #[cfg(test)]
        READERS.with(|count| count.set(count.get() + 1));
        SecretBufReader {
            src,
            buf: Secret::new(vec![0; READ_CAPACITY]),
            pos: 0,
            filled: 0,
        }
    }

    /// The full buffer, for the tests that prove the wipe.
    #[cfg(test)]
    pub(crate) fn buffer(&self) -> &[u8] {
        self.buf.expose()
    }
}

// The number of calls of `SecretBufReader::new` on this thread, for the
// tests that prove that the client reads through it.
#[cfg(test)]
thread_local! {
    static READERS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// The number of calls of [`SecretBufReader::new`] on this thread.
#[cfg(test)]
pub(crate) fn readers() -> usize {
    READERS.with(core::cell::Cell::get)
}

impl<R: Read> Read for SecretBufReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let available = self.fill_buf()?;
        let n = available.len().min(out.len());
        out[..n].copy_from_slice(&available[..n]);
        self.consume(n);
        Ok(n)
    }
}

impl<R: Read> BufRead for SecretBufReader<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.pos == self.filled {
            // Each byte before `filled` is consumed, thus clear.
            self.pos = 0;
            self.filled = 0;
            let buf = self.buf.expose_mut();
            let n = self.src.read(buf)?;
            self.filled = n.min(buf.len());
        }
        Ok(&self.buf.expose()[self.pos..self.filled])
    }

    fn consume(&mut self, amt: usize) {
        let end = self.pos.saturating_add(amt).min(self.filled);
        self.buf.expose_mut()[self.pos..end].zeroize();
        self.pos = end;
    }
}

/// Reads the stanzas of the plugin protocol from a byte stream.
///
/// The reader takes a [`BufRead`], and it consumes only the bytes of the
/// stanzas that it gives. The stanza line has no length limit, as in Go. A
/// body line has at most 64 columns.
///
/// The reader clears each line of its line buffer before it reads the next
/// line, and after each stanza, because an `add-identity` line holds an
/// identity string. The buffer grows with no copy in released memory. The
/// [`Stanza`] that the reader gives clears its arguments and its body on
/// drop.
pub struct StanzaReader<R> {
    src: R,
    line: LineBuffer,
    broken: bool,
}

impl<R: BufRead> StanzaReader<R> {
    /// Makes a reader of the stanzas of `src`.
    pub fn new(src: R) -> StanzaReader<R> {
        StanzaReader {
            src,
            line: LineBuffer::new(),
            broken: false,
        }
    }

    /// The full line buffer, also the part after the used part, for the
    /// tests that prove the wipe.
    #[cfg(test)]
    pub(crate) fn line_buffer(&self) -> &[u8] {
        self.line.bytes.expose()
    }

    /// Reads the next stanza. The command name is [`Stanza::tag`].
    ///
    /// # Errors
    ///
    /// - [`ChannelError::End`] if the stream ends before the next stanza.
    /// - [`ChannelError::Malformed`] for bytes that are not a valid stanza.
    /// - [`ChannelError::Read`] for an I/O error of the stream.
    /// - [`ChannelError::Broken`] after each of these errors. A read error is
    ///   not recoverable, as in Go.
    pub fn read_stanza(&mut self) -> Result<Stanza, ChannelError> {
        if self.broken {
            return Err(ChannelError::Broken);
        }
        let result = self.read_next();
        self.line.wipe();
        self.broken = result.is_err();
        result
    }

    fn read_next(&mut self) -> Result<Stanza, ChannelError> {
        loop {
            match self.src.fill_buf() {
                Ok([]) => return Err(ChannelError::End),
                Ok(_) => break,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Err(ChannelError::Read(error)),
            }
        }
        let mut lines = BufLines {
            src: &mut self.src,
            line: &mut self.line,
        };
        format::read_stanza(&mut lines).map_err(|fault| match fault {
            ReadFault::Read(error) => ChannelError::Read(error),
            ReadFault::Malformed(reason) => ChannelError::Malformed(reason),
        })
    }

    /// Gives the stream.
    pub fn get_ref(&self) -> &R {
        &self.src
    }

    /// Gives the stream. The bytes after the last stanza stay in it.
    pub fn into_inner(self) -> R {
        self.src
    }
}

/// The lines of a [`BufRead`]. A line goes into the buffer of the reader,
/// and the source consumes only the bytes of that line.
struct BufLines<'a, R> {
    src: &'a mut R,
    line: &'a mut LineBuffer,
}

impl<R: BufRead> LineSource for BufLines<'_, R> {
    fn line(&mut self, limit: usize) -> io::Result<Line<'_>> {
        self.line.wipe();
        loop {
            let available = match self.src.fill_buf() {
                Ok(available) => available,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            if available.is_empty() {
                return Ok(Line::End);
            }
            let room = limit - self.line.used;
            let window = &available[..available.len().min(room)];
            if let Some(i) = window.iter().position(|&b| b == b'\n') {
                self.line.push(&window[..=i]);
                self.src.consume(i + 1);
                return Ok(Line::Complete(self.line.as_slice()));
            }
            let n = window.len();
            self.line.push(window);
            self.src.consume(n);
            if self.line.used == limit {
                return Ok(Line::TooLong);
            }
        }
    }
}

/// Writes the stanzas of the plugin protocol to a byte stream.
///
/// The writer writes each stanza with one call to [`Write::write_all`], and
/// then it flushes the stream, because the peer waits for the full stanza.
/// The buffer of the encoded stanza is cleared on drop, because the body of
/// `wrap-file-key` is the file key.
pub struct StanzaWriter<W> {
    dst: W,
}

impl<W: Write> StanzaWriter<W> {
    /// Makes a writer of stanzas to `dst`.
    pub fn new(dst: W) -> StanzaWriter<W> {
        StanzaWriter { dst }
    }

    /// Writes one stanza with `command` in the type position, the arguments
    /// and the body, as `Stanza.Marshal` of Go does. Then flushes the stream.
    ///
    /// # Errors
    ///
    /// - [`ChannelError::InvalidStanza`] if the command or an argument is
    ///   empty or has a byte outside the range 33 to 126. The writer writes
    ///   no byte of the stanza.
    /// - [`ChannelError::Write`] for an I/O error of the stream.
    pub fn write_command(
        &mut self,
        command: &str,
        args: &[&str],
        body: &[u8],
    ) -> Result<(), ChannelError> {
        self.write_parts(command, args, body)
    }

    /// Writes `stanza`, as [`StanzaWriter::write_command`] does.
    ///
    /// # Errors
    ///
    /// The errors of [`StanzaWriter::write_command`].
    pub fn write_stanza(&mut self, stanza: &Stanza) -> Result<(), ChannelError> {
        self.write_parts(&stanza.tag, &stanza.args, &stanza.body)
    }

    fn write_parts<A: AsRef<str>>(
        &mut self,
        command: &str,
        args: &[A],
        body: &[u8],
    ) -> Result<(), ChannelError> {
        if !format::has_valid_line(command, args) {
            return Err(ChannelError::InvalidStanza);
        }
        let len = format::marshaled_len(command, args, body.len());
        let mut out = Secret::new(Vec::with_capacity(len));
        format::marshal(command, args, body, &mut |bytes| {
            out.expose_mut().extend_from_slice(bytes);
        });
        debug_assert_eq!(out.expose().len(), len, "the capacity is the full length");
        self.dst
            .write_all(out.expose())
            .map_err(ChannelError::Write)?;
        self.dst.flush().map_err(ChannelError::Write)
    }

    /// Gives the stream.
    pub fn into_inner(self) -> W {
        self.dst
    }
}

#[cfg(test)]
mod tests;
