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

use std::io::{self, BufRead, ErrorKind, Write};

use zeroize::Zeroize;

use crate::Secret;
use crate::error::ChannelError;
use crate::format::{self, Line, LineSource, ReadFault, Stanza};

/// The first capacity of the line buffer of a reader. An identity line of a
/// plugin fits, so the buffer does not move to new memory for it.
const LINE_CAPACITY: usize = 512;

/// Reads the stanzas of the plugin protocol from a byte stream.
///
/// The reader takes a [`BufRead`], and it consumes only the bytes of the
/// stanzas that it gives. The stanza line has no length limit, as in Go. A
/// body line has at most 64 columns.
///
/// The reader clears its line buffer after each stanza, because an
/// `add-identity` line holds an identity string. The [`Stanza`] that it gives
/// is not cleared on drop. A caller that reads a secret body clears it.
pub struct StanzaReader<R> {
    src: R,
    line: Secret<Vec<u8>>,
    broken: bool,
}

impl<R: BufRead> StanzaReader<R> {
    /// Makes a reader of the stanzas of `src`.
    pub fn new(src: R) -> StanzaReader<R> {
        StanzaReader {
            src,
            line: Secret::new(Vec::with_capacity(LINE_CAPACITY)),
            broken: false,
        }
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
        self.line.zeroize();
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
            line: self.line.expose_mut(),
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
    line: &'a mut Vec<u8>,
}

impl<R: BufRead> LineSource for BufLines<'_, R> {
    fn line(&mut self, limit: usize) -> io::Result<Line<'_>> {
        self.line.zeroize();
        loop {
            let available = match self.src.fill_buf() {
                Ok(available) => available,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            if available.is_empty() {
                return Ok(Line::End);
            }
            let room = limit - self.line.len();
            let window = &available[..available.len().min(room)];
            if let Some(i) = window.iter().position(|&b| b == b'\n') {
                self.line.extend_from_slice(&window[..=i]);
                self.src.consume(i + 1);
                return Ok(Line::Complete(self.line.as_slice()));
            }
            let n = window.len();
            self.line.extend_from_slice(window);
            self.src.consume(n);
            if self.line.len() == limit {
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
