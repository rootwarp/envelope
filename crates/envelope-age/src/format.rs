//! The header of the age v1 format: the strict parser and the MAC input.
//!
//! The Go source is `internal/format` of `filippo.io/age` v1.3.1. A header is
//! the version line, one or more stanzas and the MAC line:
//!
//! ```text
//! age-encryption.org/v1
//! -> X25519 <share>
//! <body: base64 with no padding, lines of 64 columns, a short last line>
//! --- <MAC: base64 of 32 bytes>
//! ```
//!
//! The parser refuses each form that the Go parser refuses. It also refuses
//! a header with no stanza. The header MAC covers the encoded header up to
//! and including `---`. [`Header::marshal_without_mac`] gives those bytes
//! from the parsed stanzas, as the Go code does.

use std::io::{ErrorKind, Read};
use std::iter;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;

use crate::error::{DecryptError, HeaderError};

/// The version line.
const INTRO: &[u8] = b"age-encryption.org/v1\n";

/// The start of a stanza line.
const STANZA_PREFIX: &[u8] = b"->";

/// The start of the MAC line.
const FOOTER_PREFIX: &[u8] = b"---";

/// The columns of a full body line.
const COLUMNS_PER_LINE: usize = 64;

/// The bytes that a full body line holds.
const BYTES_PER_LINE: usize = COLUMNS_PER_LINE / 4 * 3;

/// The length of the header MAC.
pub(crate) const MAC_SIZE: usize = 32;

/// The parser reads the source in blocks of this size.
const READ_SIZE: usize = 4096;

/// The longest body line, with its line feed. A longer line is refused, so
/// the parser stops there and does not read the full line.
const BODY_LINE_LIMIT: usize = COLUMNS_PER_LINE + 1;

/// The length of the MAC line: `---`, a space, 43 columns and the line feed.
const CLOSING_LINE_LIMIT: usize = FOOTER_PREFIX.len() + 1 + 43 + 1;

/// One stanza of the header: a type, the arguments and a body.
///
/// A stanza of a type that the identity does not know is kept. The identity
/// answers [`UnwrapError::NoMatch`](crate::UnwrapError::NoMatch) for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stanza {
    /// The first argument of the stanza line, for example `X25519`.
    pub tag: String,
    /// The other arguments of the stanza line.
    pub args: Vec<String>,
    /// The decoded body.
    pub body: Vec<u8>,
}

impl Stanza {
    /// Tells if the parser accepts the stanza line: the type and each
    /// argument are not empty and have only the bytes 33 to 126.
    pub(crate) fn has_valid_line(&self) -> bool {
        iter::once(&self.tag)
            .chain(&self.args)
            .all(|token| is_valid_arg(token.as_bytes()))
    }

    /// Gives the encoded stanza to `put`, as `Stanza.Marshal` of Go writes it.
    pub(crate) fn marshal(&self, put: &mut impl FnMut(&[u8])) {
        put(STANZA_PREFIX);
        for arg in iter::once(&self.tag).chain(&self.args) {
            put(b" ");
            put(arg.as_bytes());
        }
        put(b"\n");
        let body = encode(&self.body);
        for line in body.as_bytes().chunks(COLUMNS_PER_LINE) {
            put(line);
            if line.len() == COLUMNS_PER_LINE {
                put(b"\n");
            }
        }
        // The last line is shorter than 64 columns. It is empty if the
        // encoded body fills its last line.
        put(b"\n");
    }
}

/// A parsed header.
#[derive(Debug)]
pub(crate) struct Header {
    /// The stanzas, in the sequence of the file. There is at least one.
    pub(crate) stanzas: Vec<Stanza>,
    /// The MAC of the MAC line.
    pub(crate) mac: [u8; MAC_SIZE],
}

impl Header {
    /// Reads a header from `src`.
    ///
    /// The parser reads `src` in blocks. Thus it can read bytes after the
    /// header. It gives them back with the header: they are the start of the
    /// payload.
    ///
    /// # Errors
    ///
    /// Gives [`DecryptError::Header`] for a header that is not valid and
    /// [`DecryptError::Read`] for an I/O error of `src`.
    pub(crate) fn parse<R: Read>(src: &mut R) -> Result<(Header, Vec<u8>), DecryptError> {
        let mut lines = LineReader::new(src);
        match lines.line(INTRO.len())? {
            Line::Complete(line) if line == INTRO => {}
            Line::Complete(_) | Line::TooLong => return Err(HeaderError::Intro.into()),
            Line::End => return Err(HeaderError::Empty.into()),
        }
        let mut stanzas = Vec::new();
        let mac = loop {
            match lines.peek(FOOTER_PREFIX.len())? {
                None => return Err(HeaderError::Truncated.into()),
                Some(start) if start == FOOTER_PREFIX => break closing_line(&mut lines)?,
                Some(_) => stanzas.push(read_stanza(&mut lines)?),
            }
        };
        if stanzas.is_empty() {
            return Err(HeaderError::NoStanza.into());
        }
        Ok((Header { stanzas, mac }, lines.into_rest()))
    }

    /// Gives the encoded header with its MAC line, as `Header.Marshal` of Go
    /// writes it.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.marshal_without_mac(|bytes| out.extend_from_slice(bytes));
        out.push(b' ');
        out.extend_from_slice(encode(&self.mac).as_bytes());
        out.push(b'\n');
        out
    }

    /// Gives the encoded header up to and including `---` to `put`. The
    /// header MAC covers these bytes.
    pub(crate) fn marshal_without_mac(&self, mut put: impl FnMut(&[u8])) {
        put(INTRO);
        for stanza in &self.stanzas {
            stanza.marshal(&mut put);
        }
        put(FOOTER_PREFIX);
    }
}

/// Decodes canonical base64 with no padding, as `format.DecodeString` of Go
/// does. The decoder refuses padding, a line feed, a carriage return and
/// bits after the last byte that are not zero.
pub(crate) fn decode(s: &[u8]) -> Option<Vec<u8>> {
    STANDARD_NO_PAD.decode(s).ok()
}

/// Encodes base64 with no padding.
pub(crate) fn encode(bytes: &[u8]) -> String {
    STANDARD_NO_PAD.encode(bytes)
}

/// Reads one stanza: the stanza line and the body lines.
fn read_stanza<R: Read>(lines: &mut LineReader<'_, R>) -> Result<Stanza, DecryptError> {
    let line = match lines.line(usize::MAX)? {
        Line::Complete(line) => line,
        Line::End | Line::TooLong => return Err(HeaderError::Truncated.into()),
    };
    if !line.starts_with(STANZA_PREFIX) {
        return Err(HeaderError::StanzaOpening.into());
    }
    let (prefix, args) = split_args(line);
    if prefix != STANZA_PREFIX || args.is_empty() || !args.iter().all(|a| is_valid_arg(a)) {
        return Err(HeaderError::Stanza.into());
    }
    let mut args = args
        .into_iter()
        .map(|a| String::from_utf8(a.to_vec()).map_err(|_| HeaderError::Stanza));
    let tag = args.next().ok_or(HeaderError::Stanza)??;
    let args = args.collect::<Result<Vec<String>, HeaderError>>()?;

    let mut body = Vec::new();
    loop {
        let line = match lines.line(BODY_LINE_LIMIT)? {
            Line::Complete(line) => strip_line_feed(line),
            Line::TooLong => return Err(HeaderError::LongLine.into()),
            Line::End => return Err(HeaderError::Truncated.into()),
        };
        let Some(bytes) = decode(line) else {
            if line.starts_with(FOOTER_PREFIX) || line.starts_with(STANZA_PREFIX) {
                return Err(HeaderError::NoShortLine.into());
            }
            return Err(HeaderError::BodyLine.into());
        };
        body.extend_from_slice(&bytes);
        // A body line has at most 64 columns, thus at most 48 bytes. The
        // body ends with the first line that is shorter.
        if bytes.len() < BYTES_PER_LINE {
            return Ok(Stanza { tag, args, body });
        }
    }
}

/// Reads the MAC line.
fn closing_line<R: Read>(lines: &mut LineReader<'_, R>) -> Result<[u8; MAC_SIZE], DecryptError> {
    let line = match lines.line(CLOSING_LINE_LIMIT)? {
        Line::Complete(line) => line,
        Line::TooLong => return Err(HeaderError::ClosingLine.into()),
        Line::End => return Err(HeaderError::Truncated.into()),
    };
    let (prefix, args) = split_args(line);
    let [mac] = args.as_slice() else {
        return Err(HeaderError::ClosingLine.into());
    };
    if prefix != FOOTER_PREFIX {
        return Err(HeaderError::ClosingLine.into());
    }
    decode(mac)
        .and_then(|mac| <[u8; MAC_SIZE]>::try_from(mac).ok())
        .ok_or_else(|| HeaderError::ClosingLine.into())
}

/// Removes the line feed at the end of `line`.
fn strip_line_feed(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\n").unwrap_or(line)
}

/// Splits a line at each space, as `splitArgs` of Go does. Two spaces give
/// an empty argument.
fn split_args(line: &[u8]) -> (&[u8], Vec<&[u8]>) {
    let mut parts = strip_line_feed(line).split(|&b| b == b' ');
    let prefix = parts.next().unwrap_or_default();
    (prefix, parts.collect())
}

/// Tells if a stanza argument is not empty and has only the bytes 33 to 126.
fn is_valid_arg(arg: &[u8]) -> bool {
    !arg.is_empty() && arg.iter().all(|b| (33..=126).contains(b))
}

/// A line of the header.
enum Line<'a> {
    /// The line with its line feed.
    Complete(&'a [u8]),
    /// The source ends before the next line feed.
    End,
    /// The line is longer than the limit.
    TooLong,
}

/// Reads lines from a source in blocks, and keeps the bytes after the last
/// line that it gave.
struct LineReader<'a, R> {
    src: &'a mut R,
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
}

impl<'a, R: Read> LineReader<'a, R> {
    fn new(src: &'a mut R) -> LineReader<'a, R> {
        LineReader {
            src,
            buf: Vec::new(),
            pos: 0,
            eof: false,
        }
    }

    /// Removes the bytes of the lines that the reader gave.
    fn compact(&mut self) {
        self.buf.drain(..self.pos);
        self.pos = 0;
    }

    /// Reads one more block. Gives false at the end of the source.
    fn fill(&mut self) -> Result<bool, DecryptError> {
        if self.eof {
            return Ok(false);
        }
        let start = self.buf.len();
        self.buf.resize(start + READ_SIZE, 0);
        loop {
            match self.src.read(&mut self.buf[start..]) {
                Ok(n) => {
                    self.buf.truncate(start + n);
                    self.eof = n == 0;
                    return Ok(n != 0);
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => {
                    self.buf.truncate(start);
                    return Err(DecryptError::Read(error));
                }
            }
        }
    }

    /// Gives the next line with its line feed. A line of more than `limit`
    /// bytes gives [`Line::TooLong`].
    fn line(&mut self, limit: usize) -> Result<Line<'_>, DecryptError> {
        self.compact();
        let mut searched = 0;
        loop {
            let end = self.buf.len().min(limit);
            if let Some(i) = self.buf[searched..end].iter().position(|&b| b == b'\n') {
                self.pos = searched + i + 1;
                return Ok(Line::Complete(&self.buf[..self.pos]));
            }
            if end == limit {
                return Ok(Line::TooLong);
            }
            searched = end;
            if !self.fill()? {
                return Ok(Line::End);
            }
        }
    }

    /// Gives the next `n` bytes and does not consume them. Gives `None` if
    /// the source ends before them.
    fn peek(&mut self, n: usize) -> Result<Option<&[u8]>, DecryptError> {
        self.compact();
        while self.buf.len() < n {
            if !self.fill()? {
                return Ok(None);
            }
        }
        Ok(Some(&self.buf[..n]))
    }

    /// Gives the bytes after the last line.
    fn into_rest(mut self) -> Vec<u8> {
        self.compact();
        self.buf
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    /// A valid X25519 stanza line and body of the age vectors.
    const STANZA: &str = "-> X25519 TEiF0ypqr+bpvcqXNyCVJpL7OuwPdVwPL7KQEbFDOCc\n\
                          EmECAEcKN+n/Vs9SbWiV+Hu0r+E8R77DdWYyd83nw7U\n";

    /// A MAC line with a valid MAC encoding.
    const FOOTER: &str = "--- Vn+54jqiiUCE+WZcEVY3f1sqHjlu/z1LCQ/T7Xm7qI0\n";

    fn header(stanzas: &str) -> Vec<u8> {
        format!("age-encryption.org/v1\n{stanzas}{FOOTER}").into_bytes()
    }

    fn parse(bytes: &[u8]) -> Result<(Header, Vec<u8>), DecryptError> {
        Header::parse(&mut &bytes[..])
    }

    fn reason(bytes: &[u8]) -> HeaderError {
        match parse(bytes) {
            Err(DecryptError::Header(reason)) => reason,
            other => panic!("want a header error, got {other:?}"),
        }
    }

    fn marshal(header: &Header) -> Vec<u8> {
        let mut out = Vec::new();
        header.marshal_without_mac(|b| out.extend_from_slice(b));
        out
    }

    #[test]
    fn test_parse_valid_header_gives_stanza_mac_and_payload() {
        let mut file = header(STANZA);
        file.extend_from_slice(b"payload");
        let (header, rest) = parse(&file).expect("parse");
        assert_eq!(header.stanzas.len(), 1);
        let stanza = &header.stanzas[0];
        assert_eq!(stanza.tag, "X25519");
        assert_eq!(stanza.args, ["TEiF0ypqr+bpvcqXNyCVJpL7OuwPdVwPL7KQEbFDOCc"]);
        assert_eq!(stanza.body.len(), 32);
        assert_eq!(
            header.mac.as_slice(),
            decode(b"Vn+54jqiiUCE+WZcEVY3f1sqHjlu/z1LCQ/T7Xm7qI0").expect("mac")
        );
        assert_eq!(rest, b"payload");
    }

    #[test]
    fn test_marshal_without_mac_gives_the_header_bytes() {
        let stanzas = format!("{STANZA}-> other a b\n\n-> long\n{}\n\n", "A".repeat(64));
        let file = header(&stanzas);
        let (header, _) = parse(&file).expect("parse");
        assert_eq!(header.stanzas.len(), 3);
        assert_eq!(header.stanzas[2].body.len(), BYTES_PER_LINE);
        let end = file.len() - (FOOTER.len() - FOOTER_PREFIX.len());
        assert_eq!(marshal(&header), &file[..end]);
    }

    /// The header part of `testVectorRoundTrip` of Go: a parsed header
    /// encodes to the same bytes. The MAC check depends on this.
    #[test]
    fn test_go_written_headers_round_trip() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/age");
        for name in [
            "x25519-1",
            "x25519-3",
            "empty",
            "65536",
            "65537",
            "hybrid-1",
            "x25519-known",
        ] {
            let file = std::fs::read(dir.join(name).join("file.age")).expect("read");
            let (header, rest) = parse(&file).expect(name);
            let mut out = marshal(&header);
            out.push(b' ');
            out.extend_from_slice(encode(&header.mac).as_bytes());
            out.push(b'\n');
            out.extend_from_slice(&rest);
            assert!(file.starts_with(&out), "{name}: the encoding differs");
            assert!(out.len() > 100, "{name}");
            // The encoder of the writer gives the same header bytes.
            let encoded = header.encode();
            assert!(
                encoded == out[..out.len() - rest.len()],
                "{name}: the header encoding differs"
            );
        }
    }

    #[test]
    fn test_parse_wrong_version_line_is_refused() {
        let mut file = header(STANZA);
        file[20] = b'2';
        assert_eq!(reason(&file), HeaderError::Intro);
        let crlf = String::from_utf8(header(STANZA))
            .expect("ASCII")
            .replace('\n', "\r\n");
        assert_eq!(reason(crlf.as_bytes()), HeaderError::Intro);
        assert_eq!(
            reason(b"age-encryption.org/v1 and more\n"),
            HeaderError::Intro
        );
    }

    #[test]
    fn test_parse_no_line_feed_is_empty_file() {
        assert_eq!(reason(b""), HeaderError::Empty);
        assert_eq!(reason(b"age-encryption.org/v1"), HeaderError::Empty);
    }

    #[test]
    fn test_parse_non_canonical_body_is_refused() {
        // The last character has bits after the last byte that are not zero.
        let stanzas = "-> X25519 TEiF0ypqr+bpvcqXNyCVJpL7OuwPdVwPL7KQEbFDOCc\n\
                       EmECAEcKN+n/Vs9SbWiV+Hu0r+E8R77DdWYyd83nw7V\n";
        assert_eq!(reason(&header(stanzas)), HeaderError::BodyLine);
        // Padding is refused.
        assert_eq!(reason(&header("-> a\nAAA=\n")), HeaderError::BodyLine);
        // A carriage return is refused.
        assert_eq!(reason(&header("-> a\nAAA\r\n")), HeaderError::BodyLine);
    }

    #[test]
    fn test_parse_body_line_longer_than_64_columns_is_refused() {
        for columns in [65, 68, 200] {
            let stanzas = format!("-> a\n{}\n", "A".repeat(columns));
            assert_eq!(
                reason(&header(&stanzas)),
                HeaderError::LongLine,
                "{columns}"
            );
        }
    }

    #[test]
    fn test_parse_full_last_line_with_no_short_line_is_refused() {
        let full = "A".repeat(64);
        assert_eq!(
            reason(&header(&format!("-> a\n{full}\n"))),
            HeaderError::NoShortLine
        );
        assert_eq!(
            reason(&header(&format!("-> a\n{full}\n{STANZA}"))),
            HeaderError::NoShortLine
        );
    }

    #[test]
    fn test_parse_second_short_line_is_not_a_stanza() {
        assert_eq!(
            reason(&header("-> a\nAAAA\nAAAA\n")),
            HeaderError::StanzaOpening
        );
    }

    #[test]
    fn test_parse_empty_argument_is_refused() {
        assert_eq!(reason(&header("-> a  b\n\n")), HeaderError::Stanza);
        assert_eq!(reason(&header("-> a b \n\n")), HeaderError::Stanza);
        assert_eq!(reason(&header("->  a\n\n")), HeaderError::Stanza);
    }

    #[test]
    fn test_parse_byte_outside_the_range_is_refused() {
        for byte in [0x00, 0x09, 0x0d, 0x7f, 0x80, 0xff] {
            let mut stanzas = b"-> a".to_vec();
            stanzas.push(byte);
            stanzas.extend_from_slice(b"\n\n");
            let mut file = b"age-encryption.org/v1\n".to_vec();
            file.extend_from_slice(&stanzas);
            file.extend_from_slice(FOOTER.as_bytes());
            assert_eq!(reason(&file), HeaderError::Stanza, "{byte:#x}");
        }
        // The bytes 33 and 126 are the limits of the range.
        assert!(parse(&header("-> !~\n\n")).is_ok());
    }

    #[test]
    fn test_parse_stanza_with_no_type_is_refused() {
        assert_eq!(reason(&header("->\n\n")), HeaderError::Stanza);
        assert_eq!(reason(&header("->X25519\n\n")), HeaderError::Stanza);
        assert_eq!(reason(&header("- > a\n\n")), HeaderError::StanzaOpening);
    }

    #[test]
    fn test_parse_header_with_no_stanza_is_refused() {
        assert_eq!(reason(&header("")), HeaderError::NoStanza);
    }

    #[test]
    fn test_parse_malformed_closing_line_is_refused() {
        let cases = [
            "---\n",
            "--- \n",
            "---  Vn+54jqiiUCE+WZcEVY3f1sqHjlu/z1LCQ/T7Xm7qI0\n",
            "--- Vn+54jqiiUCE+WZcEVY3f1sqHjlu/z1LCQ/T7Xm7qI0 \n",
            "---Vn+54jqiiUCE+WZcEVY3f1sqHjlu/z1LCQ/T7Xm7qI0\n",
            "---- Vn+54jqiiUCE+WZcEVY3f1sqHjlu/z1LCQ/T7Xm7qI0\n",
            // 31 bytes, and a MAC that is not canonical.
            "--- Vn+54jqiiUCE+WZcEVY3f1sqHjlu/z1LCQ/T7Xm7qA\n",
            "--- Vn+54jqiiUCE+WZcEVY3f1sqHjlu/z1LCQ/T7Xm7qI1\n",
            "--- Vn+54jqiiUCE+WZcEVY3f1sqHjlu/z1LCQ/T7Xm7qI0A\n",
        ];
        for footer in cases {
            let file = format!("age-encryption.org/v1\n{STANZA}{footer}");
            assert_eq!(
                reason(file.as_bytes()),
                HeaderError::ClosingLine,
                "{footer}"
            );
        }
    }

    #[test]
    fn test_parse_truncated_header_is_refused() {
        let file = header(STANZA);
        for len in INTRO.len()..file.len() {
            assert_eq!(reason(&file[..len]), HeaderError::Truncated, "{len}");
        }
    }

    #[test]
    fn test_parse_long_header_keeps_the_payload_after_it() {
        // A body of 300 lines makes a header of many blocks.
        let body = format!("{}\n", "A".repeat(64)).repeat(300);
        let mut file = header(&format!("-> big\n{body}AA\n{STANZA}"));
        let payload: Vec<u8> = (0..10_000u32).map(|i| i.to_le_bytes()[0]).collect();
        let header_len = file.len();
        file.extend_from_slice(&payload);

        let mut src = &file[..];
        let (header, rest) = Header::parse(&mut src).expect("parse");
        assert_eq!(header.stanzas[0].body.len(), 300 * BYTES_PER_LINE + 1);
        let mut joined = rest;
        joined.extend_from_slice(src);
        assert_eq!(joined, payload);
        assert!(header_len > READ_SIZE);
    }

    /// A reader that gives one byte for each read, and an interrupt before
    /// each byte.
    struct Trickle<'a> {
        bytes: &'a [u8],
        interrupt: bool,
    }

    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.interrupt = !self.interrupt;
            if self.interrupt {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let Some((first, rest)) = self.bytes.split_first() else {
                return Ok(0);
            };
            buf[0] = *first;
            self.bytes = rest;
            Ok(1)
        }
    }

    #[test]
    fn test_parse_reader_of_one_byte_gives_the_same_header() {
        let mut file = header(STANZA);
        file.extend_from_slice(b"payload");
        let mut src = Trickle {
            bytes: &file,
            interrupt: false,
        };
        let (header, rest) = Header::parse(&mut src).expect("parse");
        assert_eq!(header.stanzas[0].tag, "X25519");
        let mut joined = rest;
        joined.extend_from_slice(src.bytes);
        assert_eq!(joined, b"payload");
    }

    struct Failing;

    impl Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("disk"))
        }
    }

    #[test]
    fn test_parse_read_error_is_given_back() {
        match Header::parse(&mut Failing) {
            Err(DecryptError::Read(error)) => assert_eq!(error.to_string(), "disk"),
            other => panic!("want a read error, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_stops_at_a_long_body_line() {
        // The parser reads no more than one block past a refused body line.
        let mut file = header("-> a\n");
        file.truncate(file.len() - FOOTER.len());
        file.extend(iter::repeat_n(b'A', 1 << 20));
        let mut src = &file[..];
        assert!(matches!(
            Header::parse(&mut src),
            Err(DecryptError::Header(HeaderError::LongLine))
        ));
        assert!(src.len() > (1 << 20) - 2 * READ_SIZE, "{}", src.len());
    }

    #[test]
    fn test_decode_is_strict() {
        assert_eq!(decode(b"AAAA"), Some(vec![0, 0, 0]));
        assert_eq!(decode(b""), Some(vec![]));
        assert_eq!(decode(b"AQ"), Some(vec![1]));
        for refused in [
            &b"AR"[..],
            b"AA==",
            b"A",
            b"AA\nAA",
            b"AA\rAA",
            b"AA AA",
            b"-_",
        ] {
            assert_eq!(decode(refused), None, "{refused:?}");
        }
    }

    #[test]
    fn test_error_text_holds_no_part_of_the_line() {
        let marker = "MARKERLINE";
        let cases = [
            format!("age-encryption.org/v1 {marker}\n"),
            header(&format!("{marker}\n\n"))
                .iter()
                .map(|&b| char::from(b))
                .collect(),
            header(&format!("-> a {marker}\x01\n\n"))
                .iter()
                .map(|&b| char::from(b))
                .collect(),
            header(&format!("-> a\n{marker}!\n"))
                .iter()
                .map(|&b| char::from(b))
                .collect(),
            format!("age-encryption.org/v1\n{STANZA}--- {marker}\n"),
        ];
        for file in cases {
            let error = parse(file.as_bytes()).expect_err("refused");
            for text in [error.to_string(), format!("{error:?}")] {
                assert!(!text.contains(marker), "{text}");
            }
        }
    }
}
