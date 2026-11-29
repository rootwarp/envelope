use std::io::{self, BufReader, Read, Write};

use super::*;
use crate::error::{ChannelError, MalformedStanza};
use crate::format::BYTES_PER_LINE;

fn stanza(tag: &str, args: &[&str], body: &[u8]) -> Stanza {
    Stanza {
        tag: tag.to_owned(),
        args: args.iter().map(|a| (*a).to_owned()).collect(),
        body: body.to_vec(),
    }
}

/// Gives the bytes of a body of `len` bytes: 0, 1, 2 and so on.
fn body(len: usize) -> Vec<u8> {
    (0..len).map(|i| i.to_le_bytes()[0]).collect()
}

fn write_all(stanzas: &[Stanza]) -> Vec<u8> {
    let mut writer = StanzaWriter::new(Vec::new());
    for s in stanzas {
        writer.write_stanza(s).expect("write");
    }
    writer.into_inner()
}

/// Reads stanzas until the end of the stream.
fn read_all<R: BufRead>(src: R) -> Result<Vec<Stanza>, ChannelError> {
    let mut reader = StanzaReader::new(src);
    let mut out = Vec::new();
    loop {
        match reader.read_stanza() {
            Ok(s) => out.push(s),
            Err(ChannelError::End) => return Ok(out),
            Err(error) => return Err(error),
        }
    }
}

fn reason(bytes: &[u8]) -> MalformedStanza {
    match StanzaReader::new(bytes).read_stanza() {
        Err(ChannelError::Malformed(reason)) => reason,
        other => panic!("want a malformed stanza, got {other:?}"),
    }
}

/// The stanza shapes of the protocol.
fn shapes() -> Vec<Stanza> {
    vec![
        stanza("done", &[], b""),
        stanza("add-recipient", &["age1envtest1qqqqqq"], b""),
        stanza("recipient-stanza", &["0", "envtest", "a", "b"], b"\x01"),
        stanza("wrap-file-key", &[], &body(16)),
        stanza("full", &[], &body(BYTES_PER_LINE)),
        stanza("one-less", &[], &body(BYTES_PER_LINE - 1)),
        stanza("one-more", &[], &body(BYTES_PER_LINE + 1)),
        stanza("two-lines", &["x"], &body(2 * BYTES_PER_LINE)),
        stanza("long", &[], &body(1000)),
        stanza("!~", &["!", "~"], b""),
    ]
}

#[test]
fn test_channel_reads_each_stanza_shape_that_it_writes() {
    let shapes = shapes();
    let bytes = write_all(&shapes);
    assert_eq!(read_all(&bytes[..]).expect("read"), shapes);
}

#[test]
fn test_channel_reads_each_body_length_that_it_writes() {
    let stanzas: Vec<Stanza> = (0..=200).map(|len| stanza("b", &[], &body(len))).collect();
    let bytes = write_all(&stanzas);
    assert_eq!(read_all(&bytes[..]).expect("read"), stanzas);
}

#[test]
fn test_channel_reads_a_long_command_line() {
    // The stanza line has no length limit, as in Go.
    let arg = "A".repeat(10_000);
    let stanzas = [stanza("add-identity", &[&arg], b"")];
    let bytes = write_all(&stanzas);
    assert_eq!(read_all(&bytes[..]).expect("read"), stanzas);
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
fn test_channel_reads_a_stream_of_one_byte_for_each_read() {
    let shapes = shapes();
    let bytes = write_all(&shapes);
    let src = BufReader::with_capacity(
        1,
        Trickle {
            bytes: &bytes,
            interrupt: false,
        },
    );
    assert_eq!(read_all(src).expect("read"), shapes);
}

#[test]
fn test_writer_gives_the_go_bytes() {
    let full = format!("{}\n", "A".repeat(64));
    let cases = [
        (stanza("done", &[], b""), "-> done\n\n".to_owned()),
        (
            stanza("add-recipient", &["age1x"], b""),
            "-> add-recipient age1x\n\n".to_owned(),
        ),
        (
            stanza("wrap-file-key", &[], &[0; 16]),
            "-> wrap-file-key\nAAAAAAAAAAAAAAAAAAAAAA\n".to_owned(),
        ),
        (stanza("a", &[], &[0; 48]), format!("-> a\n{full}\n")),
        (stanza("a", &[], &[0; 49]), format!("-> a\n{full}AA\n")),
        (
            stanza("a", &["b", "c"], &[0xff]),
            "-> a b c\n/w\n".to_owned(),
        ),
    ];
    for (s, want) in cases {
        let got = write_all(std::slice::from_ref(&s));
        assert_eq!(String::from_utf8(got.clone()).expect("ASCII"), want);
        // The header encoder gives the same bytes.
        let mut header = Vec::new();
        s.marshal(&mut |b| header.extend_from_slice(b));
        assert_eq!(got, header);
    }
}

#[test]
fn test_write_command_puts_the_command_in_the_type_position() {
    let mut writer = StanzaWriter::new(Vec::new());
    writer
        .write_command("recipient-stanza", &["0", "X25519", "share"], &[1, 2, 3])
        .expect("write");
    let bytes = writer.into_inner();
    assert_eq!(bytes, b"-> recipient-stanza 0 X25519 share\nAQID\n");
    let read = StanzaReader::new(&bytes[..]).read_stanza().expect("read");
    assert_eq!(
        read,
        stanza("recipient-stanza", &["0", "X25519", "share"], &[1, 2, 3])
    );
}

/// A destination that records the bytes at each flush.
#[derive(Default)]
struct Recorder {
    bytes: Vec<u8>,
    flushed: Vec<usize>,
    fail: bool,
}

impl Write for Recorder {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.fail {
            return Err(io::Error::other("pipe"));
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flushed.push(self.bytes.len());
        Ok(())
    }
}

#[test]
fn test_writer_flushes_each_stanza() {
    let mut writer = StanzaWriter::new(Recorder::default());
    writer.write_command("a", &[], b"").expect("write");
    writer.write_command("b", &["c"], &[0; 60]).expect("write");
    let recorder = writer.into_inner();
    let first = "-> a\n\n".len();
    assert_eq!(recorder.flushed, [first, recorder.bytes.len()]);
}

#[test]
fn test_writer_refuses_an_invalid_token_and_writes_nothing() {
    let cases: [(&str, &[&str]); 9] = [
        ("", &[]),
        ("a b", &[]),
        ("a\n", &[]),
        ("a", &[""]),
        ("a", &["b c"]),
        ("a", &["b", ""]),
        ("a", &["\x7f"]),
        ("a", &["\u{e9}"]),
        ("a", &["\x00"]),
    ];
    for (command, args) in cases {
        let mut writer = StanzaWriter::new(Recorder::default());
        let error = writer
            .write_command(command, args, b"body")
            .expect_err("refused");
        assert!(
            matches!(error, ChannelError::InvalidStanza),
            "{command:?} {args:?}: {error:?}"
        );
        let recorder = writer.into_inner();
        assert!(recorder.bytes.is_empty(), "{command:?} {args:?}");
        assert!(recorder.flushed.is_empty(), "{command:?} {args:?}");
    }
    let mut writer = StanzaWriter::new(Vec::new());
    let error = writer
        .write_stanza(&stanza("a", &["b c"], b""))
        .expect_err("refused");
    assert!(matches!(error, ChannelError::InvalidStanza), "{error:?}");
}

#[test]
fn test_writer_io_error_is_a_write_error() {
    let mut writer = StanzaWriter::new(Recorder {
        fail: true,
        ..Recorder::default()
    });
    match writer.write_command("done", &[], b"") {
        Err(ChannelError::Write(error)) => assert_eq!(error.to_string(), "pipe"),
        other => panic!("want a write error, got {other:?}"),
    }
}

#[test]
fn test_reader_refuses_a_bad_base64_line() {
    for bytes in [
        &b"-> a\n!!!!\n"[..],
        b"-> a\nAAA=\n",
        b"-> a\nAB\n",
        b"-> a\nAA\r\n",
        b"-> a\nAA AA\n",
        b"-> a\n-_\n",
    ] {
        assert_eq!(reason(bytes), MalformedStanza::BodyLine, "{bytes:?}");
    }
}

#[test]
fn test_reader_refuses_an_argument_with_a_space() {
    for bytes in [
        &b"-> a  b\n\n"[..],
        b"-> a b \n\n",
        b"->  a\n\n",
        b"->\n\n",
        b"->a\n\n",
        b"-> a\x01\n\n",
        b"-> a\xc3\xa9\n\n",
        b"-> a\tb\n\n",
    ] {
        assert_eq!(reason(bytes), MalformedStanza::Line, "{bytes:?}");
    }
}

#[test]
fn test_reader_refuses_an_over_long_body_line() {
    for columns in [65, 68, 200, 100_000] {
        let bytes = format!("-> a\n{}\n", "A".repeat(columns));
        assert_eq!(
            reason(bytes.as_bytes()),
            MalformedStanza::LongLine,
            "{columns}"
        );
    }
    // 64 columns is a full line, not a long line.
    let bytes = format!("-> a\n{}\n\n", "A".repeat(64));
    assert!(StanzaReader::new(bytes.as_bytes()).read_stanza().is_ok());
}

#[test]
fn test_reader_refuses_eof_inside_a_stanza() {
    let full = format!("-> a\n{}\n", "A".repeat(64));
    for bytes in [
        &b"-> a"[..],
        b"-> a\n",
        b"-> a\nAA",
        full.as_bytes(),
        &full.as_bytes()[..full.len() - 1],
    ] {
        assert_eq!(reason(bytes), MalformedStanza::Truncated, "{bytes:?}");
    }
}

#[test]
fn test_reader_refuses_a_body_with_no_short_line() {
    let bytes = format!("-> a\n{}\n-> b\n\n", "A".repeat(64));
    assert_eq!(reason(bytes.as_bytes()), MalformedStanza::NoShortLine);
}

#[test]
fn test_reader_refuses_a_line_that_is_not_a_stanza() {
    // The channel has no MAC line.
    for bytes in [&b"--- AAAA\n"[..], b"---\n", b"x\n", b"\n", b" -> a\n\n"] {
        assert_eq!(reason(bytes), MalformedStanza::Opening, "{bytes:?}");
    }
}

#[test]
fn test_reader_end_before_a_stanza_is_end() {
    assert!(matches!(
        StanzaReader::new(&b""[..]).read_stanza(),
        Err(ChannelError::End)
    ));
    let mut reader = StanzaReader::new(&b"-> done\n\n"[..]);
    reader.read_stanza().expect("read");
    assert!(matches!(reader.read_stanza(), Err(ChannelError::End)));
}

#[test]
fn test_reader_after_an_error_is_broken() {
    for bytes in [&b"x\n-> done\n\n"[..], b"-> a\n!\n-> done\n\n", b""] {
        let mut reader = StanzaReader::new(bytes);
        assert!(reader.read_stanza().is_err(), "{bytes:?}");
        assert!(
            matches!(reader.read_stanza(), Err(ChannelError::Broken)),
            "{bytes:?}"
        );
    }
}

#[test]
fn test_reader_reads_no_byte_after_the_stanza() {
    // The protocol is an exchange: the next bytes are the answer to a
    // stanza that the client did not write yet.
    let bytes = b"-> msg\naGk\n-> done\n\nrest";
    let mut reader = StanzaReader::new(&bytes[..]);
    assert_eq!(
        reader.read_stanza().expect("read"),
        stanza("msg", &[], b"hi")
    );
    assert_eq!(*reader.get_ref(), b"-> done\n\nrest");
    assert_eq!(
        reader.read_stanza().expect("read"),
        stanza("done", &[], b"")
    );
    assert_eq!(reader.into_inner(), b"rest");
}

/// A source that fails on each read.
struct Failing;

impl Read for Failing {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("pipe"))
    }
}

#[test]
fn test_reader_io_error_is_a_read_error() {
    let mut reader = StanzaReader::new(BufReader::new(Failing));
    match reader.read_stanza() {
        Err(ChannelError::Read(error)) => assert_eq!(error.to_string(), "pipe"),
        other => panic!("want a read error, got {other:?}"),
    }
    assert!(matches!(reader.read_stanza(), Err(ChannelError::Broken)));
    // An error inside a stanza is a read error too.
    let src = BufReader::with_capacity(1, (&b"-> a\n"[..]).chain(Failing));
    let mut reader = StanzaReader::new(src);
    assert!(matches!(reader.read_stanza(), Err(ChannelError::Read(_))));
}

#[test]
fn test_channel_errors_hold_no_input_bytes() {
    let marker = "MARKERLINE";
    let inputs = [
        format!("{marker}\n"),
        format!("-> a {marker}\x01\n\n"),
        format!("-> a  {marker}\n\n"),
        format!("-> a\n{marker}!\n"),
        format!("-> a\n{}\n", marker.repeat(10)),
        format!("-> add-identity {marker}"),
        format!("-> a\n{}\n-> {marker}\n\n", "A".repeat(64)),
    ];
    for input in inputs {
        let mut reader = StanzaReader::new(input.as_bytes());
        for _ in 0..2 {
            let error = reader.read_stanza().expect_err("refused");
            for text in [error.to_string(), format!("{error:?}")] {
                assert!(!text.contains(marker), "{text}");
            }
        }
    }
    let mut writer = StanzaWriter::new(Vec::new());
    let error = writer
        .write_command("add-identity", &[&format!("{marker} x")], b"")
        .expect_err("refused");
    for text in [error.to_string(), format!("{error:?}")] {
        assert!(!text.contains(marker), "{text}");
    }
}

#[test]
fn test_stanza_debug_shows_no_body_byte_and_no_argument() {
    // The body of `file-key 0` is the file key, and the argument of
    // `add-identity` is an identity string (I-17).
    let key: Vec<u8> = (0xd0..=0xdf).collect();
    let encoded = format::encode(&key);
    let identity = "AGE-PLUGIN-ENVTEST-1QYPQXSECRETMARKER";
    let mut writer = StanzaWriter::new(Vec::new());
    writer
        .write_command("file-key", &["0"], &key)
        .expect("write");
    writer
        .write_command("add-identity", &[identity], b"")
        .expect("write");
    let bytes = writer.into_inner();
    let mut reader = StanzaReader::new(&bytes[..]);
    let file_key = reader.read_stanza().expect("read");
    let add = reader.read_stanza().expect("read");
    assert_eq!(file_key.body, key);
    let text = format!("{file_key:?}");
    assert_eq!(
        text,
        r#"Stanza { tag: "file-key", args_len: 1, body_len: 16, .. }"#
    );
    assert!(!text.contains(&encoded), "{text}");
    for byte in &key {
        assert!(!text.contains(&byte.to_string()), "{text}");
        assert!(!text.contains(&format!("{byte:02x}")), "{text}");
    }
    let text = format!("{add:?} {add:#?}");
    assert!(!text.contains("SECRETMARKER"), "{text}");
}

/// Asserts that each byte of the line buffer of `reader` is zero.
#[track_caller]
fn assert_line_buffer_clear<R: BufRead>(reader: &StanzaReader<R>) {
    let buffer = reader.line_buffer();
    assert!(
        buffer.iter().all(|&b| b == 0),
        "the line buffer holds {} bytes that are not zero",
        buffer.iter().filter(|&&b| b != 0).count()
    );
}

// The line buffer holds no byte of a stanza after the read: not the
// identity of `add-identity`, and not the body lines. The first line is
// longer than the next lines, so a wipe that only resets the length leaves
// its end in the buffer.
#[test]
fn test_line_buffer_is_clear_after_each_stanza() {
    let identity = format!("AGE-PLUGIN-ENVTEST-1{}", "Q".repeat(200));
    let bytes = write_all(&[
        stanza("add-identity", &[&identity], b""),
        stanza("file-key", &["0"], &body(16)),
        stanza("two-lines", &[], &body(2 * BYTES_PER_LINE)),
    ]);
    let mut reader = StanzaReader::new(&bytes[..]);
    for _ in 0..3 {
        reader.read_stanza().expect("read");
        assert_line_buffer_clear(&reader);
    }
    assert!(matches!(reader.read_stanza(), Err(ChannelError::End)));
    assert_line_buffer_clear(&reader);
}

// A line of more than 512 bytes makes the buffer grow. The new buffer is
// clear after the stanza, and a later short line still reads.
#[test]
fn test_line_buffer_grows_for_a_long_line_and_stays_clear() {
    let long = "A".repeat(3 * LINE_CAPACITY);
    let bytes = write_all(&[
        stanza("add-identity", &[&long], b""),
        stanza("done", &[], b""),
    ]);
    let mut reader = StanzaReader::new(&bytes[..]);
    let first = reader.read_stanza().expect("read");
    assert_eq!(first.args, [long.as_str()]);
    assert!(reader.line_buffer().len() > LINE_CAPACITY, "no growth");
    assert_line_buffer_clear(&reader);
    assert_eq!(reader.read_stanza().expect("read").tag, "done");
    assert_line_buffer_clear(&reader);
}

// A failed read clears the line buffer too.
#[test]
fn test_line_buffer_is_clear_after_a_failed_read() {
    let secret = "AGE-PLUGIN-ENVTEST-1SECRETMARKER";
    let bytes = format!("-> add-identity {secret}\n!!!!\n");
    let mut reader = StanzaReader::new(bytes.as_bytes());
    assert!(reader.read_stanza().is_err());
    assert_line_buffer_clear(&reader);
}

// The wipe clears the used part only. The first length of the buffer is
// the line capacity, and the wipe of a short line does not change it.
#[test]
fn test_line_buffer_wipe_clears_the_used_part_only() {
    let mut line = LineBuffer::new();
    line.push(b"-> add-identity AGE-PLUGIN-X\n");
    assert_eq!(line.as_slice(), b"-> add-identity AGE-PLUGIN-X\n");
    line.wipe();
    assert_eq!(line.used, 0);
    assert!(line.bytes.expose().iter().all(|&b| b == 0));
    assert_eq!(line.bytes.expose().len(), LINE_CAPACITY);
    line.push(&[b'x'; LINE_CAPACITY + 1]);
    assert_eq!(line.as_slice().len(), LINE_CAPACITY + 1);
    assert!(line.bytes.expose().len() >= 2 * LINE_CAPACITY);
}

// The drop of a stanza clears its arguments and its body: the zeroize of
// the stanza is the drop.
#[test]
fn test_stanza_zeroize_clears_the_arguments_and_the_body() {
    fn clears_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    let mut s = stanza("file-key", &["0", "secret"], &body(16));
    s.zeroize();
    assert_eq!(s.tag, "file-key", "the type is not a secret");
    assert!(s.args.is_empty());
    assert!(s.body.is_empty());
    clears_on_drop::<Stanza>();
}

// The body of a stanza grows through regrow, which clears the old block:
// a body of three full lines makes the buffer of one line grow two times.
// A long stanza line makes the line buffer grow through regrow too.
#[test]
fn test_body_and_line_buffer_grow_through_regrow() {
    use crate::secret::regrows;
    let bytes = write_all(&[stanza("file-key", &["0"], &body(3 * BYTES_PER_LINE))]);
    let before = regrows();
    let read = StanzaReader::new(&bytes[..]).read_stanza().expect("read");
    assert_eq!(read.body, body(3 * BYTES_PER_LINE));
    assert_eq!(
        regrows() - before,
        2,
        "the body did not grow through regrow"
    );

    let long = "A".repeat(2 * LINE_CAPACITY);
    let bytes = write_all(&[stanza("add-identity", &[&long], b"")]);
    let before = regrows();
    StanzaReader::new(&bytes[..]).read_stanza().expect("read");
    assert_eq!(
        regrows() - before,
        1,
        "the line buffer did not grow through regrow"
    );
}

/// Asserts that each byte of the read buffer of `reader` is zero, and that
/// the buffer has its full length, so the check covers each byte.
#[track_caller]
fn assert_read_buffer_clear<R: Read>(reader: &SecretBufReader<R>) {
    let buffer = reader.buffer();
    assert_eq!(buffer.len(), READ_CAPACITY, "the buffer lost its length");
    assert!(
        buffer.iter().all(|&b| b == 0),
        "the read buffer holds {} bytes that are not zero",
        buffer.iter().filter(|&&b| b != 0).count()
    );
}

// The read buffer holds no byte of a `file-key` stanza after the read:
// not the stanza line and not the base64 of the file key.
#[test]
fn test_read_buffer_is_clear_after_a_file_key_stanza() {
    let key = body(16);
    let bytes = write_all(&[stanza("file-key", &["0"], &key)]);
    let mut reader = StanzaReader::new(SecretBufReader::new(&bytes[..]));
    let read = reader.read_stanza().expect("read");
    assert_eq!(read.body, key);
    assert_read_buffer_clear(reader.get_ref());
    assert!(matches!(reader.read_stanza(), Err(ChannelError::End)));
    assert_read_buffer_clear(reader.get_ref());
}

// A failed read clears the read buffer too: a body line that is not
// base64, and a stream that ends inside the body of a file key.
#[test]
fn test_read_buffer_is_clear_after_a_failed_read() {
    let inputs = [
        "-> add-identity AGE-PLUGIN-ENVTEST-1SECRETMARKER\n!!!!\n".to_owned(),
        format!("-> file-key 0\n{}", format::encode(&body(16))),
    ];
    for input in inputs {
        let mut reader = StanzaReader::new(SecretBufReader::new(input.as_bytes()));
        assert!(reader.read_stanza().is_err(), "{input}");
        assert_read_buffer_clear(reader.get_ref());
    }
}

// The reader clears each byte that the caller consumes, and keeps the
// bytes that the caller did not consume yet. A stanza in many reads of
// the source gives the same bytes, and the buffer is clear after it.
#[test]
fn test_read_buffer_clears_each_consumed_byte() {
    let mut reader = SecretBufReader::new(&b"-> done\n\nrest"[..]);
    assert_eq!(reader.fill_buf().expect("fill"), b"-> done\n\nrest");
    reader.consume(9);
    assert!(reader.buffer()[..9].iter().all(|&b| b == 0));
    assert_eq!(reader.fill_buf().expect("fill"), b"rest");
    // A consume of more bytes than the buffer holds stops at the end.
    reader.consume(100);
    assert_read_buffer_clear(&reader);
    assert_eq!(reader.fill_buf().expect("fill"), b"");

    let shapes = shapes();
    let bytes = write_all(&shapes);
    let src = SecretBufReader::new(Trickle {
        bytes: &bytes,
        interrupt: false,
    });
    assert_eq!(read_all(src).expect("read"), shapes);
}

// The Read of the reader gives the bytes of the source, and clears them
// from the buffer.
#[test]
fn test_read_buffer_read_gives_the_bytes_and_clears_them() {
    let source: Vec<u8> = body(READ_CAPACITY + 100);
    let mut reader = SecretBufReader::new(&source[..]);
    let mut out = Vec::new();
    reader.read_to_end(&mut out).expect("read");
    assert_eq!(out, source);
    assert_read_buffer_clear(&reader);
    let mut reader = SecretBufReader::new(Failing);
    assert_eq!(
        reader.read(&mut [0; 4]).expect_err("pipe").to_string(),
        "pipe"
    );
    assert_read_buffer_clear(&reader);
}

// A body line that fails after an `add-identity` line drops the identity
// through the stanza, and the drop clears it. Each failure of the body
// does it: a line that is not base64, the end of the stream, a long line
// and a full line with no short line after it.
#[test]
fn test_failed_body_after_add_identity_clears_the_identity() {
    use crate::format::wiped_arg_bytes;
    let identity = "AGE-PLUGIN-ENVTEST-1SECRETMARKER";
    let full = "A".repeat(64);
    let cases = [
        ("!!!!\n".to_owned(), MalformedStanza::BodyLine),
        (String::new(), MalformedStanza::Truncated),
        (format!("{full}A\n"), MalformedStanza::LongLine),
        (format!("{full}\n-> done\n\n"), MalformedStanza::NoShortLine),
    ];
    for (tail, want) in cases {
        let input = format!("-> add-identity {identity}\n{tail}");
        let before = wiped_arg_bytes();
        assert_eq!(reason(input.as_bytes()), want, "{tail:?}");
        assert_eq!(
            wiped_arg_bytes() - before,
            identity.len(),
            "the identity was not cleared: {tail:?}"
        );
    }
}
