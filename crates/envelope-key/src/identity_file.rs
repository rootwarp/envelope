//! The bytes of one identity file, read with one bounded read, and the parser
//! of a file identity.
//!
//! The Go sources are `internal/key/identityfile.go` and `ParseIdentities` of
//! `filippo.io/age` v1.3.1.

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use envelope_age::{Secret, hybrid, x25519};
use envelope_filetxn::OsError;

use crate::error::Error;
use crate::identity::{Identity, Kind};
use crate::recipients::valid_plugin_name;

/// The largest identity file that [`IdentityFile::read`] reads: 16 MiB. This
/// is the read limit of `ParseIdentities` of the Go library. A smaller limit
/// would refuse a file that the Go library reads in full.
pub const IDENTITY_FILE_MAX_BYTES: u64 = 16 << 20;

/// The longest line that the Go line scanner gives, plus one: the default
/// `bufio.MaxScanTokenSize`. A line of this length or longer stops the scan.
const MAX_LINE: usize = 64 * 1024;

/// The human-readable part of an X25519 identity line. `ParseIdentities` of
/// the Go library gives a line to the X25519 parser if the line starts with
/// this part and the separator `1`. The source does not hold the full prefix
/// (scripts/check-rust-discipline.sh R2).
pub(crate) const X25519_HRP: &str = "AGE-SECRET-KEY-";

/// The first part of the header line of an identity bundle, as Go
/// `bundleHeaderPrefix`.
pub(crate) const BUNDLE_HEADER_PREFIX: &str = "# envelope-bundle:";

/// The prefix of a hybrid identity line, without the separator.
pub(crate) const HYBRID_HRP: &str = "AGE-SECRET-KEY-PQ-";

/// The prefix of a plugin identity line, as Go `PluginPrefix`.
pub(crate) const PLUGIN_PREFIX: &str = "AGE-PLUGIN-";

/// The kind of key that one line of an identity file names, from the prefix
/// of the line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LineKind {
    /// The line starts with the prefix of an X25519 identity.
    X25519,
    /// The line starts with `AGE-SECRET-KEY-PQ-`: a hybrid identity.
    Hybrid,
    /// The line starts with `AGE-PLUGIN-`: a plugin identity stub.
    Plugin,
    /// Each other line.
    Other,
}

/// The bytes of one identity file. The bytes are secret: they are cleared on
/// drop, and the `Debug` output shows only the path.
pub struct IdentityFile {
    path: PathBuf,
    data: Secret<Vec<u8>>,
}

impl fmt::Debug for IdentityFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityFile")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl IdentityFile {
    /// Opens `path`, reads its size, and only then reads it, with one buffer
    /// of that size.
    ///
    /// The open comes before the size check, so a missing path gives the Go
    /// text `open <path>: ...`. A file that is larger than
    /// [`IDENTITY_FILE_MAX_BYTES`] is refused before the first read. A file
    /// that grows after the size check is refused after the read, and the
    /// bytes are cleared.
    ///
    /// # Errors
    ///
    /// - The error of the open, the stat or a read, with the Go text.
    /// - [`Error::IdentityTooLarge`] for a file over the limit or a file that
    ///   grows.
    pub fn read(path: &Path) -> Result<IdentityFile, Error> {
        let mut file = File::open(path).map_err(|e| OsError::new("open", path, e))?;
        let size = file
            .metadata()
            .map_err(|e| OsError::new("stat", path, e))?
            .len();
        let data = read_bounded(&mut file, size).map_err(|e| match e {
            ReadError::TooLarge => Error::IdentityTooLarge,
            ReadError::Io(e) => Error::from(OsError::new("read", path, e)),
        })?;
        Ok(IdentityFile {
            path: path.to_path_buf(),
            data,
        })
    }

    /// The path of the file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The bytes of the file.
    pub(crate) fn data(&self) -> &[u8] {
        self.data.expose()
    }

    /// Tells if the bytes start with the header of an identity bundle. See
    /// [`is_bundle`].
    pub fn is_bundle(&self) -> bool {
        is_bundle(self.data.expose())
    }

    /// Parses the bytes as exactly one X25519 identity, as Go `Single` does.
    ///
    /// The rules are those of `ParseIdentities` of the Go library. A line
    /// ends at `\n`, and one `\r` before it is removed. An empty line and a
    /// line that starts with `#` are skipped. Each other line must be an
    /// identity. A line of 64 KiB or more stops the scan.
    ///
    /// # Errors
    ///
    /// - [`Error::NotSingleIdentity`] for a file with no identity line or with
    ///   more than one identity.
    /// - [`Error::NotX25519`] for one hybrid identity.
    /// - [`Error::InvalidIdentity`] for a line that is not an X25519 or a
    ///   hybrid identity, and for a long line after an identity line. The
    ///   error holds no part of the line.
    pub fn single(&self) -> Result<Identity, Error> {
        let mut found: Option<Identity> = None;
        let mut count = 0usize;
        for line in Lines::new(self.data.expose()) {
            let Some(line) = line else {
                // The scan stopped. Go counts the identity lines before the
                // long line: none gives NotSingleIdentity.
                return Err(if count == 0 {
                    Error::NotSingleIdentity
                } else {
                    Error::InvalidIdentity
                });
            };
            if line.is_empty() || line[0] == b'#' {
                continue;
            }
            let identity = parse_native_line(line)?;
            count += 1;
            if found.is_none() {
                found = Some(identity);
            }
        }
        match (found, count) {
            (Some(identity), 1) if identity.has_scalar() => Ok(identity),
            (Some(_), 1) => Err(Error::NotX25519),
            _ => Err(Error::NotSingleIdentity),
        }
    }
}

impl IdentityFile {
    /// Parses each native identity of the file, in file order, for an
    /// identity set. This is the native part of Go `parseIdentityData`.
    ///
    /// The rules are those of `ParseIdentities` of the Go library, after the
    /// Go pre-scan: the trailing `\r` bytes of a line are removed, an empty
    /// line and a line that starts with `#` are skipped, and each other line
    /// must be an identity. A file with only comments gives no identity and
    /// no error. Each identity records the path of the file.
    ///
    /// The function parses X25519 and hybrid lines. It refuses a bundle and
    /// a plugin line with [`Error::InvalidIdentity`], so that such a file
    /// never loads as a different set.
    ///
    /// # Errors
    ///
    /// - [`Error::LineTooLong`] for a line of 64 KiB or more, in each place
    ///   of the file, as the Go pre-scan gives it before the parse.
    /// - [`Error::InvalidIdentity`] for a line that is not an X25519 or a
    ///   hybrid identity. The error holds no part of the line.
    pub fn natives(&self) -> Result<Vec<Identity>, Error> {
        if Lines::new(self.data.expose()).any(|line| line.is_none()) {
            return Err(Error::LineTooLong);
        }
        if self.is_bundle() {
            return Err(Error::InvalidIdentity);
        }
        let mut identities = Vec::new();
        for line in Lines::new(self.data.expose()).flatten() {
            let line = trim_end_cr(line);
            if line.is_empty() || line[0] == b'#' {
                continue;
            }
            identities.push(parse_native_line(line)?.with_source(&self.path));
        }
        Ok(identities)
    }
}

impl IdentityFile {
    /// Gives each line that is not empty and not a comment, in file order,
    /// with each trailing `\r` removed. Go `IdentityFile.Lines`. `bind`
    /// copies these lines into a bundle. Each line is a secret, so it is
    /// cleared on drop.
    ///
    /// A line is bytes, as a Go string is. A line that is not UTF-8 is kept
    /// here, and the check of the bundle line refuses it later with
    /// [`Error::InvalidIdentity`], as in Go. Thus the errors of the steps
    /// between the two, for example a bad recipient string, come first.
    ///
    /// # Errors
    ///
    /// [`Error::LineTooLong`] for a line of 64 KiB or more, as the Go line
    /// scanner gives it.
    pub fn lines(&self) -> Result<Vec<Secret<Vec<u8>>>, Error> {
        let mut lines = Vec::new();
        for line in Lines::new(self.data.expose()) {
            let line = trim_end_cr(line.ok_or(Error::LineTooLong)?);
            if line.is_empty() || line[0] == b'#' {
                continue;
            }
            lines.push(Secret::new(line.to_vec()));
        }
        Ok(lines)
    }
}

/// The identities of one file, for an identity set, each group in file order.
pub(crate) struct FileIdentities {
    /// The native identities.
    pub(crate) natives: Vec<Identity>,
    /// The plugin identities.
    pub(crate) plugins: Vec<Identity>,
}

impl FileIdentities {
    /// Parses each identity line of `lines` with [`identity_of_line`] and
    /// puts it in its group. Each identity records `path`. An empty line and
    /// a line that starts with `#` are skipped, and the trailing `\r` bytes
    /// of a line are removed.
    pub(crate) fn parse<'a>(
        lines: impl IntoIterator<Item = &'a [u8]>,
        path: &Path,
    ) -> Result<FileIdentities, Error> {
        let mut out = FileIdentities {
            natives: Vec::new(),
            plugins: Vec::new(),
        };
        for line in lines {
            let line = trim_end_cr(line);
            if line.is_empty() || line[0] == b'#' {
                continue;
            }
            let identity = identity_of_line(line)?.with_source(path);
            match identity.kind() {
                Kind::Native => out.natives.push(identity),
                Kind::Plugin => out.plugins.push(identity),
            }
        }
        Ok(out)
    }
}

impl IdentityFile {
    /// Parses each identity of a file that is not a bundle, for an identity
    /// set. This is Go `parseIdentityData`: a line with the prefix
    /// `AGE-PLUGIN-` is a plugin identity, and each other line goes to the
    /// parser of `ParseIdentities` of age. No process starts.
    ///
    /// # Errors
    ///
    /// - [`Error::LineTooLong`] for a line of 64 KiB or more, in each place
    ///   of the file.
    /// - [`Error::InvalidIdentity`] for a line that is not a plugin, an
    ///   X25519 or a hybrid identity. The error holds no part of the line.
    pub(crate) fn file_identities(&self) -> Result<FileIdentities, Error> {
        if Lines::new(self.data.expose()).any(|line| line.is_none()) {
            return Err(Error::LineTooLong);
        }
        FileIdentities::parse(Lines::new(self.data.expose()).flatten(), &self.path)
    }
}

/// Parses one identity line that is not empty and not a comment: a plugin
/// identity for the prefix `AGE-PLUGIN-`, else a native identity. Each
/// failure is [`Error::InvalidIdentity`], with no part of the line.
pub(crate) fn identity_of_line(line: &[u8]) -> Result<Identity, Error> {
    if line.starts_with(PLUGIN_PREFIX.as_bytes()) {
        let line = std::str::from_utf8(line).map_err(|_| Error::InvalidIdentity)?;
        let name = plugin_name(line)?;
        return Ok(Identity::plugin(name, Secret::new(line.to_owned())));
    }
    parse_native_line(line)
}

/// Parses one native identity line, as `parseIdentity` of `filippo.io/age`
/// v1.3.1 does: a line that starts with the X25519 prefix and the separator
/// `1` is an X25519 identity, and a line that starts with
/// `AGE-SECRET-KEY-PQ-1` is a hybrid identity. Each other line, and each failure of a parser, is
/// [`Error::InvalidIdentity`], with no part of the line.
pub(crate) fn parse_native_line(line: &[u8]) -> Result<Identity, Error> {
    match line_kind(line) {
        LineKind::Hybrid => parse_hybrid_line(line).map(Identity::from_hybrid),
        _ => parse_line(line).map(Identity::from_x25519),
    }
}

/// Gives the plugin name of a plugin identity line, as Go
/// `plugin.ParseIdentity` does: the bech32 human-readable part is
/// `AGE-PLUGIN-<name>-`, and the name is valid. The name is in lower case.
/// The check reads the human-readable part only, and starts no process.
///
/// [`envelope_age::decode_hrp`] refuses a human-readable part of more than
/// 83 characters. Thus this check refuses a plugin name of more than 71
/// characters, which Go accepts. The refusal fails closed.
/// `known-differences.md` lists the difference.
///
/// # Errors
///
/// [`Error::InvalidIdentity`], with no part of the line.
pub(crate) fn plugin_name(line: &str) -> Result<String, Error> {
    let hrp = envelope_age::decode_hrp(line).map_err(|_| Error::InvalidIdentity)?;
    let name = hrp
        .strip_prefix(PLUGIN_PREFIX)
        .and_then(|rest| rest.strip_suffix('-'))
        .ok_or(Error::InvalidIdentity)?;
    if !valid_plugin_name(name) {
        return Err(Error::InvalidIdentity);
    }
    Ok(name.to_ascii_lowercase())
}

/// Tells if `data` starts with the header of an identity bundle, as Go
/// `IsBundle` does: the first line that is not blank starts with
/// `# envelope-bundle:` after its leading white space. A header of another
/// version also matches, so that the caller can refuse the version and not
/// read the file as a bare identity.
pub fn is_bundle(data: &[u8]) -> bool {
    for line in Lines::new(data) {
        let Some(line) = line else {
            return false;
        };
        let line = trim_start_space(line);
        if line.is_empty() {
            continue;
        }
        return line.starts_with(BUNDLE_HEADER_PREFIX.as_bytes());
    }
    false
}

/// Removes each `\r` at the end of `line`, as Go `strings.TrimRight(line,
/// "\r")` does.
pub(crate) fn trim_end_cr(mut line: &[u8]) -> &[u8] {
    while let Some(rest) = line.strip_suffix(b"\r") {
        line = rest;
    }
    line
}

/// Gives the kind of one line from its prefix.
pub(crate) fn line_kind(line: &[u8]) -> LineKind {
    if line.starts_with(HYBRID_HRP.as_bytes()) {
        LineKind::Hybrid
    } else if line.starts_with(PLUGIN_PREFIX.as_bytes()) {
        LineKind::Plugin
    } else if line
        .strip_prefix(X25519_HRP.as_bytes())
        .is_some_and(|rest| rest.starts_with(b"1"))
    {
        LineKind::X25519
    } else {
        LineKind::Other
    }
}

/// Removes the leading white space of `line`, as the left half of Go
/// `strings.TrimSpace` does. White space is the Unicode `White_Space`
/// property. A byte that is not UTF-8 stops the trim.
fn trim_start_space(line: &[u8]) -> &[u8] {
    let mut at = 0;
    for chunk in line.utf8_chunks() {
        for c in chunk.valid().chars() {
            if !c.is_whitespace() {
                return &line[at..];
            }
            at += c.len_utf8();
        }
        if !chunk.invalid().is_empty() {
            return &line[at..];
        }
    }
    &line[at..]
}

/// Parses one hybrid identity line into a box, so that a later move of the
/// identity does not copy the key. The line starts with
/// `AGE-SECRET-KEY-PQ-1`. Each failure is [`Error::InvalidIdentity`], because
/// the text of the parser of `envelope-age` is not an Envelope text.
pub(crate) fn parse_hybrid_line(line: &[u8]) -> Result<Box<hybrid::Identity>, Error> {
    let line = std::str::from_utf8(line).map_err(|_| Error::InvalidIdentity)?;
    if !line
        .strip_prefix(HYBRID_HRP)
        .is_some_and(|rest| rest.starts_with('1'))
    {
        return Err(Error::InvalidIdentity);
    }
    line.parse::<hybrid::Identity>()
        .map(Box::new)
        .map_err(|_| Error::InvalidIdentity)
}

/// Parses one X25519 identity line into a box, so that a later move of the
/// identity does not copy the scalar. Each failure is
/// [`Error::InvalidIdentity`], because the text of the parser of
/// `envelope-age` is not an Envelope text.
pub(crate) fn parse_line(line: &[u8]) -> Result<Box<x25519::Identity>, Error> {
    let line = std::str::from_utf8(line).map_err(|_| Error::InvalidIdentity)?;
    if !line
        .strip_prefix(X25519_HRP)
        .is_some_and(|rest| rest.starts_with('1'))
    {
        return Err(Error::InvalidIdentity);
    }
    line.parse::<x25519::Identity>()
        .map(Box::new)
        .map_err(|_| Error::InvalidIdentity)
}

/// The failure of [`read_bounded`].
#[derive(Debug)]
enum ReadError {
    TooLarge,
    Io(io::Error),
}

/// Reads `size` bytes from `reader` into one buffer of that size, and then
/// reads one more byte to find growth. A size over the limit returns before
/// the first read. A read that is interrupted is done again, as in Go.
fn read_bounded(reader: &mut impl Read, size: u64) -> Result<Secret<Vec<u8>>, ReadError> {
    if size > IDENTITY_FILE_MAX_BYTES {
        return Err(ReadError::TooLarge);
    }
    let len = usize::try_from(size).map_err(|_| ReadError::TooLarge)?;
    let mut buf = Secret::new(vec![0u8; len]);
    let mut got = 0;
    while got < buf.expose().len() {
        match reader.read(&mut buf.expose_mut()[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(ReadError::Io(e)),
        }
    }
    // The extra byte is not in the buffer, so it is cleared on drop here.
    let mut extra = Secret::new([0u8; 1]);
    loop {
        match reader.read(extra.expose_mut()) {
            Ok(0) => break,
            Ok(_) => return Err(ReadError::TooLarge),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(ReadError::Io(e)),
        }
    }
    buf.expose_mut().truncate(got);
    Ok(buf)
}

/// The lines of `bufio.Scanner` with `ScanLines` and the default buffer: each
/// item is a line without `\n` and without one `\r` before it. `None` is a
/// line of [`MAX_LINE`] bytes or more. The scan stops after it.
pub(crate) struct Lines<'a> {
    rest: Option<&'a [u8]>,
}

impl<'a> Lines<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Lines<'a> {
        Lines { rest: Some(data) }
    }
}

impl<'a> Iterator for Lines<'a> {
    type Item = Option<&'a [u8]>;

    fn next(&mut self) -> Option<Self::Item> {
        let rest = self.rest?;
        if rest.is_empty() {
            self.rest = None;
            return None;
        }
        let (line, next) = match rest.iter().position(|&b| b == b'\n') {
            Some(i) => (&rest[..i], Some(&rest[i + 1..])),
            None => (rest, None),
        };
        if line.len() >= MAX_LINE {
            self.rest = None;
            return Some(None);
        }
        self.rest = next;
        Some(Some(line.strip_suffix(b"\r").unwrap_or(line)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(data: &[u8]) -> Vec<Option<&[u8]>> {
        Lines::new(data).collect()
    }

    #[test]
    fn test_lines_are_the_go_scan_lines() {
        assert!(lines(b"").is_empty());
        assert_eq!(lines(b"\n"), [Some(&b""[..])]);
        assert_eq!(lines(b"a"), [Some(&b"a"[..])]);
        assert_eq!(lines(b"a\nb\n"), [Some(&b"a"[..]), Some(&b"b"[..])]);
        assert_eq!(lines(b"a\r\n\r\n"), [Some(&b"a"[..]), Some(&b""[..])]);
        // ScanLines drops one \r before the end of a line only.
        assert_eq!(lines(b"a\r\r\nb\r"), [Some(&b"a\r"[..]), Some(&b"b"[..])]);
        assert_eq!(lines(b"\r"), [Some(&b""[..])]);
    }

    #[test]
    fn test_lines_stop_at_the_go_token_limit() {
        let just_under = vec![b'x'; MAX_LINE - 1];
        let mut data = just_under.clone();
        data.push(b'\n');
        data.extend_from_slice(&just_under);
        assert_eq!(lines(&data), [Some(&just_under[..]), Some(&just_under[..])]);

        let mut long = vec![b'x'; MAX_LINE];
        assert_eq!(lines(&long), [None]);
        long.extend_from_slice(b"\nnext\n");
        assert_eq!(lines(&long), [None], "the scan stops at the long line");
        let mut after = b"a\n".to_vec();
        after.extend_from_slice(&long);
        assert_eq!(lines(&after), [Some(&b"a"[..]), None]);
    }

    /// A reader that fails the test on each read.
    struct NoRead;

    impl Read for NoRead {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("a read before the size check");
        }
    }

    // TestReadIdentityFileRefusesSparseBeforeRead: the size check comes
    // before the first read.
    #[test]
    fn test_read_bounded_refuses_a_large_size_before_a_read() {
        for size in [IDENTITY_FILE_MAX_BYTES + 1, 1 << 30, u64::MAX] {
            assert!(
                matches!(read_bounded(&mut NoRead, size), Err(ReadError::TooLarge)),
                "{size}"
            );
        }
    }

    /// A reader that gives its bytes in chunks, with an interrupt before
    /// each chunk.
    struct Chunks {
        data: Vec<u8>,
        at: usize,
        interrupt: bool,
        reads: usize,
    }

    impl Chunks {
        fn new(data: &[u8]) -> Chunks {
            Chunks {
                data: data.to_vec(),
                at: 0,
                interrupt: true,
                reads: 0,
            }
        }
    }

    impl Read for Chunks {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.reads += 1;
            self.interrupt = !self.interrupt;
            if !self.interrupt {
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            let n = buf.len().min(3).min(self.data.len() - self.at);
            buf[..n].copy_from_slice(&self.data[self.at..self.at + n]);
            self.at += n;
            Ok(n)
        }
    }

    #[test]
    fn test_read_bounded_reads_in_chunks_and_retries_an_interrupt() {
        let mut reader = Chunks::new(b"0123456789");
        let data = read_bounded(&mut reader, 10).expect("read");
        assert_eq!(data.expose().as_slice(), b"0123456789");
        assert_eq!(data.expose().capacity(), 10, "one buffer of the stat size");
    }

    #[test]
    fn test_read_bounded_gives_a_short_file() {
        let data = read_bounded(&mut Chunks::new(b"0123"), 10).expect("read");
        assert_eq!(data.expose().as_slice(), b"0123");
    }

    // TestReadIdentityFileOverReadReturnsEmptySlice: growth after the stat.
    #[test]
    fn test_read_bounded_refuses_growth() {
        let result = read_bounded(&mut Chunks::new(b"01234"), 4);
        assert!(matches!(result, Err(ReadError::TooLarge)), "{result:?}");
        let result = read_bounded(&mut Chunks::new(b"x"), 0);
        assert!(matches!(result, Err(ReadError::TooLarge)), "{result:?}");
    }

    /// A reader that fails with `errno` on the read number `at`.
    struct FailsAt {
        at: usize,
        errno: i32,
    }

    impl Read for FailsAt {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.at == 0 {
                return Err(io::Error::from_raw_os_error(self.errno));
            }
            self.at -= 1;
            buf[0] = b'x';
            Ok(1)
        }
    }

    #[test]
    fn test_read_bounded_gives_a_read_error() {
        for (at, size) in [(0, 4), (2, 4), (4, 4)] {
            let result = read_bounded(&mut FailsAt { at, errno: 5 }, size);
            assert!(
                matches!(&result, Err(ReadError::Io(e)) if e.raw_os_error() == Some(5)),
                "{at}: {result:?}"
            );
        }
    }

    fn file(data: &[u8]) -> IdentityFile {
        IdentityFile {
            path: PathBuf::from("id.txt"),
            data: Secret::new(data.to_vec()),
        }
    }

    /// A well-formed hybrid identity line: the HRP and 32 bytes of seed.
    fn hybrid_line(seed: u8) -> String {
        crate::recipients::tests::bech32(HYBRID_HRP, &[seed; 32])
    }

    /// The X25519 identity line of the key `a` of `fixtures/age/keys`. The
    /// prefix is made at run time (check-rust-discipline.sh R2).
    fn x25519_line() -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/age/keys/a.identity.bech32data");
        let data = std::fs::read_to_string(path).expect("read the bech32 data");
        format!("{X25519_HRP}1{}", data.trim_end())
    }

    /// The Go-written hybrid identity file of `fixtures/v2-hybrid`.
    fn go_hybrid_file() -> Vec<u8> {
        std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/v2-hybrid/pq.identity.txt"),
        )
        .expect("read the hybrid identity")
    }

    /// The error of `single` for `data`.
    fn single_error(data: &[u8]) -> Error {
        file(data).single().expect_err("not one X25519 identity")
    }

    // Go Single: age parses each line, a hybrid line too. One hybrid
    // identity is ErrNotX25519, two identities are ErrNotSingleIdentity, and
    // a line that age does not parse is ErrInvalidIdentity. No error holds a
    // part of a line.
    #[test]
    fn test_single_of_a_hybrid_identity_is_the_go_error() {
        let pq = hybrid_line(7);
        let x = x25519_line();
        assert!(matches!(single_error(&go_hybrid_file()), Error::NotX25519));
        for data in [
            format!("{pq}\n"),
            format!("# a comment\n\n{pq}"),
            format!("{pq}\r\n"),
        ] {
            let error = single_error(data.as_bytes());
            assert!(matches!(error, Error::NotX25519), "{error:?}");
            assert_eq!(error.to_string(), "identity is not an X25519 identity");
        }
        for data in [
            format!("{pq}\n{x}\n"),
            format!("{x}\n{pq}\n"),
            format!("{pq}\n{}\n", hybrid_line(8)),
        ] {
            let error = single_error(data.as_bytes());
            assert!(matches!(error, Error::NotSingleIdentity), "{error:?}");
        }
        let mut corrupt = pq.clone().into_bytes();
        let last = corrupt.len() - 1;
        corrupt[last] = if corrupt[last] == b'Q' { b'P' } else { b'Q' };
        let short = crate::recipients::tests::bech32(HYBRID_HRP, &[7; 31]);
        let long = crate::recipients::tests::bech32(HYBRID_HRP, &[7; 33]);
        for data in [
            corrupt,
            short.into_bytes(),
            long.into_bytes(),
            pq.to_ascii_lowercase().into_bytes(),
            format!("{pq}\r\r\n").into_bytes(),
            format!("{pq}\ngarbage\n").into_bytes(),
            format!("{pq}\nAGE-PLUGIN-X-1Q\n").into_bytes(),
        ] {
            let error = single_error(&data);
            assert!(matches!(error, Error::InvalidIdentity), "{error:?}");
        }
    }

    // Go isBundle: the first line that is not blank, after TrimSpace.
    #[test]
    fn test_is_bundle_reads_the_first_line_that_is_not_blank() {
        for data in [
            &b"# envelope-bundle: v1\n"[..],
            b"# envelope-bundle:",
            b"\n\r\n \t\n  # envelope-bundle: v2\nx\n",
            "\u{a0}\u{3000}# envelope-bundle: v1\n".as_bytes(),
        ] {
            assert!(file(data).is_bundle(), "{data:?}");
        }
        for data in [
            &b""[..],
            b"\n\n",
            b"# other\n# envelope-bundle: v1\n",
            b"#envelope-bundle: v1\n",
            b"\xff# envelope-bundle: v1\n",
            b"x# envelope-bundle: v1\n",
        ] {
            assert!(!file(data).is_bundle(), "{data:?}");
        }
        let mut long = vec![b' '; MAX_LINE];
        long.extend_from_slice(b"\n# envelope-bundle: v1\n");
        assert!(!file(&long).is_bundle(), "the scan stops at a long line");
    }

    #[test]
    fn test_line_kind_classifies_each_key_line() {
        // The X25519 prefix is made at run time (check-rust-discipline.sh R2).
        let x25519 = format!("{X25519_HRP}1Q");
        let x25519_other = format!("{X25519_HRP}X");
        for (line, want) in [
            ("AGE-SECRET-KEY-PQ-1Q", LineKind::Hybrid),
            ("AGE-PLUGIN-X-1Q", LineKind::Plugin),
            (x25519.as_str(), LineKind::X25519),
            (" garbage", LineKind::Other),
            (x25519_other.as_str(), LineKind::Other),
        ] {
            assert_eq!(line_kind(line.as_bytes()), want, "{line}");
        }
    }

    // Go IdentityFile.Lines: each line that is not empty and not a comment,
    // with each trailing \r removed, in file order.
    #[test]
    fn test_lines_give_each_key_line_in_file_order() {
        let data = b"# comment\n\nb\r\r\n\r\n#x\na\nc";
        let got: Vec<Vec<u8>> = file(data)
            .lines()
            .expect("lines")
            .iter()
            .map(|line| line.expose().to_vec())
            .collect();
        assert_eq!(got, [b"b".to_vec(), b"a".to_vec(), b"c".to_vec()]);
        assert!(file(b"# only\n\n").lines().expect("lines").is_empty());

        let mut long = b"a\n".to_vec();
        long.extend_from_slice(&vec![b'x'; MAX_LINE]);
        assert!(matches!(file(&long).lines(), Err(Error::LineTooLong)));
        // A line that is not UTF-8 is kept, as a Go string keeps it.
        let got = file(b"a\n\xffb\n").lines().expect("lines");
        assert_eq!(got.len(), 2);
        assert_eq!(got[1].expose().as_slice(), b"\xffb");
    }

    // Each line is a secret. The Debug output of the lines is the fixed
    // text of the secret type (I-17).
    #[test]
    fn test_debug_of_the_lines_shows_no_line() {
        let lines = file(b"MARKER-1\nMARKER-2\n").lines();
        let debug = format!("{lines:?}");
        assert_eq!(debug, "Ok([Secret([REDACTED]), Secret([REDACTED])])");
        assert!(!format!("{lines:#?}").contains("MARKER"));
    }

    #[test]
    fn test_identity_file_debug_shows_no_content() {
        let file = IdentityFile {
            path: PathBuf::from("id.txt"),
            data: Secret::new(b"MARKER".to_vec()),
        };
        let debug = format!("{file:?}");
        assert_eq!(debug, r#"IdentityFile { path: "id.txt", .. }"#);
        assert_eq!(file.path(), Path::new("id.txt"));
    }
}
