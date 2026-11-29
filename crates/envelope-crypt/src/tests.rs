//! The ported cases of `crypt_test.go`, the decrypt half, and the sentinel
//! mapping of each class of `envelope-age`. The module `encrypt` has the
//! encrypt half.
//!
//! The ciphertexts of the decrypt half are the Go-written files of
//! `fixtures/age` and `fixtures/malformed`. The identities are in split
//! form. The tests assemble each identity line at run time, so that no
//! tracked file holds one.

use std::cell::Cell;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use envelope_age::{
    DecryptError, FileKey, HeaderError, InvalidStanza, PayloadError, PluginClass, PluginError,
    Stanza, UnwrapError, x25519,
};
use sha2::{Digest, Sha256};

use super::*;

mod encrypt;

/// The human-readable part of an identity line. The tests add the separator
/// at run time.
const IDENTITY_HRP: &str = "AGE-SECRET-KEY-";

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn read_text(path: &Path) -> String {
    String::from_utf8(read(path)).expect("UTF-8 text")
}

/// Parses the identity of a `<prefix>identity.bech32data` file.
fn identity_at(path: &Path) -> x25519::Identity {
    format!("{IDENTITY_HRP}1{}", read_text(path).trim_end())
        .parse()
        .expect("the identity parses")
}

/// The key `name` of `fixtures/age/keys`.
fn key(name: &str) -> x25519::Identity {
    identity_at(&fixtures().join(format!("age/keys/{name}.identity.bech32data")))
}

/// The identity of `fixtures/v1-shardset`. No file of `fixtures/age` is
/// encrypted to it.
fn stranger() -> x25519::Identity {
    identity_at(&fixtures().join("v1-shardset/identity.bech32data"))
}

/// The file of the directory `name` of `fixtures/age`.
fn age_file(name: &str) -> Vec<u8> {
    read(&fixtures().join(format!("age/{name}/file.age")))
}

/// The digest and the length of the plaintext of `fixtures/age/<name>`.
fn want_plaintext(name: &str) -> (String, usize) {
    let text = read_text(&fixtures().join(format!("age/{name}/plaintext.sha256")));
    let mut parts = text.split_whitespace();
    let digest = parts.next().expect("digest").to_owned();
    let len = parts.next().expect("length").parse().expect("number");
    (digest, len)
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Compares a plaintext with the fixture, and never puts the bytes in the
/// log.
fn assert_plaintext(got: &[u8], name: &str) {
    let (digest, len) = want_plaintext(name);
    assert_eq!(got.len(), len, "{name}: length");
    assert_eq!(sha256_hex(got), digest, "{name}: digest");
}

/// An identity that counts its calls and gives a fixed answer.
struct Counting {
    answer: Result<[u8; 16], UnwrapError>,
    calls: Cell<usize>,
}

impl Counting {
    fn new(answer: Result<[u8; 16], UnwrapError>) -> Counting {
        Counting {
            answer,
            calls: Cell::new(0),
        }
    }
}

impl Identity for Counting {
    fn unwrap(&self, _: &[Stanza]) -> Result<FileKey, UnwrapError> {
        self.calls.set(self.calls.get() + 1);
        self.answer.clone().map(|bytes| FileKey::new(&bytes))
    }
}

const FIXTURES: [&str; 5] = ["empty", "x25519-1", "x25519-3", "65536", "65537"];

// TestDecryptRoundTrip, with the Go-written files: 0 B, 1000 B, 65536 B and
// 65537 B.
#[test]
fn test_decrypt_gives_the_plaintext_of_each_go_file() {
    for name in FIXTURES {
        let mut out = Vec::new();
        let n = decrypt(&mut out, age_file(name).as_slice(), &key("a")).expect(name);
        assert_eq!(n, out.len() as u64, "{name}: count");
        assert_plaintext(&out, name);

        let plain = decrypt_bytes(&age_file(name), &key("a")).expect(name);
        assert_plaintext(plain.expose(), name);

        let file = age_file(name);
        let mut reader = open(file.as_slice(), &key("a")).expect(name);
        let mut out = Vec::new();
        copy(&mut reader, &mut out).expect(name);
        assert_plaintext(&out, name);
    }
}

// TestEncryptTwoRecipientsEitherDecrypts, the decrypt half.
#[test]
fn test_each_recipient_of_three_decrypts_and_a_stranger_does_not() {
    for name in ["a", "b", "c"] {
        let plain = decrypt_bytes(&age_file("x25519-3"), &key(name)).expect(name);
        assert_plaintext(plain.expose(), "x25519-3");
    }
    let mut out = Vec::new();
    let error =
        decrypt(&mut out, age_file("x25519-3").as_slice(), &stranger()).expect_err("a stranger");
    assert!(matches!(error, Error::WrongIdentity), "{error:?}");
    assert!(out.is_empty(), "dst got {} bytes", out.len());
}

// TestDecryptWrongIdentity.
#[test]
fn test_decrypt_wrong_identity_is_the_sentinel() {
    let mut out = Vec::new();
    let error =
        decrypt(&mut out, age_file("x25519-1").as_slice(), &key("b")).expect_err("wrong identity");
    assert!(matches!(error, Error::WrongIdentity), "{error:?}");
    assert_eq!(error.to_string(), "no identity matched the file");
    assert!(out.is_empty());

    let error = decrypt_bytes(&age_file("x25519-1"), &key("b")).expect_err("wrong identity");
    assert!(matches!(error, Error::WrongIdentity), "{error:?}");
}

// TestDecryptBytesRejectsOversize, and the cap before the parser: a blob over
// the cap never reaches the header parser or the identity.
#[test]
fn test_decrypt_bytes_refuses_a_blob_over_the_cap_before_the_parser() {
    let identity = Counting::new(Err(UnwrapError::NoMatch));
    let error = decrypt_bytes(&vec![0u8; MAX_BYTES + 1], &identity).expect_err("too large");
    assert!(matches!(error, Error::BlobTooLarge), "{error:?}");
    assert_eq!(error.to_string(), "age blob exceeds size limit");

    // A valid file with padding after it: the header is valid, so a parser
    // that runs before the cap calls the identity.
    let mut blob = age_file("x25519-1");
    blob.resize(MAX_BYTES + 1, 0);
    let error = decrypt_bytes(&blob, &identity).expect_err("too large");
    assert!(matches!(error, Error::BlobTooLarge), "{error:?}");
    assert_eq!(
        identity.calls.get(),
        0,
        "the identity saw a blob over the cap"
    );

    // A hostile header: one stanza line of the full size.
    let mut hostile = b"age-encryption.org/v1\n-> X25519 ".to_vec();
    hostile.resize(MAX_BYTES + 1, b'A');
    let error = decrypt_bytes(&hostile, &identity).expect_err("too large");
    assert!(matches!(error, Error::BlobTooLarge), "{error:?}");
}

#[test]
fn test_decrypt_bytes_parses_a_blob_at_the_cap() {
    let mut blob = age_file("x25519-1");
    blob.resize(MAX_BYTES, 0);
    let identity = Counting::new(Err(UnwrapError::NoMatch));
    let error = decrypt_bytes(&blob, &identity).expect_err("no match");
    assert!(matches!(error, Error::WrongIdentity), "{error:?}");
    assert_eq!(identity.calls.get(), 1);
    // With the real identity, the bytes after the file make the last chunk
    // fail: a payload error.
    let error = decrypt_bytes(&blob, &key("a")).expect_err("payload error");
    let Error::Io(error) = error else {
        panic!("{error:?}");
    };
    assert!(PayloadError::of(&error).is_some(), "{error:?}");
}

/// A reader of `len` zero bytes that counts the bytes it gives.
struct Zeros {
    left: usize,
    given: usize,
}

impl Read for Zeros {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(self.left);
        buf[..n].fill(0);
        self.left -= n;
        self.given += n;
        Ok(n)
    }
}

// The output cap, which envelope_manifest::open relies on.
#[test]
fn test_read_capped_gives_at_most_the_cap() {
    let mut at = Zeros {
        left: MAX_BYTES,
        given: 0,
    };
    let plain = read_capped(&mut at, 0).expect("at the cap");
    assert_eq!(plain.expose().len(), MAX_BYTES);

    let mut over = Zeros {
        left: MAX_BYTES + 1,
        given: 0,
    };
    let result = read_capped(&mut over, 0);
    assert!(matches!(result, Err(Error::BlobTooLarge)), "{result:?}");

    // A finite source much longer than the cap: the read stops one byte
    // after the cap.
    let mut long = Zeros {
        left: MAX_BYTES + 64 * 1024,
        given: 0,
    };
    let result = read_capped(&mut long, 16);
    assert!(matches!(result, Err(Error::BlobTooLarge)), "{result:?}");
    assert_eq!(long.given, MAX_BYTES + 1, "the read stops after the cap");
}

/// A source that fails each read.
struct Fails(fn() -> io::Error);

impl Read for Fails {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err((self.0)())
    }
}

// TestDecryptCanceledReaderIsNotMalformed.
#[test]
fn test_decrypt_canceled_reader_is_not_malformed() {
    let mut out = Vec::new();
    let error = decrypt(&mut out, Fails(|| Canceled.into_io()), &key("a")).expect_err("canceled");
    assert!(matches!(error, Error::Canceled), "{error:?}");
    assert_eq!(error.to_string(), "context canceled");

    // Each other error of the source in the header is a malformed file, as
    // in Go.
    let error = decrypt(&mut out, Fails(|| io::Error::other("disk")), &key("a")).expect_err("disk");
    assert!(matches!(error, Error::MalformedAge), "{error:?}");
}

/// A source that gives `data` and then fails each read with a cancel.
struct CancelAfter<'a> {
    data: &'a [u8],
}

impl Read for CancelAfter<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.data.is_empty() {
            return Err(Canceled.into_io());
        }
        let n = buf.len().min(self.data.len());
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }
}

#[test]
fn test_cancel_in_the_payload_goes_to_the_caller_unchanged() {
    let file = age_file("65537");
    // The header, the nonce and the first chunk, and then a cancel.
    let cut = file.len() - (1 + 16);
    let mut out = Vec::new();
    let error =
        decrypt(&mut out, CancelAfter { data: &file[..cut] }, &key("a")).expect_err("canceled");
    let Error::Io(error) = error else {
        panic!("{error:?}");
    };
    assert!(Canceled::is(&error), "{error:?}");
    assert_eq!(out.len(), 65536, "the first chunk is authentic");
}

// TestDecryptMalformedDoesNotQuoteInput.
#[test]
fn test_decrypt_malformed_does_not_quote_input() {
    let marker = format!("{IDENTITY_HRP}1TESTLEAKMARKER\n");
    let mut out = Vec::new();
    let error = decrypt(&mut out, marker.as_bytes(), &key("a")).expect_err("malformed");
    assert!(matches!(error, Error::MalformedAge), "{error:?}");
    assert_eq!(error.to_string(), "malformed age file");
    assert!(!format!("{error:?}").contains("TESTLEAKMARKER"));
    assert!(out.is_empty());

    let error = decrypt_bytes(marker.as_bytes(), &key("a")).expect_err("malformed");
    assert!(matches!(error, Error::MalformedAge), "{error:?}");
    assert!(!error.to_string().contains("TESTLEAKMARKER"));
}

// TestDecryptBytesAuthenticatesBeforeReturn: two chunks, and the last tag is
// cut. The first chunk is authentic, and no byte of it comes back.
#[test]
fn test_decrypt_bytes_authenticates_before_return() {
    let mut file = age_file("65537");
    file.pop();
    let error = decrypt_bytes(&file, &key("a")).expect_err("cut tag");
    let Error::Io(error) = error else {
        panic!("{error:?}");
    };
    // The cut makes the second chunk 16 bytes: an empty last chunk.
    assert_eq!(PayloadError::of(&error), Some(PayloadError::EmptyLastChunk));
}

// TestCloselessCiphertextFailsDecrypt, the decrypt half: a file with no
// chunk after the nonce fails and gives no byte.
#[test]
fn test_file_with_no_last_chunk_fails_and_gives_nothing() {
    let file = age_file("x25519-1");
    let (_, len) = want_plaintext("x25519-1");
    let header_and_nonce = file.len() - (len + 16);
    let mut out = Vec::new();
    let error = decrypt(&mut out, &file[..header_and_nonce], &key("a")).expect_err("no chunk");
    let Error::Io(error) = error else {
        panic!("{error:?}");
    };
    assert_eq!(PayloadError::of(&error), Some(PayloadError::Truncated));
    assert!(out.is_empty());
}

/// A writer that fails after `limit` bytes.
struct FailingWriter {
    written: usize,
    limit: usize,
}

impl Write for FailingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.written >= self.limit {
            return Err(io::Error::other("write limit"));
        }
        let n = buf.len().min(self.limit - self.written);
        self.written += n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn test_decrypt_gives_the_write_error_of_the_copy() {
    let mut dst = FailingWriter {
        written: 0,
        limit: 10,
    };
    let error = decrypt(&mut dst, age_file("x25519-1").as_slice(), &key("a")).expect_err("write");
    assert_eq!(error.to_string(), "write limit");
    assert!(std::error::Error::source(&error).is_some());
}

/// A reader that gives one interrupt before each byte.
struct Interrupts<'a> {
    data: &'a [u8],
    interrupt: bool,
}

impl Read for Interrupts<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.interrupt = !self.interrupt;
        if self.interrupt {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let n = buf.len().min(self.data.len()).min(1);
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }
}

#[test]
fn test_copy_retries_an_interrupt() {
    let mut src = Interrupts {
        data: b"abc",
        interrupt: false,
    };
    let mut out = Vec::new();
    assert_eq!(copy(&mut src, &mut out).expect("copy"), 3);
    assert_eq!(out, b"abc");
}

/// Each case of `fixtures/malformed` whose stderr is the text of the crypt
/// error: the manifest of the case, the identity of the case, and the
/// suffix that the pipeline adds.
const MALFORMED: [(&str, &str); 9] = [
    ("age-armored", "manifest.age"),
    ("age-header-mac-flipped", "manifest.age"),
    ("age-header-truncated", "manifest.age"),
    ("age-payload-truncated", "manifest.age"),
    ("age-unknown-stanza", "identity.txt"),
    ("age-version-v2", "manifest.age"),
    ("manifest-not-age", "manifest.age"),
    ("manifest-other-recipient", "identity.txt"),
    ("identity-other-x25519", "identity.txt"),
];

#[test]
fn test_each_malformed_case_gives_the_go_text() {
    for (case, suffix) in MALFORMED {
        let dir = fixtures().join("malformed").join(case);
        let stderr = read_text(&dir.join("stderr"));
        let want = stderr
            .strip_suffix(&format!(": {suffix}\n"))
            .unwrap_or_else(|| panic!("{case}: stderr has no suffix"));
        let identity = identity_at(&dir.join("identity.bech32data"));
        let error = decrypt_bytes(&read(&dir.join("manifest.age")), &identity).expect_err(case);
        assert_eq!(error.to_string(), want, "{case}");
    }
}

/// A header with the stanzas `stanzas` and a MAC line of zero bytes.
fn header(stanzas: &str) -> Vec<u8> {
    let mac = "A".repeat(43);
    let mut file = format!("age-encryption.org/v1\n{stanzas}--- {mac}\n").into_bytes();
    file.extend_from_slice(&[0u8; 32]);
    file
}

// known-differences.md: a header with no stanza, or with an scrypt stanza,
// is a malformed file in the Rust binary.
#[test]
fn test_header_with_no_stanza_or_an_scrypt_stanza_is_malformed() {
    let body = "A".repeat(43);
    let cases = [
        header(""),
        header(&format!("-> scrypt c2FsdHNhbHRzYWx0c2FsdA 10\n{body}\n")),
        header(&format!(
            "-> scrypt c2FsdHNhbHRzYWx0c2FsdA 10\n{body}\n-> X25519 {body}\n{body}\n"
        )),
    ];
    for file in cases {
        let identity = Counting::new(Ok([7; 16]));
        let error = decrypt_bytes(&file, &identity).expect_err("malformed");
        assert!(matches!(error, Error::MalformedAge), "{error:?}");
        assert_eq!(identity.calls.get(), 0, "the identity saw the header");
    }
}

/// Each error of `envelope_age::decrypt` that is not a payload error.
fn decrypt_errors() -> Vec<DecryptError> {
    let headers = [
        HeaderError::Empty,
        HeaderError::Intro,
        HeaderError::Truncated,
        HeaderError::StanzaOpening,
        HeaderError::Stanza,
        HeaderError::BodyLine,
        HeaderError::NoShortLine,
        HeaderError::LongLine,
        HeaderError::ClosingLine,
        HeaderError::NoStanza,
        HeaderError::Scrypt,
        HeaderError::Nonce,
    ];
    let stanzas = [
        InvalidStanza::ArgumentCount,
        InvalidStanza::ShareEncoding,
        InvalidStanza::ShareLength,
        InvalidStanza::LowOrderShare,
        InvalidStanza::BodyLength,
    ];
    let mut errors: Vec<DecryptError> = headers.into_iter().map(DecryptError::Header).collect();
    errors.extend(stanzas.into_iter().map(DecryptError::InvalidStanza));
    errors.push(DecryptError::Mac);
    errors.push(DecryptError::NoMatch);
    errors.push(DecryptError::Read(io::Error::other("disk")));
    errors.push(DecryptError::Read(Canceled.into_io()));
    errors.push(DecryptError::Plugin(PluginError::new(
        PluginClass::Failed,
        "envtest",
        "the plugin text",
    )));
    errors
}

// No error of this crate holds the text of an age error.
#[test]
fn test_each_age_class_maps_to_a_sentinel_with_no_age_text() {
    for error in decrypt_errors() {
        let age_text = error.to_string();
        let want = match &error {
            DecryptError::NoMatch => "no identity matched the file",
            DecryptError::Read(e) if Canceled::is(e) => "context canceled",
            _ => "malformed age file",
        };
        let mapped = map_decrypt_error(error);
        assert_eq!(mapped.to_string(), want, "{age_text}");
        assert!(!mapped.to_string().contains(&age_text), "{age_text}");
        assert!(!format!("{mapped:?}").contains(&age_text), "{age_text}");
        assert!(std::error::Error::source(&mapped).is_none(), "{age_text}");
    }
}

#[test]
fn test_error_texts_are_the_go_texts() {
    let cases = [
        (Error::WrongIdentity, "no identity matched the file"),
        (Error::MalformedAge, "malformed age file"),
        (Error::BlobTooLarge, "age blob exceeds size limit"),
        (Error::Canceled, "context canceled"),
        (Error::Io(io::Error::other("disk")), "disk"),
    ];
    for (error, want) in cases {
        assert_eq!(error.to_string(), want, "{error:?}");
    }
    assert!(!Canceled::is(&io::Error::other("disk")));
    assert!(!Canceled::is(&io::ErrorKind::Other.into()));
    assert_eq!(MAX_BYTES, 1 << 20);
}

#[test]
fn test_error_is_send_and_sync() {
    fn send_sync<T: Send + Sync + 'static>() {}
    send_sync::<Error>();
}
