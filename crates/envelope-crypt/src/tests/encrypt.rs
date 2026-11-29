//! The ported cases of `crypt_test.go`, the encrypt half. The reader of
//! `envelope-age` is the judge of each file.

use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

use envelope_age::{Recipient, SealedHeader, seal_header};

use super::*;

fn identity() -> x25519::Identity {
    x25519::Identity::generate().expect("generate")
}

/// A plaintext of `len` bytes that differs in each run. The tests never put
/// it in a message.
///
/// The crate has no random crate. The seed is the scalar of a new identity,
/// 32 bytes from the random source, and SplitMix64 makes the bytes.
fn random_bytes(len: usize) -> Vec<u8> {
    let id = identity();
    let mut state = u64::from_le_bytes(id.scalar()[..8].try_into().expect("8 bytes"));
    let mut bytes = Vec::with_capacity(len + 8);
    while bytes.len() < len {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        bytes.extend_from_slice(&(z ^ (z >> 31)).to_le_bytes());
    }
    bytes.truncate(len);
    bytes
}

/// Decrypts with the reader of `envelope-age`.
fn decrypt_age(file: &[u8], identity: &x25519::Identity) -> Vec<u8> {
    let mut out = Vec::new();
    envelope_age::decrypt(file, identity)
        .expect("the header")
        .read_to_end(&mut out)
        .expect("the payload");
    out
}

/// Compares two payloads and never puts them in the log.
fn assert_same_bytes(got: &[u8], want: &[u8], what: &str) {
    assert!(
        got == want,
        "{what}: payload mismatch: len got={} want={}, sha256 got={} want={}",
        got.len(),
        want.len(),
        sha256_hex(got),
        sha256_hex(want)
    );
}

/// A new empty directory under the temporary directory. Drop removes it.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> TempDir {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "envelope-crypt-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create the temporary directory");
        TempDir(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// TestCiphertextLengthMatchesOnDisk.
#[test]
fn test_ciphertext_length_matches_on_disk() {
    let id = identity();
    let dir = TempDir::new();
    for size in [0, 1, 65535, 65536, 65537, 1 << 20] {
        let plain = random_bytes(size);
        let path = dir.0.join(format!("ciphertext-{size}"));
        let mut file = fs::File::create(&path).expect("create");
        let n = encrypt(&mut file, plain.as_slice(), &[&id.to_recipient()]).expect("encrypt");
        drop(file);
        let on_disk = fs::metadata(&path).expect("stat").len();
        assert_eq!(n, on_disk, "{size} B: Encrypt n and the on-disk size");
        let got = decrypt_age(&fs::read(&path).expect("read"), &id);
        assert_same_bytes(&got, &plain, &format!("{size} B"));
    }
}

/// A destination that keeps the bytes, the count and the length of the last
/// write.
#[derive(Default)]
struct WriteRecorder {
    n: u64,
    last: u64,
    bytes: Vec<u8>,
}

impl Write for WriteRecorder {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.last = buf.len() as u64;
        self.n += self.last;
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// TestCountReadAfterClose: the last write of an empty payload is the 16-byte
// tag, so a count that is read before finish is 16 bytes short.
#[test]
fn test_count_read_after_close() {
    let id = identity();
    let mut dst = WriteRecorder::default();
    let n = encrypt(&mut dst, &[][..], &[&id.to_recipient()]).expect("encrypt");
    assert_eq!(dst.last, 16, "the last write is the Poly1305 tag");
    let pre = dst.n - dst.last;
    assert_eq!(n, pre + 16, "Encrypt n and the count before the last write");
    assert_eq!(n, dst.n, "Encrypt n and the count of the destination");
    // The nonce is also a write of 16 bytes. Thus the count must also hold
    // the last chunk: 70 bytes of header, 98 for the stanza, the nonce and
    // the tag.
    assert_eq!(n, 70 + 98 + 16 + 16, "the count holds the last chunk");
    let mut out = Vec::new();
    let result = decrypt(&mut out, dst.bytes.as_slice(), &id);
    assert_eq!(
        result.map_err(|e| e.to_string()),
        Ok(0),
        "a valid empty file"
    );
}

/// A destination that takes at most 7 bytes for each write.
#[derive(Default)]
struct Trickle {
    bytes: Vec<u8>,
}

impl Write for Trickle {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = buf.len().min(7);
        self.bytes.extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// The count is the count of the bytes that the destination took, not of
// the bytes that the writer gave it.
#[test]
fn test_encrypt_count_is_the_bytes_that_a_short_writer_took() {
    let id = identity();
    for len in [0, 1, 65536, 65537] {
        let plain = random_bytes(len);
        let mut dst = Trickle::default();
        let n = encrypt(&mut dst, plain.as_slice(), &[&id.to_recipient()]).expect("encrypt");
        assert_eq!(
            n,
            dst.bytes.len() as u64,
            "{len}: the count of the bytes taken"
        );
        let want = seal_header(&[&id.to_recipient()])
            .expect("seal")
            .ciphertext_len(len as u64);
        assert_eq!(n, want, "{len}: ciphertext_len");
        assert_same_bytes(&decrypt_age(&dst.bytes, &id), &plain, &format!("{len}"));
    }
}

// TestEncryptTwoRecipientsEitherDecrypts.
#[test]
fn test_encrypt_two_recipients_either_decrypts() {
    let (a, b) = (identity(), identity());
    let plain = random_bytes(32);
    let mut ct = Vec::new();
    encrypt(
        &mut ct,
        plain.as_slice(),
        &[&a.to_recipient(), &b.to_recipient()],
    )
    .expect("encrypt");
    assert_same_bytes(&decrypt_age(&ct, &a), &plain, "a");
    assert_same_bytes(&decrypt_age(&ct, &b), &plain, "b");

    let mut dst = Vec::new();
    let error = decrypt(&mut dst, ct.as_slice(), &identity()).expect_err("a third identity");
    assert!(matches!(error, Error::WrongIdentity), "{error:?}");
    assert!(dst.is_empty(), "dst got {} bytes", dst.len());
}

// TestEncryptBytesDecryptBytesRoundTrip.
#[test]
fn test_encrypt_bytes_decrypt_bytes_round_trip() {
    let id = identity();
    let plain = random_bytes(64);
    let ct = encrypt_bytes(&plain, &[&id.to_recipient()]).expect("encrypt");
    let got = decrypt_bytes(&ct, &id).expect("decrypt");
    assert_same_bytes(got.expose(), &plain, "round trip");
}

// The plaintext is a secret: its Debug output is the fixed text of the
// secret type, also in a failed `expect` or `assert_eq!` (I-17).
#[test]
fn test_debug_of_decrypted_bytes_shows_no_plaintext() {
    let id = identity();
    let plain = random_bytes(64);
    let ct = encrypt_bytes(&plain, &[&id.to_recipient()]).expect("encrypt");
    let got = decrypt_bytes(&ct, &id);
    assert_eq!(format!("{got:?}"), "Ok(Secret([REDACTED]))");
    assert_eq!(format!("{got:#?}"), "Ok(\n    Secret([REDACTED]),\n)");
}

#[test]
fn test_encrypt_bytes_sizes_its_buffer_one_time() {
    let id = identity();
    for len in [0, 1, 65535, 65536, 65537, 131_072, 131_073] {
        let plain = random_bytes(len);
        let ct = encrypt_bytes(&plain, &[&id.to_recipient()]).expect("encrypt");
        let want = seal_header(&[&id.to_recipient()])
            .expect("seal")
            .ciphertext_len(len as u64);
        assert_eq!(ct.len() as u64, want, "{len}");
        assert_eq!(ct.capacity(), ct.len(), "{len}: the buffer grew");
        assert_same_bytes(&decrypt_age(&ct, &id), &plain, &format!("{len}"));
    }
}

// TestCloselessCiphertextFailsDecrypt.
#[test]
fn test_closeless_ciphertext_fails_decrypt() {
    let id = identity();
    // Below one chunk, a writer with no finish writes only the header and
    // the nonce. A decrypt then cannot give plaintext that looks valid.
    let payload = random_bytes(64);
    let mut buf = Vec::new();
    {
        let mut writer = seal_header(&[&id.to_recipient()])
            .expect("seal")
            .into_writer(&mut buf)
            .expect("header");
        copy(&mut payload.as_slice(), &mut writer).expect("copy");
        // No finish: this is the bug that the test guards against.
    }
    let mut dst = Vec::new();
    let result = decrypt(&mut dst, buf.as_slice(), &id);
    assert!(
        result.is_err(),
        "decrypt of a closeless ciphertext: no error"
    );
    assert!(
        dst.is_empty() || !payload.starts_with(&dst),
        "decrypt wrote a {}-byte prefix of the plaintext",
        dst.len()
    );

    let mut full = Vec::new();
    let n = encrypt(&mut full, payload.as_slice(), &[&id.to_recipient()]).expect("encrypt");
    assert!(
        n > buf.len() as u64,
        "Encrypt n = {n}, closeless count = {}, want n larger",
        buf.len()
    );
}

// TestCloseErrorPropagates. Go also gives n with the error. Rust gives the
// error only, and the count of the destination is at most the limit.
#[test]
fn test_close_error_propagates() {
    let id = identity();
    let payload = random_bytes(31);
    let len = payload.len();
    // 70 + 98*r + 16 + L + 16*ceil(L/65536), for r recipients and L bytes.
    let limit = 70 + 98 + 16 + len + 16 * len.div_ceil(65536) - 1;
    let mut dst = FailingWriter { written: 0, limit };
    let error = encrypt(&mut dst, payload.as_slice(), &[&id.to_recipient()])
        .expect_err("the last chunk fails");
    assert!(matches!(error, Error::Close(_)), "{error:?}");
    assert!(
        error.to_string().starts_with("age close:"),
        "the error has no age close: {error}"
    );
    assert_eq!(error.to_string(), "age close: write limit");
    assert!(dst.written <= limit, "{} bytes, limit {limit}", dst.written);
}

#[test]
fn test_encrypt_no_recipients_gives_the_age_error_and_no_byte() {
    let mut dst = WriteRecorder::default();
    let error = encrypt(&mut dst, &b"x"[..], &[]).expect_err("no recipients");
    assert!(
        matches!(
            error,
            Error::Encrypt(envelope_age::EncryptError::NoRecipients)
        ),
        "{error:?}"
    );
    assert_eq!(error.to_string(), "no recipients specified");
    assert!(std::error::Error::source(&error).is_some());
    assert_eq!(dst.n, 0);
    let error = encrypt_bytes(b"x", &[]).expect_err("no recipients");
    assert_eq!(error.to_string(), "no recipients specified");
}

#[test]
fn test_encrypt_header_write_error_is_io_with_the_go_text() {
    let id = identity();
    let mut dst = FailingWriter {
        written: 0,
        limit: 10,
    };
    let error = encrypt(&mut dst, &b"x"[..], &[&id.to_recipient()]).expect_err("the header");
    assert!(matches!(error, Error::Io(_)), "{error:?}");
    assert_eq!(error.to_string(), "failed to write header: write limit");
}

/// A source that gives `bytes` and then fails each read.
struct FailsAfter<'a> {
    bytes: &'a [u8],
    error: fn() -> io::Error,
}

impl Read for FailsAfter<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.bytes.is_empty() {
            return Err((self.error)());
        }
        self.bytes.read(buf)
    }
}

// The deviation from Go: a failed read of the source leaves no last chunk,
// so the destination holds no valid file of a part of the plaintext.
#[test]
fn test_encrypt_source_error_writes_no_last_chunk() {
    let id = identity();
    for len in [0, 100, 65536, 70_000] {
        let plain = random_bytes(len);
        let src = FailsAfter {
            bytes: &plain,
            error: || Canceled.into_io(),
        };
        let mut ct = Vec::new();
        let error = encrypt(&mut ct, src, &[&id.to_recipient()]).expect_err("the source");
        let Error::Io(error) = error else {
            panic!("{len}: {error:?}");
        };
        assert!(Canceled::is(&error), "{len}: the cancel is lost: {error:?}");
        let mut out = Vec::new();
        let result = decrypt(&mut out, ct.as_slice(), &id).map_err(|e| match e {
            Error::Io(e) => PayloadError::of(&e),
            _ => None,
        });
        assert_eq!(
            result,
            Err(Some(PayloadError::Truncated)),
            "{len}: the destination holds no valid file"
        );
    }
}

#[test]
fn test_encrypt_error_texts() {
    assert_eq!(
        Error::Close(io::Error::other("disk")).to_string(),
        "age close: disk"
    );
    let error = Error::Encrypt(envelope_age::EncryptError::LowOrderPoint);
    assert_eq!(
        error.to_string(),
        "crypto/ecdh: bad X25519 remote ECDH input: low order point"
    );
}

/// A recipient that gives no stanza and the labels it holds.
struct Labelled(Vec<String>);

impl Recipient for Labelled {
    fn wrap(&self, _: &FileKey) -> Result<(Vec<Stanza>, Vec<String>), envelope_age::EncryptError> {
        Ok((Vec::new(), self.0.clone()))
    }
}

#[test]
fn test_encrypt_mixed_labels_gives_the_age_error() {
    let x25519 = identity().to_recipient();
    let pq = Labelled(vec!["postquantum".to_owned()]);
    let error = encrypt(&mut Vec::new(), &b"x"[..], &[&x25519, &pq]).expect_err("mixed");
    assert!(
        error.to_string().starts_with("incompatible recipients:"),
        "{error}"
    );
}

#[test]
fn test_sealed_header_is_the_public_two_step_api() {
    // The two steps of envelope-age give the bytes that encrypt counts.
    let id = identity();
    let sealed: SealedHeader = seal_header(&[&id.to_recipient()]).expect("seal");
    let want = sealed.ciphertext_len(5);
    let mut dst = WriteRecorder::default();
    let n = encrypt(&mut dst, &b"hello"[..], &[&id.to_recipient()]).expect("encrypt");
    assert_eq!(n, want);
}

// The two steps of a split: seal, then encrypt into a buffer of the exact
// ciphertext length. The buffer does not reallocate, the count is the
// length of the file, and the reader of envelope-age decrypts it.
#[test]
fn test_seal_then_encrypt_into_a_buffer_of_the_exact_length() {
    let id = identity();
    for len in [0, 1, 65535, 65536, 65537, 131_072, 131_073] {
        let plain = random_bytes(len);
        let sealed = seal(&[&id.to_recipient()]).expect("seal");
        let want = sealed.ciphertext_len(len as u64);
        let mut buf: Vec<u8> = Vec::with_capacity(usize::try_from(want).expect("fits"));
        let address = buf.as_ptr().addr();
        let n = sealed
            .encrypt_into(&mut buf, plain.as_slice())
            .expect("encrypt");
        assert_eq!(n, want, "{len}: the count");
        assert_eq!(buf.len() as u64, want, "{len}: the length");
        assert_eq!(buf.as_ptr().addr(), address, "{len}: the buffer moved");
        assert_eq!(buf.capacity() as u64, want, "{len}: the buffer grew");
        assert_same_bytes(&decrypt_age(&buf, &id), &plain, &format!("{len}"));
    }
}

// A buffer with no capacity grows, and the file is the same file.
#[test]
fn test_encrypt_into_grows_a_buffer_with_no_capacity() {
    let id = identity();
    let plain = random_bytes(200_000);
    let sealed = seal(&[&id.to_recipient()]).expect("seal");
    let want = sealed.ciphertext_len(plain.len() as u64);
    let mut buf = Vec::new();
    let n = sealed
        .encrypt_into(&mut buf, plain.as_slice())
        .expect("encrypt");
    assert_eq!((n, buf.len() as u64), (want, want));
    assert_same_bytes(&decrypt_age(&buf, &id), &plain, "grown");
}

// The count is the bytes that this call appended: the bytes that were in
// the buffer before are not in the count, and do not change.
#[test]
fn test_encrypt_into_counts_only_the_appended_bytes() {
    let id = identity();
    let sealed = seal(&[&id.to_recipient()]).expect("seal");
    let want = sealed.ciphertext_len(3);
    let mut buf = b"head".to_vec();
    let n = sealed.encrypt_into(&mut buf, &b"abc"[..]).expect("encrypt");
    assert_eq!(n, want);
    assert_eq!(&buf[..4], b"head");
    assert_same_bytes(&decrypt_age(&buf[4..], &id), b"abc", "appended");
}

// The error of the source goes to the caller unchanged, as the Go error of
// io.Copy does. A cancel stays a cancel, and the buffer holds no valid file.
#[test]
fn test_encrypt_into_gives_the_source_error_unchanged() {
    let id = identity();
    for len in [0, 100, 70_000] {
        let plain = random_bytes(len);
        let src = FailsAfter {
            bytes: &plain,
            error: || Canceled.into_io(),
        };
        let mut buf = Vec::new();
        let error = seal(&[&id.to_recipient()])
            .expect("seal")
            .encrypt_into(&mut buf, src)
            .expect_err("the source");
        let Error::Io(error) = error else {
            panic!("{len}: {error:?}");
        };
        assert!(Canceled::is(&error), "{len}: the cancel is lost: {error:?}");
        let result = decrypt(&mut Vec::new(), buf.as_slice(), &id).map_err(|e| match e {
            Error::Io(e) => PayloadError::of(&e),
            _ => None,
        });
        assert_eq!(result, Err(Some(PayloadError::Truncated)), "{len}");
    }
}

#[test]
fn test_seal_gives_the_age_error() {
    let none: [&dyn Recipient; 0] = [];
    let error = seal(&none).expect_err("no recipient");
    assert!(matches!(error, Error::Encrypt(_)), "{error:?}");
    let x25519 = identity().to_recipient();
    let pq = Labelled(vec!["postquantum".to_owned()]);
    let error = seal(&[&x25519, &pq]).expect_err("mixed");
    assert!(
        error.to_string().starts_with("incompatible recipients:"),
        "{error}"
    );
    // The Debug output shows no key byte: only the length of the header.
    let sealed = seal(&[&x25519]).expect("seal");
    assert!(format!("{sealed:?}").starts_with("Sealed"), "{sealed:?}");
}
