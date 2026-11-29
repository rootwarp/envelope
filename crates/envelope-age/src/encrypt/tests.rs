//! The tests of the encryption. The reader of this crate is the judge of the
//! writer, and the Go-made known answer of `fixtures/age/x25519-known` is the
//! judge of each byte.

use std::cell::Cell;
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use super::*;
use crate::error::PayloadError;
use crate::testkit::{hex, plaintext};
use crate::{DecryptError, decrypt, x25519};

/// The lengths at the chunk edges.
const LENGTHS: [usize; 7] = [
    0,
    1,
    CHUNK_SIZE - 1,
    CHUNK_SIZE,
    CHUNK_SIZE + 1,
    2 * CHUNK_SIZE,
    2 * CHUNK_SIZE + 1,
];

fn identities(count: usize) -> Vec<x25519::Identity> {
    (0..count)
        .map(|_| x25519::Identity::generate().expect("generate"))
        .collect()
}

fn recipients(identities: &[x25519::Identity]) -> Vec<x25519::Recipient> {
    identities
        .iter()
        .map(x25519::Identity::to_recipient)
        .collect()
}

fn dyns<T: Recipient>(recipients: &[T]) -> Vec<&dyn Recipient> {
    recipients.iter().map(|r| r as &dyn Recipient).collect()
}

fn len_u64(len: usize) -> u64 {
    u64::try_from(len).expect("the length fits in u64")
}

/// Decrypts `file` with `identity` to its end.
fn open(file: &[u8], identity: &x25519::Identity) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    decrypt(file, identity)
        .map_err(|e| e.to_string())?
        .read_to_end(&mut out)
        .map_err(|e| e.to_string())?;
    Ok(out)
}

/// Tells if a decrypt gave `want`. The result holds no plaintext, so that
/// an assertion message holds none.
fn same(got: Result<Vec<u8>, String>, want: &[u8]) -> Result<bool, String> {
    got.map(|got| got == want)
}

/// Encrypts `plaintext` with [`Write`] and [`StreamWriter::finish`].
fn encrypt_with_writes(plaintext: &[u8], recipients: &[&dyn Recipient]) -> (Vec<u8>, u64) {
    let sealed = seal_header(recipients).expect("seal");
    let want = sealed.ciphertext_len(len_u64(plaintext.len()));
    let mut writer = sealed.into_writer(Vec::new()).expect("header");
    writer.write_all(plaintext).expect("write");
    (writer.finish().expect("finish"), want)
}

#[test]
fn test_encrypt_round_trips_each_length_for_one_and_three_recipients() {
    for count in [1, 3] {
        let ids = identities(count);
        let rs = recipients(&ids);
        for len in LENGTHS {
            let want = plaintext(len);
            let (file, _) = encrypt_with_writes(&want, &dyns(&rs));
            for (i, id) in ids.iter().enumerate() {
                assert_eq!(
                    same(open(&file, id), &want),
                    Ok(true),
                    "{count} recipients, {len}: identity {i}"
                );
            }
            let error = decrypt(&file[..], &identities(1)[0]).expect_err("no match");
            assert!(matches!(error, DecryptError::NoMatch), "{count}, {len}");
        }
    }
}

#[test]
fn test_ciphertext_len_is_exact_for_each_length_and_recipient_count() {
    for count in [1, 3] {
        let ids = identities(count);
        let rs = recipients(&ids);
        for len in LENGTHS {
            let (file, want) = encrypt_with_writes(&plaintext(len), &dyns(&rs));
            assert_eq!(len_u64(file.len()), want, "{count} recipients, {len}");
            // The header of an X25519 stanza: the version line, 98 bytes for
            // each stanza, and the MAC line. Then the nonce, the plaintext
            // and one tag for each chunk.
            let chunks = len.div_ceil(CHUNK_SIZE).max(1);
            let independent = 22 + 98 * count + 48 + 16 + len + 16 * chunks;
            assert_eq!(file.len(), independent, "{count} recipients, {len}");
        }
    }
}

#[test]
fn test_finish_from_exact_capacity_does_not_reallocate() {
    for count in [1, 3] {
        let ids = identities(count);
        let rs = recipients(&ids);
        for len in LENGTHS {
            let want = plaintext(len);
            let sealed = seal_header(&dyns(&rs)).expect("seal");
            let capacity =
                usize::try_from(sealed.ciphertext_len(len_u64(len))).expect("fits in usize");
            let vec = Vec::with_capacity(capacity);
            let (pointer, before) = (vec.as_ptr(), vec.capacity());
            let file = sealed
                .into_writer(vec)
                .expect("header")
                .finish_from(&want[..])
                .expect("finish");
            assert_eq!(file.len(), capacity, "{count}, {len}: ciphertext_len");
            assert_eq!(file.as_ptr(), pointer, "{count}, {len}: the vector moved");
            assert_eq!(file.capacity(), before, "{count}, {len}: the capacity");
            for id in &ids {
                assert_eq!(same(open(&file, id), &want), Ok(true), "{count}, {len}");
            }
        }
    }
}

#[test]
fn test_finish_from_with_too_little_capacity_grows() {
    let ids = identities(1);
    let rs = recipients(&ids);
    let want = plaintext(2 * CHUNK_SIZE + 1);
    for capacity in [0, 200, CHUNK_SIZE] {
        let sealed = seal_header(&dyns(&rs)).expect("seal");
        let full = sealed.ciphertext_len(len_u64(want.len()));
        let file = sealed
            .into_writer(Vec::with_capacity(capacity))
            .expect("header")
            .finish_from(&want[..])
            .expect("finish");
        assert_eq!(len_u64(file.len()), full, "{capacity}");
        assert_eq!(same(open(&file, &ids[0]), &want), Ok(true), "{capacity}");
    }
}

/// A recipient that wraps with a fixed ephemeral scalar.
struct FixedEphemeral {
    recipient: x25519::Recipient,
    ephemeral: Vec<u8>,
}

impl Recipient for FixedEphemeral {
    fn wrap(&self, file_key: &FileKey) -> Result<(Vec<Stanza>, Vec<String>), EncryptError> {
        let stanza = self.recipient.wrap_with(file_key, |buf| {
            buf.copy_from_slice(&self.ephemeral);
            Ok(())
        })?;
        Ok((vec![stanza], Vec::new()))
    }
}

fn known_answer(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/age/x25519-known")
        .join(name)
}

fn known_hex(name: &str) -> Vec<u8> {
    let text = std::fs::read_to_string(known_answer(name)).expect("read the hex file");
    hex(text.trim_end())
}

fn fixture_recipient(name: &str) -> x25519::Recipient {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/age/keys/recipients.txt");
    let text = std::fs::read_to_string(path).expect("read recipients.txt");
    text.lines()
        .find_map(|line| line.strip_prefix(&format!("{name} ")))
        .expect("the key is in recipients.txt")
        .parse()
        .expect("the recipient parses")
}

/// The plaintext of the known answer: byte i is i % 251.
fn known_plaintext() -> Vec<u8> {
    (0..70_000)
        .map(|i: u32| u8::try_from(i % 251).expect("below 251"))
        .collect()
}

/// Seals the header of the known answer: the random source gives the file
/// key, then the nonce, and the recipient has the fixed ephemeral scalar.
fn known_header() -> SealedHeader {
    let recipient = FixedEphemeral {
        recipient: fixture_recipient("a"),
        ephemeral: known_hex("ephemeral.hex"),
    };
    let mut random = [known_hex("file-key.hex"), known_hex("nonce.hex")].into_iter();
    // A draw after the two known draws gives zero bytes, so that a draw in
    // a different sequence gives different bytes, not a panic.
    let mut fill = |buf: &mut [u8]| {
        match random.next() {
            Some(bytes) if bytes.len() == buf.len() => buf.copy_from_slice(&bytes),
            _ => buf.fill(0),
        }
        Ok(())
    };
    let sealed = seal_header_with(&[&recipient], &mut fill).expect("seal");
    assert!(random.next().is_none(), "the nonce was not drawn");
    sealed
}

#[test]
fn test_seal_header_known_answer_gives_the_go_file() {
    let want = std::fs::read(known_answer("file.age")).expect("read file.age");
    let plaintext = known_plaintext();
    let sealed = known_header();
    assert_eq!(
        len_u64(want.len()),
        sealed.ciphertext_len(len_u64(plaintext.len()))
    );
    let mut writer = sealed.into_writer(Vec::new()).expect("header");
    writer.write_all(&plaintext).expect("write");
    let got = writer.finish().expect("finish");
    let header_len = want.len() - 16 - plaintext.len() - 2 * 16;
    assert_eq!(
        String::from_utf8_lossy(&got[..header_len]),
        String::from_utf8_lossy(&want[..header_len]),
        "the header differs"
    );
    assert!(got == want, "the payload differs");
    let got = known_header()
        .into_writer(Vec::with_capacity(want.len()))
        .expect("header")
        .finish_from(&plaintext[..])
        .expect("finish");
    assert!(got == want, "the payload of finish_from differs");
}

#[test]
fn test_len_is_the_header_before_the_nonce() {
    let sealed = known_header();
    let want = std::fs::read(known_answer("file.age")).expect("read file.age");
    let mac_line = want
        .windows(4)
        .position(|w| w == b"\n---")
        .expect("the MAC line")
        + 1;
    assert_eq!(sealed.len(), mac_line + 3 + 1 + 43 + 1);
    assert_eq!(sealed.ciphertext_len(0), len_u64(sealed.len() + 16 + 16));
}

#[test]
fn test_ciphertext_len_counts_one_tag_for_each_chunk() {
    let sealed = known_header();
    let base = len_u64(sealed.len()) + 16;
    let chunk = len_u64(CHUNK_SIZE);
    for (plaintext, tags) in [
        (0, 1),
        (1, 1),
        (chunk, 1),
        (chunk + 1, 2),
        (2 * chunk, 2),
        (2 * chunk + 1, 3),
    ] {
        assert_eq!(
            sealed.ciphertext_len(plaintext),
            base + plaintext + 16 * tags,
            "{plaintext}"
        );
    }
}

#[test]
fn test_ciphertext_len_saturates_at_u64_max() {
    let sealed = known_header();
    assert_eq!(sealed.ciphertext_len(u64::MAX), u64::MAX);
    assert_eq!(sealed.ciphertext_len(u64::MAX - 1000), u64::MAX);
}

#[test]
fn test_sealed_header_debug_prints_no_key() {
    let sealed = known_header();
    assert_eq!(
        format!("{sealed:?}"),
        format!("SealedHeader {{ len: {}, .. }}", sealed.len())
    );
}

#[test]
fn test_seal_header_no_recipients_is_refused() {
    assert_eq!(
        seal_header(&[]).map(|_| ()),
        Err(EncryptError::NoRecipients)
    );
}

/// A recipient that gives a fixed stanza and fixed labels, or an error. It
/// counts its calls and keeps the file key of the last call.
struct Fake {
    labels: Vec<&'static str>,
    stanzas: usize,
    error: Option<EncryptError>,
    calls: Cell<usize>,
}

impl Fake {
    fn labels(labels: &[&'static str]) -> Fake {
        Fake {
            labels: labels.to_vec(),
            stanzas: 1,
            error: None,
            calls: Cell::new(0),
        }
    }
}

impl Recipient for Fake {
    fn wrap(&self, _: &FileKey) -> Result<(Vec<Stanza>, Vec<String>), EncryptError> {
        self.calls.set(self.calls.get() + 1);
        if let Some(error) = &self.error {
            return Err(error.clone());
        }
        let stanzas = (0..self.stanzas)
            .map(|i| Stanza {
                tag: "test".to_owned(),
                args: vec![format!("{i}")],
                body: Vec::new(),
            })
            .collect();
        let labels = self.labels.iter().map(|l| (*l).to_owned()).collect();
        Ok((stanzas, labels))
    }
}

fn seal(recipients: &[&dyn Recipient]) -> Result<SealedHeader, EncryptError> {
    seal_header(recipients)
}

// TestLabels of age_test.go. The scrypt cases cannot exist: the crate has no
// scrypt recipient.
#[test]
fn test_labels() {
    let x25519 = identities(1)[0].to_recipient();
    let pqc = Fake::labels(&["postquantum"]);
    let pqc_and_foo = Fake::labels(&["postquantum", "foo"]);
    let foo_and_pqc = Fake::labels(&["foo", "postquantum"]);
    let refused: [&[&dyn Recipient]; 5] = [
        &[&pqc, &x25519],
        &[&x25519, &pqc],
        &[&pqc_and_foo, &pqc],
        &[&pqc, &pqc_and_foo],
        &[&pqc, &pqc, &pqc_and_foo],
    ];
    for (i, list) in refused.iter().enumerate() {
        assert!(
            matches!(seal(list), Err(EncryptError::IncompatibleLabels { .. })),
            "case {i}"
        );
    }
    let accepted: [&[&dyn Recipient]; 5] = [
        &[&pqc, &pqc],
        &[&pqc],
        &[&pqc_and_foo, &pqc_and_foo],
        &[&pqc_and_foo, &foo_and_pqc],
        &[&x25519, &x25519],
    ];
    for (i, list) in accepted.iter().enumerate() {
        assert!(seal(list).is_ok(), "case {i}");
    }
}

#[test]
fn test_seal_header_labels_error_gives_the_sorted_labels() {
    let first = Fake::labels(&["b", "a"]);
    let other = Fake::labels(&["c"]);
    let third = Fake::labels(&["a", "b"]);
    let error = seal(&[&first, &third, &other])
        .map(|_| ())
        .expect_err("refused");
    assert_eq!(
        error,
        EncryptError::IncompatibleLabels {
            first: vec!["a".to_owned(), "b".to_owned()],
            other: vec!["c".to_owned()],
        }
    );
    assert_eq!(
        error.to_string(),
        r#"incompatible recipients: ["a" "b"] and ["c"] can't be mixed"#
    );
    let x25519 = identities(1)[0].to_recipient();
    let pqc = Fake::labels(&["postquantum"]);
    assert_eq!(
        seal(&[&x25519, &pqc])
            .map(|_| ())
            .expect_err("refused")
            .to_string(),
        "incompatible recipients: can't mix post-quantum and classic recipients, \
         or the file would be vulnerable to quantum computers"
    );
}

#[test]
fn test_seal_header_wrap_error_names_the_recipient() {
    let good = Fake::labels(&[]);
    let bad = Fake {
        error: Some(EncryptError::LowOrderPoint),
        ..Fake::labels(&[])
    };
    let later = Fake::labels(&[]);
    let error = seal(&[&good, &bad, &later])
        .map(|_| ())
        .expect_err("refused");
    assert_eq!(
        error,
        EncryptError::Wrap {
            index: 1,
            reason: Box::new(EncryptError::LowOrderPoint),
        }
    );
    assert_eq!(
        error.to_string(),
        "failed to wrap key for recipient #1: crypto/ecdh: bad X25519 remote ECDH input: low order point"
    );
    assert_eq!(
        later.calls.get(),
        0,
        "the recipient after the error was called"
    );
}

#[test]
fn test_seal_header_low_order_x25519_recipient_is_refused() {
    let low: x25519::Recipient = {
        let mut s = String::new();
        crate::bech::write_lower(&mut s, bech32::Hrp::parse_unchecked("age"), &[0; 32])
            .expect("write to a String");
        s.parse().expect("Go parses each point")
    };
    assert_eq!(
        seal(&[&low]).map(|_| ()),
        Err(EncryptError::Wrap {
            index: 0,
            reason: Box::new(EncryptError::LowOrderPoint),
        })
    );
}

/// A recipient that gives the stanzas it holds and no label.
struct Gives(Vec<Stanza>);

impl Recipient for Gives {
    fn wrap(&self, _: &FileKey) -> Result<(Vec<Stanza>, Vec<String>), EncryptError> {
        Ok((self.0.clone(), Vec::new()))
    }
}

fn stanza(tag: &str, args: &[&str]) -> Stanza {
    Stanza {
        tag: tag.to_owned(),
        args: args.iter().map(|a| (*a).to_owned()).collect(),
        body: vec![1, 2, 3],
    }
}

#[test]
fn test_seal_header_no_stanza_in_total_is_refused() {
    let none = Gives(Vec::new());
    assert_eq!(
        seal(&[&none, &none]).map(|_| ()),
        Err(EncryptError::NoStanza)
    );
    assert_eq!(
        EncryptError::NoStanza.to_string(),
        "no stanza: the recipients gave no stanza for the header"
    );
    // A recipient with no stanza is accepted next to one with a stanza.
    let one = Gives(vec![stanza("test", &["a"])]);
    assert!(seal(&[&none, &one]).is_ok());
}

#[test]
fn test_seal_header_stanza_that_the_parser_refuses_is_refused() {
    let good = Gives(vec![stanza("test", &["a"])]);
    let bad_stanzas = [
        stanza("", &[]),
        stanza("a b", &[]),
        stanza("t\u{e9}", &[]),
        stanza("t\n", &[]),
        stanza("test", &[""]),
        stanza("test", &["a", "b c"]),
        stanza("test", &["\u{7f}"]),
        stanza("test", &["\u{1f}"]),
        // The reader refuses each header with an scrypt stanza.
        stanza("scrypt", &["c2FsdA", "10"]),
    ];
    for (i, bad) in bad_stanzas.into_iter().enumerate() {
        let bad = Gives(vec![stanza("ok", &[]), bad]);
        assert_eq!(
            seal(&[&good, &bad]).map(|_| ()),
            Err(EncryptError::Wrap {
                index: 1,
                reason: Box::new(EncryptError::MalformedStanza),
            }),
            "case {i}"
        );
    }
    assert_eq!(
        EncryptError::MalformedStanza.to_string(),
        "malformed stanza: a type or an argument is empty or has a byte outside 33 to 126, or \
         the type is scrypt"
    );
    // The check is for the type scrypt only: a type that holds it is valid.
    let near = Gives(vec![stanza("scrypt2", &["a"]), stanza("Scrypt", &[])]);
    assert!(seal(&[&near]).is_ok());
    // The edges of the range are accepted, and the reader parses them.
    let edges = Gives(vec![stanza("!~", &["!", "~", "-->"])]);
    let sealed = seal(&[&edges]).expect("seal");
    let file = sealed
        .into_writer(Vec::new())
        .expect("header")
        .finish()
        .expect("finish");
    let (header, _) = Header::parse(&mut &file[..]).expect("the reader parses the header");
    assert_eq!(header.stanzas, edges.0);
}

#[test]
fn test_three_recipients_get_different_shares_in_one_header() {
    let ids = identities(3);
    let rs = recipients(&ids);
    let file = seal(&dyns(&rs))
        .expect("seal")
        .into_writer(Vec::new())
        .expect("header")
        .finish()
        .expect("finish");
    let (header, _) = Header::parse(&mut &file[..]).expect("parse");
    assert_eq!(header.stanzas.len(), 3);
    let shares: std::collections::BTreeSet<&String> =
        header.stanzas.iter().map(|s| &s.args[0]).collect();
    assert_eq!(shares.len(), 3, "two stanzas have the same ephemeral share");
    let bodies: std::collections::BTreeSet<&Vec<u8>> =
        header.stanzas.iter().map(|s| &s.body).collect();
    assert_eq!(bodies.len(), 3, "two stanzas have the same body");
}

#[test]
fn test_seal_header_puts_the_stanzas_in_recipient_order() {
    let two = Fake {
        stanzas: 2,
        ..Fake::labels(&[])
    };
    let one = Fake::labels(&[]);
    let sealed = seal(&[&two, &one]).expect("seal");
    let text = String::from_utf8(sealed.header.clone()).expect("ASCII");
    let lines: Vec<&str> = text.lines().filter(|l| l.starts_with("->")).collect();
    assert_eq!(lines, ["-> test 0", "-> test 1", "-> test 0"]);
    assert_eq!((two.calls.get(), one.calls.get()), (1, 1));
}

#[test]
fn test_seal_header_random_failure_is_random_error() {
    let one = Fake::labels(&[]);
    for fail_at in [0, 1] {
        let mut draws = 0;
        let mut fill = |buf: &mut [u8]| {
            draws += 1;
            if draws > fail_at {
                return Err(getrandom::Error::UNSUPPORTED);
            }
            buf.fill(1);
            Ok(())
        };
        assert_eq!(
            seal_header_with(&[&one], &mut fill).map(|_| ()),
            Err(EncryptError::Random(getrandom::Error::UNSUPPORTED)),
            "{fail_at}"
        );
    }
}

#[test]
fn test_seal_header_draws_a_new_file_key_and_nonce_each_time() {
    let ids = identities(1);
    let rs = recipients(&ids);
    let a = seal(&dyns(&rs)).expect("seal");
    let b = seal(&dyns(&rs)).expect("seal");
    assert_ne!(a.nonce, b.nonce);
    assert!(
        *a.payload_key.expose() != *b.payload_key.expose(),
        "the payload keys are equal"
    );
    assert_ne!(a.header, b.header);
}

/// A destination that takes `room` bytes and then fails.
struct Short {
    room: usize,
}

impl Write for Short {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.room == 0 {
            return Err(io::Error::new(ErrorKind::StorageFull, "disk full"));
        }
        let n = buf.len().min(self.room);
        self.room -= n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn test_into_writer_write_error_gives_the_go_text() {
    let sealed = known_header();
    let len = sealed.len();
    for (room, want) in [
        (0, "failed to write header: disk full"),
        (len - 1, "failed to write header: disk full"),
        (len, "failed to write nonce: disk full"),
        (len + 15, "failed to write nonce: disk full"),
    ] {
        let error = known_header()
            .into_writer(Short { room })
            .map(|_| ())
            .expect_err("the destination is full");
        assert_eq!(error.to_string(), want, "{room}");
        assert_eq!(error.kind(), ErrorKind::StorageFull, "{room}");
        let source = std::error::Error::source(error.get_ref().expect("inner error"))
            .expect("the source is the error of the destination");
        assert_eq!(source.to_string(), "disk full");
    }
    assert!(known_header().into_writer(Short { room: len + 16 }).is_ok());
}

#[test]
fn test_dropped_writer_gives_a_stream_that_fails_to_decrypt() {
    let ids = identities(1);
    let rs = recipients(&ids);
    for len in [0, 64, CHUNK_SIZE, CHUNK_SIZE + 1, 2 * CHUNK_SIZE + 1] {
        let want = plaintext(len);
        let mut file = Vec::new();
        {
            let mut writer = seal(&dyns(&rs))
                .expect("seal")
                .into_writer(&mut file)
                .expect("header");
            writer.write_all(&want).expect("write");
            // No finish: the writer is dropped here.
        }
        let mut got = Vec::new();
        let result = decrypt(&file[..], &ids[0])
            .expect("the header is valid")
            .read_to_end(&mut got);
        assert_eq!(
            result.map_err(|e| PayloadError::of(&e)),
            Err(Some(PayloadError::Truncated)),
            "{len}: the payload has no last chunk"
        );
        assert_eq!(
            got.len(),
            len.saturating_sub(1) / CHUNK_SIZE * CHUNK_SIZE,
            "{len}"
        );
    }
}

// TestEncryptDecryptX25519 of age_test.go.
#[test]
fn test_encrypt_decrypt_x25519() {
    let ids = identities(2);
    let rs = recipients(&ids);
    let (file, _) = encrypt_with_writes(b"Hello, Twitch!", &dyns(&rs));
    assert_eq!(open(&file, &ids[1]), Ok(b"Hello, Twitch!".to_vec()));
}

/// A small deterministic generator (SplitMix64).
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A value in `0..=high`.
    fn below(&mut self, high: usize) -> usize {
        let span = u64::try_from(high).expect("fits") + 1;
        usize::try_from(self.next_u64() % span).expect("fits")
    }
}

/// The property: random plaintext and random write sizes give the same
/// bytes after a round trip. The seed comes from the system, and each
/// message names it, so that a failure can be repeated.
#[test]
fn test_random_plaintext_and_write_sizes_round_trip() {
    let mut seed = [0u8; 8];
    getrandom::fill(&mut seed).expect("random seed");
    let seed = u64::from_le_bytes(seed);
    let mut rng = SplitMix64(seed);
    let ids = identities(2);
    let rs = recipients(&ids);
    for case in 0..48 {
        // Half of the lengths are near a chunk edge.
        let len = if case % 2 == 0 {
            (rng.below(2) * CHUNK_SIZE + rng.below(4)).saturating_sub(2)
        } else {
            rng.below(3 * CHUNK_SIZE)
        };
        let mut want = vec![0u8; len];
        want.iter_mut()
            .for_each(|b| *b = rng.next_u64().to_le_bytes()[0]);
        let sealed = seal(&dyns(&rs[..1 + case % 2])).expect("seal");
        let expected = sealed.ciphertext_len(len_u64(len));
        let mut writer = sealed.into_writer(Vec::new()).expect("header");
        let mut rest = &want[..];
        while !rest.is_empty() {
            let max = [16, 1000, CHUNK_SIZE + 1][rng.below(2)];
            let n = (1 + rng.below(max)).min(rest.len());
            writer.write_all(&rest[..n]).expect("write");
            rest = &rest[n..];
        }
        let file = writer.finish().expect("finish");
        assert_eq!(len_u64(file.len()), expected, "seed {seed:#x}, case {case}");
        assert_eq!(
            same(open(&file, &ids[0]), &want),
            Ok(true),
            "seed {seed:#x}, case {case}: the bytes differ"
        );
    }
}
