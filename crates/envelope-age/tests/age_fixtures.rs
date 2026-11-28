//! Decryption of the Go-written age files of `fixtures/`.
//!
//! `filippo.io/age` v1.3.1 wrote each file. Each X25519 file and each hybrid
//! file must decrypt to its recorded digest, and each malformed file must
//! fail in the same class as in the Go binary.

mod common;

use std::fmt;
use std::io::{self, Read};
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::{
    Outcome, decrypt_with, decrypt_with_any, fixtures, hybrid_identity_file, identity_file, read,
    read_text, sha256_hex,
};
use envelope_age::x25519::Identity;
use envelope_age::{DecryptError, HeaderError, PayloadError, decrypt, hybrid};
use sha2::{Digest, Sha256};

/// The X25519 files of `fixtures/age`.
const X25519_FILES: [&str; 6] = [
    "x25519-1",
    "x25519-3",
    "empty",
    "65536",
    "65537",
    "x25519-known",
];

/// The X25519 keys of `fixtures/age/keys`.
const KEYS: [&str; 3] = ["a", "b", "c"];

/// The length of a full encrypted chunk.
const ENC_CHUNK: usize = 64 * 1024 + 16;

fn key(name: &str) -> Identity {
    identity_file(&fixtures().join(format!("age/keys/{name}.identity.bech32data")))
}

/// Gives the names of the keys of a file, from its `keys.txt`.
fn keys_of(dir: &Path) -> Vec<String> {
    read_text(&dir.join("keys.txt"))
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

/// Gives the digest and the length of `plaintext.sha256`.
fn recorded_digest(dir: &Path) -> (String, usize) {
    let record = read_text(&dir.join("plaintext.sha256"));
    let (digest, len) = record.trim_end().split_once("  ").expect("<digest>  <len>");
    (digest.to_owned(), len.parse().expect("length"))
}

#[test]
fn test_each_x25519_fixture_decrypts_to_its_digest() {
    for name in X25519_FILES {
        let dir = fixtures().join("age").join(name);
        let file = read(&dir.join("file.age"));
        let (digest, len) = recorded_digest(&dir);
        let names = keys_of(&dir);
        assert!(!names.is_empty(), "{name}: no key");
        for key_name in names {
            let Outcome::Success(plaintext) = decrypt_with(&file, &[key(&key_name)]) else {
                panic!("{name}: key {key_name} does not decrypt the file");
            };
            assert_eq!(plaintext.len(), len, "{name}: key {key_name}");
            assert_eq!(sha256_hex(&plaintext), digest, "{name}: key {key_name}");
        }
    }
}

#[test]
fn test_x25519_3_opens_with_each_of_three_keys() {
    assert_eq!(keys_of(&fixtures().join("age/x25519-3")), KEYS);
}

#[test]
fn test_wrong_identity_is_no_match_and_never_invalid() {
    for name in X25519_FILES.iter().chain(&["hybrid-1"]) {
        let dir = fixtures().join("age").join(name);
        let file = read(&dir.join("file.age"));
        let mine = keys_of(&dir);
        let mut wrong: Vec<Identity> = KEYS
            .iter()
            .filter(|k| !mine.iter().any(|m| m == *k))
            .map(|k| key(k))
            .collect();
        wrong.push(Identity::generate().expect("generate"));
        for (i, id) in wrong.iter().enumerate() {
            let error = decrypt(&file[..], id).expect_err("a wrong identity");
            assert!(
                matches!(error, DecryptError::NoMatch),
                "{name}: wrong identity {i}: {error:?}"
            );
        }
    }
}

#[test]
fn test_hybrid_fixture_is_no_match_for_each_x25519_key() {
    let file = read(&fixtures().join("age/hybrid-1/file.age"));
    for name in KEYS {
        assert_eq!(
            decrypt_with(&file, &[key(name)]),
            Outcome::NoMatch,
            "{name}"
        );
    }
}

#[test]
fn test_hybrid_fixture_decrypts_to_its_digest() {
    let dir = fixtures().join("age/hybrid-1");
    assert_eq!(keys_of(&dir), ["pq"]);
    let file = read(&dir.join("file.age"));
    let (digest, len) = recorded_digest(&dir);
    let id = hybrid_identity_file(&fixtures().join("age/keys/pq.identity.txt"));
    let Outcome::Success(plaintext) = decrypt_with(&file, &[id]) else {
        panic!("the hybrid identity does not decrypt hybrid-1");
    };
    assert_eq!(plaintext.len(), len);
    assert_eq!(sha256_hex(&plaintext), digest);
}

#[test]
fn test_hybrid_fixture_is_no_match_for_a_new_hybrid_identity() {
    let file = read(&fixtures().join("age/hybrid-1/file.age"));
    let other = hybrid::Identity::generate().expect("generate");
    assert!(matches!(
        decrypt(&file[..], &other),
        Err(DecryptError::NoMatch)
    ));
}

#[test]
fn test_x25519_fixtures_are_no_match_for_the_hybrid_identity() {
    let id = hybrid_identity_file(&fixtures().join("age/keys/pq.identity.txt"));
    for name in X25519_FILES {
        let file = read(&fixtures().join("age").join(name).join("file.age"));
        assert!(
            matches!(decrypt(&file[..], &id), Err(DecryptError::NoMatch)),
            "{name}"
        );
    }
}

#[test]
fn test_hybrid_fixture_keys_give_the_recorded_recipients() {
    let id = hybrid_identity_file(&fixtures().join("age/keys/pq.identity.txt"));
    let recipients = read_text(&fixtures().join("age/keys/recipients.txt"));
    let want = recipients
        .lines()
        .find_map(|line| line.strip_prefix("pq "))
        .expect("pq in recipients.txt");
    assert_eq!(id.to_recipient().to_string(), want);

    let dir = fixtures().join("v2-hybrid");
    let id = hybrid_identity_file(&dir.join("pq.identity.txt"));
    let want = read_text(&dir.join("pq.recipient.txt"));
    assert_eq!(id.to_recipient().to_string(), want.trim_end());
}

/// The manifest of the v2 hybrid set decrypts, and its shard digests are
/// the digests of the shard files.
#[test]
fn test_v2_hybrid_manifest_decrypts_to_the_shard_digests() {
    let dir = fixtures().join("v2-hybrid");
    let file = read(&dir.join("manifest.age"));
    let id = hybrid_identity_file(&dir.join("pq.identity.txt"));
    let Outcome::Success(manifest) = decrypt_with(&file, &[id]) else {
        panic!("the hybrid identity does not decrypt manifest.age");
    };
    let manifest: serde_json::Value = serde_json::from_slice(&manifest).expect("JSON");
    assert_eq!(manifest["version"], 2);
    let digests = manifest["digests"].as_array().expect("digests");
    assert_eq!(digests.len(), 5);
    for (i, digest) in digests.iter().enumerate() {
        let shard = read(&dir.join(format!("shard-{i:02}")));
        let want = STANDARD.encode(Sha256::digest(&shard));
        assert_eq!(digest.as_str(), Some(want.as_str()), "shard-{i:02}");
    }
}

/// The data shards of the v2 hybrid set, joined and cut to the ciphertext
/// length of the manifest, are an age file. It decrypts with the hybrid
/// identity to the recorded payload digest.
#[test]
fn test_v2_hybrid_payload_decrypts_to_its_digest() {
    let dir = fixtures().join("v2-hybrid");
    let id = hybrid_identity_file(&dir.join("pq.identity.txt"));
    let Outcome::Success(manifest) = decrypt_with_any(&read(&dir.join("manifest.age")), &[&id])
    else {
        panic!("the hybrid identity does not decrypt manifest.age");
    };
    let manifest: serde_json::Value = serde_json::from_slice(&manifest).expect("JSON");
    let k = manifest["k"].as_u64().expect("k");
    let len = manifest["ciphertext_len"].as_u64().expect("ciphertext_len");
    assert_eq!(k, 3);

    let mut ciphertext = Vec::new();
    for i in 0..k {
        ciphertext.extend(read(&dir.join(format!("shard-{i:02}"))));
    }
    let len = usize::try_from(len).expect("the length fits in usize");
    assert!(ciphertext.len() >= len, "the data shards are too short");
    ciphertext.truncate(len);

    let Outcome::Success(payload) = decrypt_with_any(&ciphertext, &[&id]) else {
        panic!("the hybrid identity does not decrypt the payload");
    };
    let record = read_text(&dir.join("payload.sha256"));
    let (digest, want_len) = record.trim_end().split_once("  ").expect("<digest>  <len>");
    assert_eq!(want_len, "3000");
    assert_eq!(payload.len(), 3000);
    assert_eq!(sha256_hex(&payload), digest);
}

#[test]
fn test_v1_shardset_manifest_decrypts() {
    let dir = fixtures().join("v1-shardset");
    let file = read(&dir.join("manifest.age"));
    let Outcome::Success(manifest) =
        decrypt_with(&file, &[identity_file(&dir.join("identity.bech32data"))])
    else {
        panic!("manifest.age does not decrypt");
    };
    assert!(
        manifest.starts_with(b"{") && manifest.ends_with(b"}"),
        "not a JSON object"
    );
    let text = String::from_utf8(manifest).expect("UTF-8");
    assert!(text.contains("\"version\""), "no version field");
}

/// The class of each malformed age file of `fixtures/malformed`, as the Go
/// binary reports it.
#[test]
fn test_malformed_age_files_fail_in_the_go_class() {
    let cases: [(&str, &str); 6] = [
        ("age-version-v2", "header failure"),
        ("age-header-mac-flipped", "HMAC failure"),
        ("age-unknown-stanza", "no match"),
        ("age-header-truncated", "header failure"),
        ("age-payload-truncated", "payload failure"),
        ("age-armored", "header failure"),
    ];
    for (name, class) in cases {
        let dir = fixtures().join("malformed").join(name);
        let file = read(&dir.join("manifest.age"));
        let outcome = decrypt_with(&file, &[identity_file(&dir.join("identity.bech32data"))]);
        assert_eq!(outcome.class(), class, "{name}: {outcome:?}");
    }
    let dir = fixtures().join("malformed/age-payload-truncated");
    let outcome = decrypt_with(
        &read(&dir.join("manifest.age")),
        &[identity_file(&dir.join("identity.bech32data"))],
    );
    assert_eq!(
        outcome,
        Outcome::PayloadFailure(Vec::new(), Some(PayloadError::Chunk))
    );
}

#[test]
fn test_malformed_header_errors_give_the_reason() {
    let cases = [
        ("age-version-v2", HeaderError::Intro),
        ("age-header-truncated", HeaderError::Truncated),
        ("age-armored", HeaderError::Intro),
    ];
    for (name, reason) in cases {
        let dir = fixtures().join("malformed").join(name);
        let file = read(&dir.join("manifest.age"));
        let id = identity_file(&dir.join("identity.bech32data"));
        match decrypt(&file[..], &id) {
            Err(DecryptError::Header(got)) => assert_eq!(got, reason, "{name}"),
            other => panic!("{name}: {other:?}"),
        }
    }
}

/// Gives the 65537 file, its key, its plaintext and the offset of its first
/// chunk.
fn two_chunk_file() -> (Vec<u8>, Identity, Vec<u8>, usize) {
    let dir = fixtures().join("age/65537");
    let file = read(&dir.join("file.age"));
    let Outcome::Success(plaintext) = decrypt_with(&file, &[key("a")]) else {
        panic!("65537 does not decrypt");
    };
    let payload = file.len() - (ENC_CHUNK + 1 + 16);
    (file, key("a"), plaintext, payload)
}

/// I-1 on a Go-written file: a bit flip in the last chunk gives exactly the
/// bytes of the first chunk.
#[test]
fn test_bit_flip_in_the_last_chunk_gives_exactly_the_first_chunk() {
    let (mut file, id, plaintext, payload) = two_chunk_file();
    file[payload + ENC_CHUNK] ^= 0x01;
    let Outcome::PayloadFailure(got, reason) = decrypt_with(&file, &[id]) else {
        panic!("want a payload failure");
    };
    assert_eq!(reason, Some(PayloadError::Chunk));
    assert!(
        got == plaintext[..64 * 1024],
        "{} bytes came out",
        got.len()
    );
}

#[test]
fn test_truncation_at_each_chunk_edge_fails() {
    let (file, id, plaintext, payload) = two_chunk_file();
    let edges = [
        (payload, Vec::new(), PayloadError::Truncated),
        (
            payload + ENC_CHUNK,
            plaintext[..64 * 1024].to_vec(),
            PayloadError::Truncated,
        ),
        (payload + 1, Vec::new(), PayloadError::Chunk),
        (payload + ENC_CHUNK - 1, Vec::new(), PayloadError::Chunk),
        (
            file.len() - 1,
            plaintext[..64 * 1024].to_vec(),
            PayloadError::EmptyLastChunk,
        ),
        (
            file.len() - 2,
            plaintext[..64 * 1024].to_vec(),
            PayloadError::Chunk,
        ),
    ];
    for (len, want, reason) in edges {
        let Outcome::PayloadFailure(got, got_reason) =
            decrypt_with(&file[..len], std::slice::from_ref(&id))
        else {
            panic!("{len}: want a payload failure");
        };
        assert_eq!(got_reason, Some(reason), "{len}");
        assert!(got == want, "{len}: {} bytes came out", got.len());
    }
    // A cut inside the payload nonce is a header failure.
    assert!(matches!(
        decrypt(&file[..payload - 1], &id),
        Err(DecryptError::Header(HeaderError::Nonce))
    ));
}

/// The inner error of a source that a caller cancels.
#[derive(Debug)]
struct Cancelled;

impl fmt::Display for Cancelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("cancelled")
    }
}

impl std::error::Error for Cancelled {}

/// A source that gives its bytes, one end, and then a cancel for each read.
struct CancelAfterEnd<'a> {
    bytes: &'a [u8],
    ended: bool,
}

impl Read for CancelAfterEnd<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.bytes.is_empty() {
            return self.bytes.read(buf);
        }
        if !self.ended {
            self.ended = true;
            return Ok(0);
        }
        Err(io::Error::other(Cancelled))
    }
}

/// age v1.3.1 gives (0, nil) for the empty last chunk and then the error of
/// the source. The reader must not give the end of the stream for it.
#[test]
fn test_empty_payload_gives_the_source_error_after_the_last_chunk() {
    let file = read(&fixtures().join("age/empty/file.age"));
    let src = CancelAfterEnd {
        bytes: &file,
        ended: false,
    };
    let mut stream = decrypt(src, &key("a")).expect("header");
    let mut out = Vec::new();
    let error = stream
        .read_to_end(&mut out)
        .expect_err("the cancel is not lost");
    assert!(out.is_empty());
    assert!(
        error
            .get_ref()
            .is_some_and(|inner| inner.downcast_ref::<Cancelled>().is_some()),
        "{error:?}"
    );
}
