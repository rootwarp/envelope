//! The public age vectors of C2SP CCTV in `fixtures/vectors/age`.
//!
//! Each vector of the X25519 list, of the hybrid list and of the both-types
//! list of `fixtures/vectors/README.md` must give the class of its `expect`
//! key with the reader of that list. Each vector that the X25519 reader
//! skips must have one of the skip reasons that the crate documentation
//! lists. The Go test `TestFixtureVectorsApplicability` makes the README
//! lists from `filippo.io/age` v1.3.1.

mod common;

use std::collections::BTreeMap;
use std::fs;

use common::{
    Outcome, decrypt_with, decrypt_with_any, fixtures, hybrid_identity, identity, read, read_text,
    sha256_hex,
};
use envelope_age::x25519::Identity;
use envelope_age::{PayloadError, hybrid};

/// The files of the directory that are not vectors.
const NOT_VECTORS: [&str; 3] = ["README.md", "LICENSE", "SHA256SUMS"];

/// The reason that a vector does not apply to the X25519 reader. The crate
/// documentation lists the same reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Skip {
    /// The file is in ASCII armor. The reader reads the binary format only.
    Armor,
    /// The reader needs a hybrid identity. The hybrid list runs the vector.
    Hybrid,
    /// The reader needs a passphrase. Envelope has no passphrase.
    Passphrase,
}

/// The vectors with a hybrid identity. The crate documentation lists them.
/// The hybrid list and the both-types list run them.
const HYBRID: [&str; 18] = [
    "hybrid",
    "hybrid_and_x25519",
    "hybrid_bad_tag",
    "hybrid_currupted_enc_mlkem",
    "hybrid_currupted_enc_x25519",
    "hybrid_extra_argument",
    "hybrid_grease",
    "hybrid_identity",
    "hybrid_long_file_key",
    "hybrid_long_share",
    "hybrid_low_order",
    "hybrid_multiple_recipients",
    "hybrid_no_match",
    "hybrid_not_canonical_body",
    "hybrid_not_canonical_enc",
    "hybrid_short_share",
    "hybrid_uppercase",
    "hybrid_x25519_arg",
];

/// One vector: its header keys and the age file.
struct Vector {
    name: String,
    keys: BTreeMap<String, Vec<String>>,
    file: Vec<u8>,
}

impl Vector {
    fn read(name: &str) -> Vector {
        let bytes = read(&fixtures().join("vectors/age").join(name));
        let end = bytes
            .windows(2)
            .position(|w| w == b"\n\n")
            .unwrap_or_else(|| panic!("{name}: no empty line"));
        let header = String::from_utf8(bytes[..end].to_vec()).expect("UTF-8 header");
        let mut keys: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for line in header.lines() {
            let (key, value) = line.split_once(": ").unwrap_or((line, ""));
            keys.entry(key.to_owned())
                .or_default()
                .push(value.to_owned());
        }
        let mut file = bytes[end + 2..].to_vec();
        if let Some(compression) = keys.get("compressed") {
            assert_eq!(compression, &["zlib"], "{name}");
            file = miniz_oxide::inflate::decompress_to_vec_zlib(&file)
                .unwrap_or_else(|e| panic!("{name}: zlib: {e:?}"));
        }
        Vector {
            name: name.to_owned(),
            keys,
            file,
        }
    }

    fn value(&self, key: &str) -> Option<&str> {
        self.keys
            .get(key)
            .and_then(|v| v.first())
            .map(String::as_str)
    }

    fn has(&self, key: &str) -> bool {
        self.keys.contains_key(key)
    }

    fn expect(&self) -> &str {
        self.value("expect")
            .unwrap_or_else(|| panic!("{}: no expect", self.name))
    }

    /// Gives the reason to skip the vector, or `None` if it applies.
    fn skip(&self) -> Option<Skip> {
        let x25519 = self.has("identity-bech32data");
        if self.has("armored") {
            Some(Skip::Armor)
        } else if self.has("identity") {
            Some(Skip::Hybrid)
        } else if self.has("passphrase") && !x25519 {
            Some(Skip::Passphrase)
        } else {
            None
        }
    }

    /// The identities of the reader: each X25519 identity of the header, or
    /// one new identity if the header has none.
    fn identities(&self) -> Vec<Identity> {
        match self.keys.get("identity-bech32data") {
            Some(data) => data.iter().map(|d| identity(d)).collect(),
            None => vec![Identity::generate().expect("generate")],
        }
    }

    /// The hybrid identities of the reader: each hybrid identity of the
    /// header, or one new identity if the header has none. The identity
    /// lines stay in memory, and no message prints them.
    fn hybrid_identities(&self) -> Vec<hybrid::Identity> {
        match self.keys.get("identity") {
            Some(lines) => lines.iter().map(|l| hybrid_identity(l)).collect(),
            None => vec![hybrid::Identity::generate().expect("generate")],
        }
    }

    /// Tells if the vector is in the hybrid list: a binary file with only
    /// hybrid identities, or with no key at all.
    fn in_hybrid_list(&self) -> bool {
        !self.has("armored") && !self.has("identity-bech32data") && !self.has("passphrase")
    }

    /// Tells if the vector is in the both-types list: a binary file with an
    /// X25519 and a hybrid identity.
    fn in_both_list(&self) -> bool {
        !self.has("armored") && self.has("identity-bech32data") && self.has("identity")
    }
}

fn vector_names() -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(fixtures().join("vectors/age"))
        .expect("read vectors/age")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .filter(|n| !NOT_VECTORS.contains(&n.as_str()))
        .collect();
    names.sort();
    names
}

/// Gives the X25519 list of `fixtures/vectors/README.md`.
fn readme_x25519_list() -> Vec<String> {
    readme_list("apply to X25519 keys")
}

/// Gives the list of `fixtures/vectors/README.md` whose heading holds
/// `heading`.
fn readme_list(heading: &str) -> Vec<String> {
    let readme = read_text(&fixtures().join("vectors/README.md"));
    let mut in_list = false;
    let mut names = Vec::new();
    for line in readme.lines() {
        if line.starts_with("## ") {
            in_list = line.contains(heading);
        } else if in_list
            && let Some(name) = line.strip_prefix("- `").and_then(|l| l.strip_suffix('`'))
        {
            names.push(name.to_owned());
        }
    }
    names.sort();
    names
}

/// Checks one vector with its X25519 identities and gives its class.
fn check(vector: &Vector) -> &'static str {
    check_outcome(vector, decrypt_with(&vector.file, &vector.identities()))
}

/// Checks the outcome of one vector and gives its class.
fn check_outcome(vector: &Vector, outcome: Outcome) -> &'static str {
    let name = &vector.name;
    let class = outcome.class();
    assert_eq!(class, vector.expect(), "{name}: {}", summary(&outcome));
    let payload = vector.value("payload");
    match &outcome {
        Outcome::Success(plaintext) => {
            assert_eq!(Some(sha256_hex(plaintext).as_str()), payload, "{name}");
        }
        Outcome::PayloadFailure(partial, _) => {
            // The Go test checks the digest of the bytes before the error.
            if let Some(payload) = payload {
                assert_eq!(sha256_hex(partial), payload, "{name}: partial payload");
            }
        }
        _ => {}
    }
    class
}

fn summary(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Success(p) => format!("success with {} bytes", p.len()),
        Outcome::PayloadFailure(p, reason) => format!("{reason:?} after {} bytes", p.len()),
        other => format!("{other:?}"),
    }
}

#[test]
fn test_each_x25519_vector_gives_its_expected_class() {
    let mut ran = Vec::new();
    let mut classes: BTreeMap<&str, usize> = BTreeMap::new();
    let mut skipped: BTreeMap<Skip, usize> = BTreeMap::new();
    let mut hybrid = Vec::new();
    let names = vector_names();
    for name in &names {
        let vector = Vector::read(name);
        match vector.skip() {
            Some(reason) => {
                *skipped.entry(reason).or_default() += 1;
                if reason == Skip::Hybrid {
                    hybrid.push(name.as_str());
                }
                if reason == Skip::Armor {
                    assert!(name.starts_with("armor_"), "{name}");
                }
                if reason == Skip::Passphrase {
                    assert!(name.starts_with("scrypt"), "{name}");
                }
            }
            None => {
                *classes.entry(check(&vector)).or_default() += 1;
                ran.push(name.clone());
            }
        }
    }
    assert_eq!(
        ran,
        readme_x25519_list(),
        "the README list of X25519 vectors"
    );
    assert_eq!(hybrid, HYBRID, "the hybrid vectors");
    assert_eq!(names.len(), 143, "the vectors of the tree");
    assert_eq!(
        classes,
        BTreeMap::from([
            ("success", 14),
            ("HMAC failure", 1),
            ("header failure", 32),
            ("payload failure", 18),
            ("no match", 3),
        ]),
        "the classes of the X25519 vectors"
    );
    assert_eq!(
        skipped,
        BTreeMap::from([
            (Skip::Armor, 33),
            (Skip::Hybrid, 18),
            (Skip::Passphrase, 24),
        ]),
        "the skipped vectors"
    );
}

#[test]
fn test_each_hybrid_vector_gives_its_expected_class() {
    let mut ran = Vec::new();
    let mut classes: BTreeMap<&str, usize> = BTreeMap::new();
    for name in vector_names() {
        let vector = Vector::read(&name);
        if vector.in_hybrid_list() {
            let outcome = decrypt_with(&vector.file, &vector.hybrid_identities());
            *classes.entry(check_outcome(&vector, outcome)).or_default() += 1;
            ran.push(name);
        }
    }
    assert_eq!(
        ran,
        readme_list("apply to hybrid keys"),
        "the README list of hybrid vectors"
    );
    assert_eq!(
        classes,
        BTreeMap::from([("success", 4), ("header failure", 9), ("no match", 5),]),
        "the classes of the hybrid vectors"
    );
}

#[test]
fn test_each_both_types_vector_gives_its_expected_class() {
    let mut ran = Vec::new();
    for name in vector_names() {
        let vector = Vector::read(&name);
        if vector.in_both_list() {
            let x25519 = vector.identities();
            let hybrid = vector.hybrid_identities();
            let mut identities: Vec<&dyn envelope_age::Identity> = Vec::new();
            identities.extend(x25519.iter().map(|i| i as &dyn envelope_age::Identity));
            identities.extend(hybrid.iter().map(|i| i as &dyn envelope_age::Identity));
            let outcome = decrypt_with_any(&vector.file, &identities);
            assert_eq!(check_outcome(&vector, outcome), "header failure", "{name}");
            ran.push(name);
        }
    }
    assert_eq!(
        ran,
        readme_list("apply to both key types"),
        "the README list of both-types vectors"
    );
}

/// The vector `stream_three_chunks` has 3 chunks.
fn three_chunks() -> (Vec<u8>, Vec<Identity>, Vec<u8>) {
    let vector = Vector::read("stream_three_chunks");
    let Outcome::Success(plaintext) = decrypt_with(&vector.file, &vector.identities()) else {
        panic!("stream_three_chunks does not decrypt");
    };
    assert!(plaintext.len() > 2 * 64 * 1024, "three chunks");
    let ids = vector.identities();
    (vector.file, ids, plaintext)
}

/// I-1: a bit flip in chunk 2 of 3 gives exactly the bytes of chunk 1.
#[test]
fn test_bit_flip_in_chunk_2_of_3_gives_exactly_chunk_1() {
    let (mut file, ids, plaintext) = three_chunks();
    let last_chunk = plaintext.len() - 2 * 64 * 1024 + 16;
    let chunk_2 = file.len() - last_chunk - (64 * 1024 + 16);
    file[chunk_2 + 100] ^= 0x10;
    let Outcome::PayloadFailure(got, reason) = decrypt_with(&file, &ids) else {
        panic!("want a payload failure");
    };
    assert_eq!(reason, Some(PayloadError::Chunk));
    assert!(
        got == plaintext[..64 * 1024],
        "{} bytes came out",
        got.len()
    );
}
