//! Helpers of the decryption tests: the fixture paths, the identities in
//! split form, and the class of a decryption result.
//!
//! A fixture holds an identity as the bech32 data part only. The helpers
//! assemble the identity line at run time, so no tracked file holds a native
//! identity line (`fixtures/README.md`).
#![allow(
    dead_code,
    reason = "each test binary uses a different part of the helpers"
)]

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use envelope_age::x25519::Identity;
use envelope_age::{DecryptError, PayloadError, decrypt, hybrid};
use sha2::{Digest, Sha256};

/// The human-readable part of an identity string. The line adds the
/// separator `1` and the data part.
const IDENTITY_HRP: &str = "AGE-SECRET-KEY-";

pub fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

pub fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

pub fn read_text(path: &Path) -> String {
    String::from_utf8(read(path)).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Parses an identity from the bech32 data part of its line.
pub fn identity(data: &str) -> Identity {
    format!("{IDENTITY_HRP}1{}", data.trim_end())
        .parse()
        .unwrap_or_else(|e| panic!("identity: {e}"))
}

/// Reads the identity of a `<prefix>identity.bech32data` file.
pub fn identity_file(path: &Path) -> Identity {
    identity(&read_text(path))
}

/// Gives the hybrid identity of the first line of `text` that is not a
/// comment and not empty, as in an identity file of `age-keygen -pq`.
pub fn hybrid_identity(text: &str) -> hybrid::Identity {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .expect("an identity line")
        .parse()
        .unwrap_or_else(|e| panic!("hybrid identity: {e}"))
}

/// Reads the hybrid identity of an identity file of `age-keygen -pq`.
pub fn hybrid_identity_file(path: &Path) -> hybrid::Identity {
    hybrid_identity(&read_text(path))
}

/// Gives the lowercase hex of the SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The class of a decryption result, in the words of the `expect` key of the
/// age vectors.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The header and each chunk are valid. It holds the plaintext.
    Success(Vec<u8>),
    /// The header MAC is not correct.
    HmacFailure,
    /// Each other refusal of the header.
    HeaderFailure(String),
    /// The reader refused the payload. It holds the bytes before the error
    /// and the reason.
    PayloadFailure(Vec<u8>, Option<PayloadError>),
    /// No identity opens a stanza.
    NoMatch,
}

impl Outcome {
    /// Gives the words of the `expect` key.
    pub fn class(&self) -> &'static str {
        match self {
            Outcome::Success(_) => "success",
            Outcome::HmacFailure => "HMAC failure",
            Outcome::HeaderFailure(_) => "header failure",
            Outcome::PayloadFailure(..) => "payload failure",
            Outcome::NoMatch => "no match",
        }
    }
}

/// Decrypts `file` with each identity in sequence until one matches, as
/// `envelope-key` does (AD-3), and reads the full payload.
pub fn decrypt_with<I: envelope_age::Identity>(file: &[u8], identities: &[I]) -> Outcome {
    let dyns: Vec<&dyn envelope_age::Identity> = identities
        .iter()
        .map(|i| i as &dyn envelope_age::Identity)
        .collect();
    decrypt_with_any(file, &dyns)
}

/// Does [`decrypt_with`] for identities of different types.
pub fn decrypt_with_any(file: &[u8], identities: &[&dyn envelope_age::Identity]) -> Outcome {
    for &identity in identities {
        let mut stream = match decrypt(file, identity) {
            Ok(stream) => stream,
            Err(DecryptError::NoMatch) => continue,
            Err(DecryptError::Mac) => return Outcome::HmacFailure,
            Err(error) => return Outcome::HeaderFailure(error.to_string()),
        };
        let mut out = Vec::new();
        return match stream.read_to_end(&mut out) {
            Ok(_) => Outcome::Success(out),
            Err(error) => Outcome::PayloadFailure(out, PayloadError::of(&error)),
        };
    }
    Outcome::NoMatch
}
