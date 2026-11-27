//! Fuzzes the age header parser through `decrypt`.
//!
//! The target gives each input to `decrypt` with two identities:
//!
//! - An identity that matches no stanza. The parser, the scrypt rule and the
//!   call of the identity run. A header that parses gives `NoMatch`.
//! - An X25519 identity that the target makes one time. The X25519 unwrap
//!   also runs on each stanza of the input. The checks of the unwrap that an
//!   input can reach do not depend on the key.
//!
//! No input can cause a panic. With the first identity, the result is a
//! header error, a read error or `NoMatch`, and never a stream.
#![no_main]

use std::io::Read;
use std::sync::OnceLock;

use envelope_age::x25519;
use envelope_age::{DecryptError, FileKey, Identity, Stanza, UnwrapError, decrypt};
use libfuzzer_sys::fuzz_target;

/// An identity that matches no stanza. It checks the stanzas that the parser
/// gives.
struct NoMatch;

impl Identity for NoMatch {
    fn unwrap(&self, stanzas: &[Stanza]) -> Result<FileKey, UnwrapError> {
        assert!(!stanzas.is_empty(), "the parser gave a header with no stanza");
        for stanza in stanzas {
            for arg in std::iter::once(&stanza.tag).chain(&stanza.args) {
                assert!(
                    !arg.is_empty() && arg.bytes().all(|b| (33..=126).contains(&b)),
                    "the parser gave an argument that is not valid"
                );
            }
            assert_ne!(stanza.tag, "scrypt", "the scrypt rule did not apply");
        }
        Err(UnwrapError::NoMatch)
    }
}

/// The X25519 identity of the target.
fn x25519_identity() -> &'static x25519::Identity {
    static IDENTITY: OnceLock<x25519::Identity> = OnceLock::new();
    IDENTITY.get_or_init(|| x25519::Identity::generate().expect("the random source works"))
}

fuzz_target!(|data: &[u8]| {
    match decrypt(data, &NoMatch) {
        Err(DecryptError::NoMatch | DecryptError::Header(_) | DecryptError::Read(_)) => {}
        Err(error) => panic!("unexpected error class: {error:?}"),
        Ok(_) => panic!("a stream with no file key"),
    }
    if let Ok(mut stream) = decrypt(data, x25519_identity()) {
        let _ = stream.read_to_end(&mut Vec::new());
    }
});
