//! The decryption of a file with one identity.
//!
//! The Go source is `Decrypt` and `decryptHdr` of `age.go` of
//! `filippo.io/age` v1.3.1. The Go function tries a list of identities. This
//! function takes exactly one identity (AD-3). The caller tries the next
//! identity when the result is [`DecryptError::NoMatch`].

use std::io::Read;

use crate::error::{DecryptError, HeaderError, UnwrapError};
use crate::format::{Header, Stanza};
use crate::primitives::{self, FileKey, PAYLOAD_NONCE_SIZE};
use crate::stream::{Source, StreamReader};

/// The type of an scrypt stanza.
const SCRYPT_TAG: &str = "scrypt";

/// A key that can unwrap the file key from a stanza of its type.
///
/// The X25519 and the hybrid identities of this crate implement the trait.
/// A test can implement it for an identity that counts its calls or that
/// fails.
pub trait Identity {
    /// Gives the file key of the first stanza that this identity opens.
    ///
    /// # Errors
    ///
    /// Gives [`UnwrapError::NoMatch`] if no stanza is for this identity. The
    /// caller then tries the next identity. Gives [`UnwrapError::Invalid`]
    /// for a stanza of the type of the identity that is not valid. The
    /// caller then stops.
    fn unwrap(&self, stanzas: &[Stanza]) -> Result<FileKey, UnwrapError>;
}

/// Reads the header of the age file in `src` and unwraps the file key with
/// `identity`. Gives a reader of the plaintext.
///
/// The function checks the header MAC before it gives the reader. The
/// reader checks the tag of each payload chunk before it gives the bytes of
/// that chunk (I-1).
///
/// # Errors
///
/// - [`DecryptError::Header`] for a header that is not valid, an scrypt
///   stanza, or a payload with no full payload nonce.
/// - [`DecryptError::NoMatch`] if `identity` opens no stanza.
/// - [`DecryptError::InvalidStanza`] if a stanza for `identity` is not valid.
/// - [`DecryptError::Mac`] if the header MAC is not correct.
/// - [`DecryptError::Read`] for an I/O error of `src`.
pub fn decrypt<R: Read>(
    mut src: R,
    identity: &dyn Identity,
) -> Result<StreamReader<R>, DecryptError> {
    let (header, rest) = Header::parse(&mut src)?;
    // Envelope has no passphrase. The specification refuses an scrypt
    // stanza for a reader with no passphrase. The Go library refuses it only
    // when the reader has a passphrase.
    if header.stanzas.iter().any(|s| s.tag == SCRYPT_TAG) {
        return Err(HeaderError::Scrypt.into());
    }
    let file_key = identity
        .unwrap(&header.stanzas)
        .map_err(|error| match error {
            UnwrapError::NoMatch => DecryptError::NoMatch,
            UnwrapError::Invalid(reason) => DecryptError::InvalidStanza(reason),
            UnwrapError::Plugin(error) => DecryptError::Plugin(error),
        })?;
    primitives::verify_header_mac(&file_key, &header)?;

    let mut payload = Source::new(rest, src);
    let mut nonce = [0u8; PAYLOAD_NONCE_SIZE];
    let n = payload.read_full(&mut nonce).map_err(DecryptError::Read)?;
    if n < PAYLOAD_NONCE_SIZE {
        return Err(HeaderError::Nonce.into());
    }
    let key = primitives::payload_key(&file_key, &nonce);
    Ok(StreamReader::new(&key, payload))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::io;

    use super::*;
    use crate::error::{InvalidStanza, PayloadError, PluginClass, PluginError};
    use crate::testkit::{other_stanza, plaintext, seal_file};

    const FILE_KEY: [u8; 16] = [0x5a; 16];

    /// An identity that records each call and gives a fixed answer.
    struct Fake {
        answer: Result<[u8; 16], UnwrapError>,
        calls: RefCell<Vec<Vec<Stanza>>>,
    }

    impl Fake {
        fn new(answer: Result<[u8; 16], UnwrapError>) -> Fake {
            Fake {
                answer,
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl Identity for Fake {
        fn unwrap(&self, stanzas: &[Stanza]) -> Result<FileKey, UnwrapError> {
            self.calls.borrow_mut().push(stanzas.to_vec());
            self.answer.clone().map(|key| FileKey::new(&key))
        }
    }

    fn stanzas() -> Vec<Stanza> {
        let mut second = other_stanza();
        second.tag = "second".to_owned();
        vec![other_stanza(), second]
    }

    fn read_all(file: &[u8], identity: &dyn Identity) -> Result<Vec<u8>, DecryptError> {
        let mut out = Vec::new();
        decrypt(file, identity)?
            .read_to_end(&mut out)
            .expect("payload");
        Ok(out)
    }

    #[test]
    fn test_decrypt_gives_the_plaintext() {
        for len in [0, 1, 70_000, 200_000] {
            let want = plaintext(len);
            let file = seal_file(&FILE_KEY, stanzas(), &want);
            let got = read_all(&file, &Fake::new(Ok(FILE_KEY))).expect("decrypt");
            assert!(got == want, "{len}: the plaintext differs");
        }
    }

    #[test]
    fn test_decrypt_calls_the_identity_one_time_with_each_stanza() {
        let file = seal_file(&FILE_KEY, stanzas(), b"x");
        let identity = Fake::new(Ok(FILE_KEY));
        decrypt(&file[..], &identity).expect("decrypt");
        assert_eq!(*identity.calls.borrow(), [stanzas()]);
    }

    #[test]
    fn test_decrypt_no_match_is_no_match() {
        let file = seal_file(&FILE_KEY, stanzas(), b"x");
        let error = decrypt(&file[..], &Fake::new(Err(UnwrapError::NoMatch))).expect_err("refused");
        assert!(error.is_no_match(), "{error:?}");
    }

    #[test]
    fn test_decrypt_invalid_stanza_is_invalid_stanza() {
        let file = seal_file(&FILE_KEY, stanzas(), b"x");
        let identity = Fake::new(Err(UnwrapError::Invalid(InvalidStanza::ShareLength)));
        assert!(matches!(
            decrypt(&file[..], &identity),
            Err(DecryptError::InvalidStanza(InvalidStanza::ShareLength))
        ));
    }

    #[test]
    fn test_decrypt_plugin_error_is_the_plugin_error() {
        let file = seal_file(&FILE_KEY, stanzas(), b"x");
        let error = PluginError::new(PluginClass::Failed, "envtest", "no card");
        let identity = Fake::new(Err(UnwrapError::Plugin(error.clone())));
        match decrypt(&file[..], &identity) {
            Err(DecryptError::Plugin(got)) => assert_eq!(got, error),
            other => panic!("want the plugin error, got {other:?}"),
        }
    }

    #[test]
    fn test_decrypt_wrong_file_key_is_bad_mac() {
        let file = seal_file(&FILE_KEY, stanzas(), b"x");
        let mut key = FILE_KEY;
        key[15] ^= 1;
        assert!(matches!(
            decrypt(&file[..], &Fake::new(Ok(key))),
            Err(DecryptError::Mac)
        ));
    }

    #[test]
    fn test_decrypt_changed_header_is_bad_mac() {
        let file = seal_file(&FILE_KEY, stanzas(), b"x");
        // Change a stanza argument from "a" to "b", and one bit of the MAC.
        let text = String::from_utf8_lossy(&file);
        let arg = text.find("-> other a").expect("stanza") + "-> other ".len();
        let mac = text.find("--- ").expect("MAC line") + 4;
        for (at, to) in [(arg, b'b'), (mac, file[mac] ^ 0x01)] {
            let mut changed = file.clone();
            changed[at] = to;
            assert!(
                matches!(
                    decrypt(&changed[..], &Fake::new(Ok(FILE_KEY))),
                    Err(DecryptError::Mac)
                ),
                "{at}"
            );
        }
    }

    #[test]
    fn test_decrypt_scrypt_stanza_is_refused_before_the_identity() {
        // The scrypt stanza after the other stanza, before it, and alone.
        for at in [1, 0] {
            for alone in [false, true] {
                let mut with_scrypt = stanzas();
                with_scrypt[at].tag = "scrypt".to_owned();
                if alone {
                    with_scrypt.retain(|s| s.tag == "scrypt");
                }
                let file = seal_file(&FILE_KEY, with_scrypt, b"x");
                let identity = Fake::new(Ok(FILE_KEY));
                assert!(
                    matches!(
                        decrypt(&file[..], &identity),
                        Err(DecryptError::Header(HeaderError::Scrypt))
                    ),
                    "{at} {alone}"
                );
                assert!(identity.calls.borrow().is_empty());
            }
        }
        // Only the exact type is scrypt.
        let mut upper = stanzas();
        upper[1].tag = "Scrypt".to_owned();
        let file = seal_file(&FILE_KEY, upper, b"x");
        assert!(decrypt(&file[..], &Fake::new(Ok(FILE_KEY))).is_ok());
    }

    #[test]
    fn test_decrypt_bad_header_does_not_call_the_identity() {
        let identity = Fake::new(Ok(FILE_KEY));
        assert!(matches!(
            decrypt(&b"age-encryption.org/v2\n"[..], &identity),
            Err(DecryptError::Header(HeaderError::Intro))
        ));
        assert!(identity.calls.borrow().is_empty());
    }

    #[test]
    fn test_decrypt_short_nonce_is_a_header_failure() {
        let file = seal_file(&FILE_KEY, stanzas(), b"");
        let header_len = file.len() - PAYLOAD_NONCE_SIZE - 16;
        for len in [header_len, header_len + 1, header_len + 15] {
            assert!(
                matches!(
                    decrypt(&file[..len], &Fake::new(Ok(FILE_KEY))),
                    Err(DecryptError::Header(HeaderError::Nonce))
                ),
                "{len}"
            );
        }
        // A full nonce and no chunk is a payload failure.
        let mut stream =
            decrypt(&file[..header_len + 16], &Fake::new(Ok(FILE_KEY))).expect("header");
        let error = stream.read_to_end(&mut Vec::new()).expect_err("no chunk");
        assert_eq!(PayloadError::of(&error), Some(PayloadError::Truncated));
    }

    /// A reader that gives at most 7 bytes for each read, so that the nonce
    /// and the chunks come in many parts.
    struct Small<'a>(&'a [u8]);

    impl Read for Small<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(7);
            self.0.read(&mut buf[..n])
        }
    }

    #[test]
    fn test_decrypt_reader_of_small_reads_gives_the_plaintext() {
        let want = plaintext(70_000);
        let file = seal_file(&FILE_KEY, stanzas(), &want);
        let mut got = Vec::new();
        decrypt(Small(&file), &Fake::new(Ok(FILE_KEY)))
            .expect("decrypt")
            .read_to_end(&mut got)
            .expect("payload");
        assert!(got == want, "the plaintext differs");
    }

    /// A reader that gives its bytes and then an error.
    struct Broken<'a>(&'a [u8]);

    impl Read for Broken<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.0.is_empty() {
                return Err(io::Error::other("disk"));
            }
            self.0.read(buf)
        }
    }

    #[test]
    fn test_decrypt_read_error_in_the_nonce_is_a_read_error() {
        let file = seal_file(&FILE_KEY, stanzas(), b"");
        let header_len = file.len() - PAYLOAD_NONCE_SIZE - 16;
        let result = decrypt(Broken(&file[..header_len + 3]), &Fake::new(Ok(FILE_KEY)));
        match result {
            Err(DecryptError::Read(error)) => assert_eq!(error.to_string(), "disk"),
            other => panic!("want a read error, got {other:?}"),
        }
    }
}
