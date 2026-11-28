//! The ported cases of `recipients_test.go` for the native set of one
//! identity: the set that a v1 split encrypts to.

use std::io::Read;

use super::*;
use crate::identity::Identity;

fn decrypt(file: &[u8], identity: &Identity) -> Vec<u8> {
    let mut out = Vec::new();
    envelope_crypt::open(file, identity.age())
        .expect("the header")
        .read_to_end(&mut out)
        .expect("the payload");
    out
}

// TestNewRecipientSet: the set of one identity holds the recipient string of
// the identity, one time.
#[test]
fn test_from_identity_holds_the_recipient_string() {
    let identity = Identity::generate().expect("generate");
    let set = RecipientSet::from_identity(&identity).expect("the set");
    assert_eq!(
        set.strings(),
        [identity.recipient_string().expect("recipient")]
    );
    assert_eq!(
        format!("{set:?}"),
        format!("RecipientSet {{ strings: {:?} }}", set.strings())
    );
}

// An identity with no recipient string gives the Go error, and no set.
#[test]
fn test_from_identity_with_no_recipient_gives_the_go_error() {
    struct Never;
    impl envelope_age::Identity for Never {
        fn unwrap(
            &self,
            _: &[envelope_age::Stanza],
        ) -> Result<envelope_age::FileKey, envelope_age::UnwrapError> {
            Err(envelope_age::UnwrapError::NoMatch)
        }
    }
    let error = RecipientSet::from_identity(&Identity::from_double(Never)).expect_err("none");
    assert!(matches!(error, Error::NoNativeRecipient), "{error:?}");
}

// The two steps of a split encrypt to the identity, into a buffer of the
// exact length.
#[test]
fn test_seal_encrypts_to_the_identity() {
    let identity = Identity::generate().expect("generate");
    let set = RecipientSet::from_identity(&identity).expect("the set");
    let sealed = set.seal().expect("seal");
    let len = sealed.ciphertext_len(5);
    let mut buf = Vec::with_capacity(usize::try_from(len).expect("fits"));
    assert_eq!(
        sealed
            .encrypt_into(&mut buf, &b"hello"[..])
            .expect("encrypt"),
        len
    );
    assert_eq!(buf.capacity() as u64, len, "the buffer grew");
    assert_eq!(decrypt(&buf, &identity), b"hello");
    let other = Identity::generate().expect("generate");
    assert!(envelope_crypt::open(buf.as_slice(), other.age()).is_err());
}

// TestRecipientSetEncryptBytes: the manifest blob decrypts with the
// identity.
#[test]
fn test_encrypt_bytes_encrypts_to_the_identity() {
    let identity = Identity::generate().expect("generate");
    let set = RecipientSet::from_identity(&identity).expect("the set");
    let blob = set.encrypt_bytes(b"{\"version\":1}").expect("encrypt");
    assert_eq!(decrypt(&blob, &identity), b"{\"version\":1}");
}
