//! The hybrid keys of age: the recipient and the identity, and their strings.
//!
//! The Go source is `pq.go` of `filippo.io/age` v1.3.1. The KEM is
//! MLKEM768-X25519, and the private module `hpke` has its HPKE base mode.
//!
//! A recipient string is the lowercase bech32 string of the 1216-byte public
//! key with the human-readable part `age1pq`. An identity string is the
//! uppercase bech32 string of the 32-byte seed with the human-readable part
//! `AGE-SECRET-KEY-PQ-`. The bech32 checksum has no length limit, because a
//! recipient string has 1959 characters. Each parser compares the
//! human-readable part with its case, as the Go parsers do.
//!
//! The recipient wraps the file key into an `mlkem768x25519` stanza, and the
//! identity unwraps the file key from it. The stanza has one argument, the
//! base64 of the 1120-byte `enc`. The body is the file key, sealed with HPKE
//! and the info `age-encryption.org/mlkem768x25519`. The recipient gives the
//! label `postquantum`. Thus [`seal_header`](crate::seal_header) refuses a mix
//! of a hybrid recipient and an X25519 recipient.

use core::fmt;
use core::str::FromStr;

use bech32::Hrp;
use zeroize::ZeroizeOnDrop;

use crate::Secret;
use crate::bech;
use crate::error::{
    EncryptError, InvalidStanza, KeyError, Malformed, POSTQUANTUM_LABEL, UnwrapError,
};
use crate::format::{self, Stanza};
use crate::hpke::{self, AGE_INFO, PUBLIC_KEY_SIZE, SEED_SIZE};
use crate::primitives::{FILE_KEY_SIZE, FileKey, TAG_SIZE};

/// The type of a hybrid stanza.
const STANZA_TAG: &str = "mlkem768x25519";

/// The human-readable part of a recipient string.
const RECIPIENT_HRP: Hrp = Hrp::parse_unchecked("age1pq");

/// The human-readable part of an identity string.
const IDENTITY_HRP: Hrp = Hrp::parse_unchecked("AGE-SECRET-KEY-PQ-");

// The identity clears its seed on drop only if the type of its field does
// (AD-6). The module `hpke` checks the fields of the private key in the same
// way. With a field type that does not clear on drop, this item does not
// compile.
const _: fn(&Identity) = |identity| {
    fn clears_on_drop<T: ZeroizeOnDrop>(_: &T) {}
    clears_on_drop(&identity.seed);
};

/// Gives the hybrid reason for a reason of the bech32 decoder. A key of a
/// wrong length is not a valid hybrid key, as in Go.
fn hybrid_reason(reason: Malformed) -> Malformed {
    match reason {
        Malformed::KeyLength => Malformed::HybridKey,
        other => other,
    }
}

/// A hybrid public key. Files that are encrypted to it can be decrypted with
/// the matching [`Identity`].
///
/// The recipient gives the label `postquantum`. Thus it cannot be mixed with
/// an X25519 recipient in one file, because the file key is then not safe
/// from a quantum computer.
///
/// Two recipients are equal if their 1216 bytes are equal.
#[derive(Debug, Clone)]
pub struct Recipient {
    public: hpke::PublicKey,
}

impl PartialEq for Recipient {
    fn eq(&self, other: &Recipient) -> bool {
        self.public.to_bytes() == other.public.to_bytes()
    }
}

impl Eq for Recipient {}

impl FromStr for Recipient {
    type Err = KeyError;

    /// Parses a recipient string. This is `ParseHybridRecipient` of the Go
    /// library.
    ///
    /// # Errors
    ///
    /// Gives [`KeyError::MalformedRecipient`] for a string that is not a
    /// lowercase bech32 string with the human-readable part `age1pq`, and
    /// with [`Malformed::HybridKey`] for a key that is not valid.
    fn from_str(s: &str) -> Result<Recipient, KeyError> {
        let mut bytes = vec![0u8; PUBLIC_KEY_SIZE];
        bech::decode_key(s, RECIPIENT_HRP, &mut bytes)
            .map_err(|reason| KeyError::MalformedRecipient(hybrid_reason(reason)))?;
        let public = hpke::PublicKey::from_bytes(&bytes)
            .map_err(|_| KeyError::MalformedRecipient(Malformed::HybridKey))?;
        Ok(Recipient { public })
    }
}

impl Recipient {
    /// Wraps `file_key` with the encapsulation randomness from `fill`. Only
    /// tests use it.
    #[cfg(test)]
    fn wrap_with(
        &self,
        file_key: &FileKey,
        fill: impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error>,
    ) -> Result<Stanza, EncryptError> {
        to_stanza(hpke::seal_with(
            &self.public,
            AGE_INFO,
            file_key.as_bytes(),
            fill,
        ))
    }
}

/// Gives the stanza of a result of the HPKE seal, as
/// `HybridRecipient.WrapWithLabels` of Go does.
fn to_stanza(sealed: Result<(Vec<u8>, Vec<u8>), hpke::Error>) -> Result<Stanza, EncryptError> {
    let (enc, body) = sealed.map_err(|error| match error {
        hpke::Error::LowOrderPoint => EncryptError::HybridLowOrderPoint,
        hpke::Error::Random(error) => EncryptError::Random(error),
        // The public key is valid since its parse, and a seal reads no enc
        // and opens no ciphertext.
        other => unreachable!("seal gives no {other:?}"),
    })?;
    Ok(Stanza {
        tag: STANZA_TAG.to_owned(),
        args: vec![format::encode(&enc)],
        body,
    })
}

impl crate::Recipient for Recipient {
    /// Gives one `mlkem768x25519` stanza and the label `postquantum`. The
    /// randomness comes from the random source of the system (AD-15).
    ///
    /// # Errors
    ///
    /// Gives [`EncryptError::HybridLowOrderPoint`] for a recipient with a
    /// low-order X25519 key, and [`EncryptError::Random`] if the random
    /// source fails.
    fn wrap(&self, file_key: &FileKey) -> Result<(Vec<Stanza>, Vec<String>), EncryptError> {
        let stanza = to_stanza(hpke::seal(&self.public, AGE_INFO, file_key.as_bytes()))?;
        Ok((vec![stanza], vec![POSTQUANTUM_LABEL.to_owned()]))
    }
}

impl fmt::Display for Recipient {
    /// Writes the recipient string, as `String` of the Go library does.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        bech::write_lower(f, RECIPIENT_HRP, &self.public.to_bytes())
    }
}

/// A hybrid secret key. It decrypts the files that are encrypted to its
/// [`Recipient`].
///
/// The identity holds the 32-byte seed for its string form, and the keys
/// that the seed gives. It is a secret (AD-6). It has no `Clone`. Its `Debug`
/// output shows no key byte. The seed and the keys are cleared when the
/// identity is dropped.
///
/// The ML-KEM and the curve crates take a seed and a scalar by value. Thus a
/// parse or a generation leaves copies of them on the stack, and nothing
/// clears them. The module `hpke` lists them.
///
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<envelope_age::hybrid::Identity>();
/// ```
pub struct Identity {
    seed: Secret<[u8; SEED_SIZE]>,
    key: hpke::PrivateKey,
}

impl Identity {
    /// Makes a new identity from 32 bytes of the random source of the system
    /// (AD-15). This is `GenerateHybridIdentity` of the Go library.
    ///
    /// # Errors
    ///
    /// Gives [`KeyError::Random`] if the random source fails. The random
    /// source of Go cannot fail, so Go has no such error.
    pub fn generate() -> Result<Identity, KeyError> {
        Identity::generate_with(getrandom::fill)
    }

    /// Makes a new identity from the bytes that `fill` writes.
    fn generate_with(
        fill: impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error>,
    ) -> Result<Identity, KeyError> {
        let mut seed = Secret::new([0u8; SEED_SIZE]);
        fill(seed.expose_mut()).map_err(KeyError::Random)?;
        Ok(Identity::from_seed(seed.expose()))
    }

    fn from_seed(seed: &[u8; SEED_SIZE]) -> Identity {
        Identity {
            seed: Secret::new(*seed),
            key: hpke::PrivateKey::from_seed(seed),
        }
    }

    /// Gives the recipient of the identity.
    pub fn to_recipient(&self) -> Recipient {
        Recipient {
            public: self.key.public_key(),
        }
    }

    /// Gives the identity string. This is `String` of the Go library.
    ///
    /// The string is a [`Secret`]. Its memory is cleared when it is dropped,
    /// and its `Debug` output shows no part of it.
    pub fn to_identity_string(&self) -> Secret<String> {
        bech::to_upper_secret(IDENTITY_HRP, self.seed.expose())
    }

    /// Unwraps the file key from one stanza, as `HybridIdentity.unwrap` of
    /// Go does, with its checks in the same sequence.
    fn unwrap_stanza(&self, stanza: &Stanza) -> Result<FileKey, UnwrapError> {
        if stanza.tag != STANZA_TAG {
            return Err(UnwrapError::NoMatch);
        }
        let invalid = UnwrapError::Invalid;
        let [enc] = stanza.args.as_slice() else {
            return Err(invalid(InvalidStanza::HybridArgumentCount));
        };
        let enc = format::decode(enc.as_bytes()).ok_or(invalid(InvalidStanza::EncEncoding))?;
        if stanza.body.len() != FILE_KEY_SIZE + TAG_SIZE {
            return Err(invalid(InvalidStanza::HybridBodyLength));
        }
        let opened =
            hpke::open(&self.key, &enc, AGE_INFO, &stanza.body).map_err(|error| match error {
                hpke::Error::EncSize => invalid(InvalidStanza::EncLength),
                hpke::Error::LowOrderPoint => invalid(InvalidStanza::HybridLowOrderShare),
                // ML-KEM rejects implicitly, so a stanza for another
                // identity fails at the AEAD. Open gives no other error.
                hpke::Error::Open
                | hpke::Error::PublicKeySize
                | hpke::Error::PublicKey
                | hpke::Error::Random(_) => UnwrapError::NoMatch,
            })?;
        let file_key = <&[u8; FILE_KEY_SIZE]>::try_from(opened.expose())
            .expect("a body of 32 bytes opens to 16 bytes");
        Ok(FileKey::new(file_key))
    }
}

impl crate::Identity for Identity {
    /// Gives the file key of the first `mlkem768x25519` stanza that this
    /// identity opens. A stanza of a different type, and a stanza that the
    /// identity cannot open, give no error: the identity tries the next
    /// stanza.
    ///
    /// # Errors
    ///
    /// Gives [`UnwrapError::NoMatch`] if the identity opens no stanza. Gives
    /// [`UnwrapError::Invalid`] for the first `mlkem768x25519` stanza with a
    /// wrong argument count, an `enc` that is not canonical base64 or not
    /// 1120 bytes, a body that is not 32 bytes, or a low-order X25519 share.
    fn unwrap(&self, stanzas: &[Stanza]) -> Result<FileKey, UnwrapError> {
        for stanza in stanzas {
            match self.unwrap_stanza(stanza) {
                Err(UnwrapError::NoMatch) => {}
                result => return result,
            }
        }
        Err(UnwrapError::NoMatch)
    }
}

impl FromStr for Identity {
    type Err = KeyError;

    /// Parses an identity string. This is `ParseHybridIdentity` of the Go
    /// library.
    ///
    /// # Errors
    ///
    /// Gives [`KeyError::MalformedSecretKey`] for a string that is not an
    /// uppercase bech32 string with the human-readable part
    /// `AGE-SECRET-KEY-PQ-`, and with [`Malformed::HybridKey`] for a seed
    /// that is not 32 bytes. The error holds no part of the string.
    fn from_str(s: &str) -> Result<Identity, KeyError> {
        let mut seed = Secret::new([0u8; SEED_SIZE]);
        bech::decode_key(s, IDENTITY_HRP, seed.expose_mut())
            .map_err(|reason| KeyError::MalformedSecretKey(hybrid_reason(reason)))?;
        Ok(Identity::from_seed(seed.expose()))
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
