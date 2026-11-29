//! The file key and the uses of the primitive crates by the format.
//!
//! The Go source is `primitives.go` of `filippo.io/age` v1.3.1. Each
//! primitive comes from a crate (AD-2): `hkdf` and `sha2` derive the keys,
//! `hmac` computes the header MAC, and `chacha20poly1305` seals and opens a
//! wrapped file key and the payload chunks.

use core::fmt;

use chacha20poly1305::aead::inout::InOutBuf;
use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce, Tag};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::ZeroizeOnDrop;

use crate::Secret;
use crate::error::{DecryptError, InvalidStanza, UnwrapError};
use crate::format::{Header, MAC_SIZE};

/// The length of the file key.
pub(crate) const FILE_KEY_SIZE: usize = 16;

/// The length of a ChaCha20-Poly1305 key, and of each derived key.
pub(crate) const KEY_SIZE: usize = 32;

/// The length of a Poly1305 tag.
pub(crate) const TAG_SIZE: usize = 16;

/// The length of the payload nonce at the start of the payload.
pub(crate) const PAYLOAD_NONCE_SIZE: usize = 16;

/// The HKDF info of the header MAC key.
const HEADER_INFO: &[u8] = b"header";

/// The HKDF info of the payload key.
const PAYLOAD_INFO: &[u8] = b"payload";

// The file key clears its bytes on drop only if the type of its field does
// (AD-6). With a field type that does not clear on drop, this item does not
// compile.
const _: fn(&FileKey) = |key| {
    fn clears_on_drop<T: ZeroizeOnDrop>(_: &T) {}
    clears_on_drop(&key.0);
};

/// The 16-byte key of one file. A stanza holds it, wrapped for one
/// recipient.
///
/// The file key is a secret (AD-6). It has no `Clone`. Its `Debug` output
/// shows no byte. Its bytes are cleared when it is dropped.
///
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<envelope_age::FileKey>();
/// ```
///
/// The bytes are not public. Only the code of this crate reads them: the
/// wraps of the recipients, the MAC and payload keys, and the plugin module.
///
/// ```compile_fail
/// let key = envelope_age::FileKey::new(&[0; 16]);
/// let _ = key.as_bytes();
/// ```
pub struct FileKey(Secret<[u8; FILE_KEY_SIZE]>);

impl FileKey {
    /// Makes a file key from its bytes. An [`Identity`](crate::Identity)
    /// that unwraps a stanza in its own code gives the key with this
    /// function.
    pub fn new(bytes: &[u8; FILE_KEY_SIZE]) -> FileKey {
        FileKey(Secret::new(*bytes))
    }

    /// Gives the bytes of the key.
    pub(crate) fn as_bytes(&self) -> &[u8; FILE_KEY_SIZE] {
        self.0.expose()
    }
}

impl fmt::Debug for FileKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileKey").finish_non_exhaustive()
    }
}

/// Derives 32 bytes with HKDF-SHA256. The output is cleared on drop.
///
/// The `hkdf` crate 0.13 keeps the pseudorandom key and the expand block in
/// its own types, and it drops them with no clear. Thus a copy of each
/// derived key (the wrap key, the header MAC key and the payload key) and
/// of its pseudorandom key can stay in released memory. AD-2 requires this
/// crate, and its safe API has no other way.
pub(crate) fn hkdf_sha256(salt: Option<&[u8]>, ikm: &[u8], info: &[u8]) -> Secret<[u8; 32]> {
    let mut okm = Secret::new([0u8; KEY_SIZE]);
    Hkdf::<Sha256>::new(salt, ikm)
        .expand(info, okm.expose_mut())
        .expect("HKDF-SHA256 gives up to 8160 bytes, and this is 32");
    okm
}

/// Gives the HMAC-SHA256 of the encoded `header` up to and including `---`,
/// under the MAC key of `file_key`. The MAC clears its key on drop.
fn header_hmac(file_key: &FileKey, header: &Header) -> Hmac<Sha256> {
    let key = hkdf_sha256(None, file_key.as_bytes(), HEADER_INFO);
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key.expose())
        .expect("HMAC takes a key of each length");
    header.marshal_without_mac(|bytes| mac.update(bytes));
    mac
}

/// Computes the MAC of `header` under the MAC key of `file_key`, as
/// `headerMAC` of Go does.
pub(crate) fn header_mac(file_key: &FileKey, header: &Header) -> [u8; MAC_SIZE] {
    header_hmac(file_key, header).finalize().into_bytes().into()
}

/// Checks the MAC of `header` under the MAC key of `file_key`. The
/// comparison takes the same time for each MAC.
///
/// # Errors
///
/// Gives [`DecryptError::Mac`] if the MAC is not correct.
pub(crate) fn verify_header_mac(file_key: &FileKey, header: &Header) -> Result<(), DecryptError> {
    header_hmac(file_key, header)
        .verify_slice(&header.mac)
        .map_err(|_| DecryptError::Mac)
}

/// Derives the payload key from the file key and the payload nonce.
pub(crate) fn payload_key(
    file_key: &FileKey,
    nonce: &[u8; PAYLOAD_NONCE_SIZE],
) -> Secret<[u8; KEY_SIZE]> {
    hkdf_sha256(Some(nonce), file_key.as_bytes(), PAYLOAD_INFO)
}

/// Makes the AEAD of `key`. The AEAD clears its key on drop.
pub(crate) fn aead(key: &[u8; KEY_SIZE]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(key.into())
}

/// Encrypts `buf` in place under `nonce` and gives the tag.
pub(crate) fn seal_in_place(
    aead: &ChaCha20Poly1305,
    nonce: &[u8; 12],
    buf: &mut [u8],
) -> [u8; TAG_SIZE] {
    aead.encrypt_inout_detached(&Nonce::from(*nonce), &[], buf.into())
        .expect("ChaCha20-Poly1305 seals each buffer of less than 256 GiB")
        .into()
}

/// Seals `file_key` with `key` and the zero nonce, as `aeadEncrypt` of Go
/// does for a stanza body. Gives the 32-byte body.
///
/// The zero nonce is safe because each wrap key comes from a new ephemeral
/// key, so no key seals two messages.
pub(crate) fn seal_file_key(key: &[u8; KEY_SIZE], file_key: &FileKey) -> Vec<u8> {
    let mut body = Vec::with_capacity(FILE_KEY_SIZE + TAG_SIZE);
    body.extend_from_slice(file_key.as_bytes());
    let tag = seal_in_place(&aead(key), &[0; 12], &mut body);
    body.extend_from_slice(&tag);
    body
}

/// Opens `sealed`, the ciphertext and its tag, into `out` under `nonce`.
/// `out` has the length of the ciphertext.
///
/// The AEAD checks the tag before it writes to `out`, and `sealed` does not
/// change. Thus a caller can open `sealed` again with a different nonce.
///
/// # Errors
///
/// Gives `Err(())` if `sealed` is shorter than a tag, if `out` has the
/// wrong length, or if the tag is not correct.
pub(crate) fn open(
    aead: &ChaCha20Poly1305,
    nonce: &[u8; 12],
    sealed: &[u8],
    out: &mut [u8],
) -> Result<(), ()> {
    let split = sealed.len().checked_sub(TAG_SIZE).ok_or(())?;
    let (ciphertext, tag) = sealed.split_at(split);
    let tag = <&Tag>::try_from(tag).map_err(|_| ())?;
    let buffer = InOutBuf::new(ciphertext, out).map_err(|_| ())?;
    aead.decrypt_inout_detached(&Nonce::from(*nonce), &[], buffer, tag)
        .map_err(|_| ())
}

/// Opens a wrapped file key with `key` and the zero nonce, as `aeadDecrypt`
/// of Go does for a stanza body.
///
/// # Errors
///
/// Gives [`InvalidStanza::BodyLength`] for a body that is not 32 bytes, and
/// [`UnwrapError::NoMatch`] if the tag is not correct.
pub(crate) fn open_file_key(key: &[u8; KEY_SIZE], body: &[u8]) -> Result<FileKey, UnwrapError> {
    if body.len() != FILE_KEY_SIZE + TAG_SIZE {
        return Err(UnwrapError::Invalid(InvalidStanza::BodyLength));
    }
    let mut file_key = Secret::new([0u8; FILE_KEY_SIZE]);
    open(&aead(key), &[0; 12], body, file_key.expose_mut()).map_err(|()| UnwrapError::NoMatch)?;
    Ok(FileKey(file_key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{hex, seal};

    #[test]
    fn test_hkdf_sha256_gives_rfc_5869_case_1() {
        let ikm = [0x0b; 22];
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let okm = hkdf_sha256(Some(&salt), &ikm, &info);
        assert_eq!(
            okm.expose().as_slice(),
            hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf")
        );
    }

    #[test]
    fn test_hkdf_sha256_no_salt_is_zero_salt() {
        let zero = hkdf_sha256(Some(&[0; 32]), b"ikm", b"info");
        assert!(*hkdf_sha256(None, b"ikm", b"info").expose() == *zero.expose());
    }

    #[test]
    fn test_payload_key_uses_nonce_and_info() {
        let file_key = FileKey::new(&[7; FILE_KEY_SIZE]);
        let nonce = [9; PAYLOAD_NONCE_SIZE];
        let want = hkdf_sha256(Some(&nonce), &[7; FILE_KEY_SIZE], b"payload");
        assert!(*payload_key(&file_key, &nonce).expose() == *want.expose());
    }

    #[test]
    fn test_open_file_key_gives_the_key() {
        let key = [3; KEY_SIZE];
        let body = seal(&key, &[0; 12], &[5; FILE_KEY_SIZE]);
        let file_key = open_file_key(&key, &body).expect("open");
        assert!(*file_key.as_bytes() == [5; FILE_KEY_SIZE]);
    }

    #[test]
    fn test_open_file_key_wrong_key_is_no_match() {
        let body = seal(&[3; KEY_SIZE], &[0; 12], &[5; FILE_KEY_SIZE]);
        assert_eq!(
            open_file_key(&[4; KEY_SIZE], &body).map(|_| ()),
            Err(UnwrapError::NoMatch)
        );
    }

    #[test]
    fn test_open_file_key_wrong_body_length_is_invalid() {
        let key = [3; KEY_SIZE];
        for len in [0, 31, 33, 48] {
            let body = seal(&key, &[0; 12], &vec![5; len.max(TAG_SIZE) - TAG_SIZE]);
            let body = if len < TAG_SIZE { vec![0; len] } else { body };
            assert_eq!(
                open_file_key(&key, &body).map(|_| ()),
                Err(UnwrapError::Invalid(InvalidStanza::BodyLength)),
                "{len}"
            );
        }
    }

    #[test]
    fn test_open_keeps_sealed_and_checks_the_nonce() {
        let key = [1; KEY_SIZE];
        let sealed = seal(&key, &[2; 12], b"plain");
        let before = sealed.clone();
        let mut out = [0u8; 5];
        assert_eq!(open(&aead(&key), &[3; 12], &sealed, &mut out), Err(()));
        assert_eq!(sealed, before);
        assert_eq!(out, [0; 5], "a failed open writes no byte");
        open(&aead(&key), &[2; 12], &sealed, &mut out).expect("open");
        assert_eq!(&out, b"plain");
        assert_eq!(open(&aead(&key), &[2; 12], &sealed[..15], &mut []), Err(()));
        assert_eq!(open(&aead(&key), &[2; 12], &sealed, &mut [0; 4]), Err(()));
    }

    #[test]
    fn test_seal_file_key_opens_with_the_key() {
        let key = [3; KEY_SIZE];
        let body = seal_file_key(&key, &FileKey::new(&[5; FILE_KEY_SIZE]));
        assert_eq!(body, seal(&key, &[0; 12], &[5; FILE_KEY_SIZE]));
        let opened = open_file_key(&key, &body).expect("open");
        assert!(*opened.as_bytes() == [5; FILE_KEY_SIZE]);
    }

    #[test]
    fn test_seal_in_place_matches_the_crate() {
        let key = [8; KEY_SIZE];
        let mut buf = b"chunk".to_vec();
        let tag = seal_in_place(&aead(&key), &[4; 12], &mut buf);
        buf.extend_from_slice(&tag);
        assert_eq!(buf, seal(&key, &[4; 12], b"chunk"));
    }

    #[test]
    fn test_header_mac_verifies() {
        let file_key = FileKey::new(&[6; FILE_KEY_SIZE]);
        let mut header = Header {
            stanzas: vec![crate::testkit::other_stanza()],
            mac: [0; MAC_SIZE],
        };
        header.mac = header_mac(&file_key, &header);
        assert_eq!(
            verify_header_mac(&file_key, &header).map_err(|e| e.to_string()),
            Ok(())
        );
        let other = FileKey::new(&[7; FILE_KEY_SIZE]);
        assert!(matches!(
            verify_header_mac(&other, &header),
            Err(DecryptError::Mac)
        ));
    }

    #[test]
    fn test_file_key_debug_prints_no_key() {
        assert_eq!(format!("{:?}", FileKey::new(&[1; 16])), "FileKey { .. }");
    }
}
