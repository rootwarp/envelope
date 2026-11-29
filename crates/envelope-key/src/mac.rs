//! The MAC key of a manifest, and the version constants of the key sources.
//!
//! The Go source is `ManifestMACKey` in `internal/key/key.go`.

use std::fmt;

use envelope_age::Secret;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::ZeroizeOnDrop;

/// The length of a manifest MAC key. Go `MACKeyLen`.
pub const MAC_KEY_LEN: usize = 32;

// Duplicated from envelope-manifest: D8 forbids the dependency.
/// The manifest version of the scalar MAC key.
pub(crate) const VERSION_SCALAR: u32 = 1;
/// The manifest version of the pin MAC key.
pub(crate) const VERSION_PIN: u32 = 2;
/// The MAC source of the scalar MAC key.
pub(crate) const MAC_SOURCE_SCALAR: u32 = 0;
/// The MAC source of the pin MAC key.
pub(crate) const MAC_SOURCE_PIN: u32 = 1;

/// The HKDF salt of the v1 manifest MAC key. Go `macSalt`.
const MAC_SALT: &[u8] = b"envelope";

/// The HKDF info of the v1 manifest MAC key. Go `macInfo`.
const MAC_INFO: &[u8] = b"envelope v1 manifest mac";

/// The length of the MAC key id of a v2 manifest and of an identity bundle.
/// Go `MACKeyIDLen`.
pub const MAC_KEY_ID_LEN: usize = 16;

/// The length of the seed in the pin of an identity bundle. Go `seedLen`.
pub(crate) const SEED_LEN: usize = 32;

/// The HKDF info of the v2 manifest MAC key. Go `pinMACInfo`.
const PIN_MAC_INFO: &[u8] = b"envelope v2 manifest mac";

/// The HKDF info of the MAC key id. Go `pinMACKeyIDInfo`. The info differs
/// from [`PIN_MAC_INFO`], so the public key id tells nothing about the key.
const PIN_MAC_KEY_ID_INFO: &[u8] = b"envelope v2 manifest mac key id";

// The MAC key clears its bytes on drop only if the type of its field does
// (AD-6). With a field type that does not clear on drop, this item does not
// compile.
const _: fn(&MacKey) = |key| {
    fn clears_on_drop<T: ZeroizeOnDrop>(_: &T) {}
    clears_on_drop(&key.0);
};

/// The HMAC-SHA256 key of a manifest.
///
/// The key is a secret (AD-6). It has no `Clone`. Its `Debug` output shows
/// no byte. Its bytes are cleared when it is dropped.
///
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<envelope_key::MacKey>();
/// ```
pub struct MacKey(Secret<[u8; MAC_KEY_LEN]>);

impl MacKey {
    /// Gives the bytes of the key. A caller that copies them clears its
    /// copy.
    pub fn as_bytes(&self) -> &[u8; MAC_KEY_LEN] {
        self.0.expose()
    }
}

impl MacKey {
    /// Gives a new key with the same bytes, for the key that a set keeps for
    /// the run. The type has no `Clone`, so that each copy of a key is
    /// explicit.
    pub(crate) fn copy(&self) -> MacKey {
        MacKey(Secret::new(*self.0.expose()))
    }
}

impl fmt::Debug for MacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacKey").finish_non_exhaustive()
    }
}

/// Derives the v1 manifest MAC key from an X25519 scalar: HKDF-SHA256 with
/// the salt `envelope` and the info `envelope v1 manifest mac`.
///
/// Never the SHA-256 of the identity string: that hashes the bech32 text, so
/// a change of the format would change each MAC of files that must open in
/// ten years. Never the raw scalar as the HMAC key: that is a domain
/// collision with its X25519 use.
pub(crate) fn derive_scalar_mac_key(scalar: &[u8; 32]) -> MacKey {
    let mut key = Secret::new([0u8; MAC_KEY_LEN]);
    Hkdf::<Sha256>::new(Some(MAC_SALT), scalar)
        .expand(MAC_INFO, key.expose_mut())
        .expect("HKDF-SHA256 gives up to 8160 bytes, and this is 32");
    MacKey(key)
}

/// Derives the v2 manifest MAC key from the seed of a pin: HKDF-SHA256 with
/// the salt `envelope` and the info `envelope v2 manifest mac`. Go
/// `derivePinMACKey`.
pub(crate) fn derive_pin_mac_key(seed: &[u8; SEED_LEN]) -> MacKey {
    let mut key = Secret::new([0u8; MAC_KEY_LEN]);
    Hkdf::<Sha256>::new(Some(MAC_SALT), seed)
        .expand(PIN_MAC_INFO, key.expose_mut())
        .expect("HKDF-SHA256 gives up to 8160 bytes, and this is 32");
    MacKey(key)
}

/// Derives the public MAC key id from the seed of a pin: HKDF-SHA256 with
/// the salt `envelope` and the info `envelope v2 manifest mac key id`. Go
/// `derivePinMACKeyID`.
pub(crate) fn derive_pin_mac_key_id(seed: &[u8; SEED_LEN]) -> [u8; MAC_KEY_ID_LEN] {
    let mut id = [0u8; MAC_KEY_ID_LEN];
    Hkdf::<Sha256>::new(Some(MAC_SALT), seed)
        .expand(PIN_MAC_KEY_ID_INFO, &mut id)
        .expect("HKDF-SHA256 gives up to 8160 bytes, and this is 16");
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_constants_are_the_manifest_constants() {
        assert_eq!(VERSION_SCALAR, envelope_manifest::VERSION);
        assert_eq!(VERSION_PIN, envelope_manifest::VERSION_PIN);
        assert_eq!(MAC_SOURCE_SCALAR, envelope_manifest::MAC_SOURCE_SCALAR);
        assert_eq!(MAC_SOURCE_PIN, envelope_manifest::MAC_SOURCE_PIN);
        assert_eq!(MAC_KEY_LEN, envelope_manifest::MAC_LEN);
        assert_eq!(MAC_KEY_ID_LEN, envelope_manifest::MAC_KEY_ID_LEN);
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
            .collect()
    }

    // TestPinHKDFGoldenVectors: seed to key, seed to id, and key not equal to
    // id.
    #[test]
    fn test_pin_mac_key_and_key_id_are_the_go_vectors() {
        let seed: [u8; SEED_LEN] = std::array::from_fn(|i| u8::try_from(i).expect("< 32"));
        let key = derive_pin_mac_key(&seed);
        let id = derive_pin_mac_key_id(&seed);
        assert_eq!(
            key.as_bytes().as_slice(),
            hex("f80422dce67f577312578ac3317e5536f0e18dfbd9b89ff9600fee06c9bae78e")
        );
        assert_eq!(id.as_slice(), hex("cb25eb66eb9478a5ef3ab1af1490b261"));
        assert_ne!(&key.as_bytes()[..MAC_KEY_ID_LEN], id.as_slice());
    }

    #[test]
    fn test_pin_mac_key_is_not_the_scalar_mac_key() {
        let seed = [7; SEED_LEN];
        assert_ne!(
            derive_pin_mac_key(&seed).as_bytes(),
            derive_scalar_mac_key(&seed).as_bytes(),
            "the info strings differ"
        );
    }

    #[test]
    fn test_mac_key_debug_shows_no_byte() {
        let key = derive_scalar_mac_key(&[1; 32]);
        assert_eq!(format!("{key:?}"), "MacKey { .. }");
    }

    #[test]
    fn test_mac_key_depends_on_the_scalar() {
        let a = derive_scalar_mac_key(&[1; 32]);
        let b = derive_scalar_mac_key(&[2; 32]);
        assert_ne!(a.as_bytes(), b.as_bytes());
        assert_ne!(a.as_bytes(), &[1; 32], "the key is not the scalar");
    }
}
