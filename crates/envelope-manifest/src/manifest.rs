//! The fields, the MAC input, the MAC, and the steps of [`seal`] and
//! [`open`].

use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::ZeroizeOnDrop;

use crate::clear::ClearOnDrop;
use crate::error::Error;
use crate::json;

/// The scalar-HKDF version, and a frozen format. No field is ever added or
/// reinterpreted, an existing v1 manifest is never rewritten, and split still
/// writes v1 for a bare file identity with no `-recipient`.
pub const VERSION: u32 = 1;

/// The pin-authenticated version, and nothing else.
pub const VERSION_PIN: u32 = 2;

/// The MAC source of version 1. It is not a legal v2 source.
///
/// The MAC source is the authenticated discriminator. It has a fixed width,
/// so a changed source fails the MAC and not a shape check.
pub const MAC_SOURCE_SCALAR: u32 = 0;

/// The MAC source of a v2 manifest whose MAC key comes from the pin.
pub const MAC_SOURCE_PIN: u32 = 1;

/// The length of the SHA-256 digest of one shard.
pub const DIGEST_LEN: usize = 32;

/// The length of the MAC, and of the MAC key: HMAC-SHA256 gives a tag of the
/// width of the HKDF-derived key.
pub const MAC_LEN: usize = 32;

/// The length of the MAC key id of a v2 manifest. The Go package has a copy
/// of the value of `internal/key`, because D4 forbids the import. This crate
/// does the same.
pub const MAC_KEY_ID_LEN: usize = 16;

/// The largest number of shards.
const MAX_SHARDS: i64 = 256;

/// The length of the v1 `macInput` before the digests.
const V1_HEADER_LEN: usize = 28;

/// The length of the v2 `macInput` before the digests: the v1 header, the
/// MAC source and the MAC key id.
const V2_HEADER_LEN: usize = V1_HEADER_LEN + 4 + MAC_KEY_ID_LEN;

/// The write input of [`seal`]. It has no MAC, so no caller can supply,
/// pre-fill or forget a MAC.
///
/// Each field has the type of the Go field: `k` and `n` are a Go `int`, and
/// the two lengths are a Go `int64`. Thus the checks and the JSON reader see
/// the same values as the Go code, also a negative value.
pub struct Fields {
    /// The manifest version: [`VERSION`] or [`VERSION_PIN`].
    pub version: u32,
    /// The MAC source. Zero for version 1.
    pub mac_source: u32,
    /// The MAC key id. Empty for version 1.
    pub mac_key_id: Vec<u8>,
    /// The number of data shards.
    pub k: i64,
    /// The number of shards.
    pub n: i64,
    /// The length of the ciphertext that the shards hold.
    pub ciphertext_len: i64,
    /// The length of each shard: [`stripe_len`] of the ciphertext length
    /// and `k`.
    pub stripe_len: i64,
    /// The SHA-256 digest of each shard, in the order of the shards.
    pub digests: Vec<Vec<u8>>,
}

impl fmt::Debug for Fields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Fields")
            .field("version", &self.version)
            .field("mac_source", &self.mac_source)
            .field("mac_key_id", &self.mac_key_id)
            .field("k", &self.k)
            .field("n", &self.n)
            .field("ciphertext_len", &self.ciphertext_len)
            .field("stripe_len", &self.stripe_len)
            .field("digests", &self.digests)
            .finish()
    }
}

impl Fields {
    /// The Go `validateFields`: checks the fields that the MAC covers. It
    /// does not look at the MAC, so [`seal`] can run it before the MAC
    /// exists.
    pub(crate) fn validate(&self) -> Result<(), Error> {
        if self.k < 1 || self.n <= self.k || self.n > MAX_SHARDS {
            return Err(Error::Malformed);
        }
        // The signed fields must be checked before a conversion to an
        // unsigned type. JSON -1 reads into an i64.
        if self.ciphertext_len < 0 || self.stripe_len < 0 {
            return Err(Error::Malformed);
        }
        if usize::try_from(self.n).ok() != Some(self.digests.len()) {
            return Err(Error::Malformed);
        }
        for digest in &self.digests {
            // The encoding is injective ONLY because every digest is exactly
            // 32 bytes. A 31-byte digest would shift every subsequent one and
            // let (31,33) collide with (32,32). This check is what makes the
            // format unambiguous. It is not defensive tidiness. Do not delete
            // it.
            if digest.len() != DIGEST_LEN {
                return Err(Error::Malformed);
            }
        }
        if self.version == VERSION_PIN {
            // The encoding is injective ONLY because every MAC key id is
            // exactly 16 bytes. A 15-byte id would shift every subsequent
            // byte and let two distinct manifests share a macInput. This
            // check is what makes the format unambiguous. It is not
            // defensive tidiness. Do not delete it.
            if self.mac_key_id.len() != MAC_KEY_ID_LEN {
                return Err(Error::Malformed);
            }
            return Ok(());
        }
        if self.mac_source != MAC_SOURCE_SCALAR || !self.mac_key_id.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(())
    }

    /// The Go `encodeMACInput`: the `macInput` of the version, written by
    /// hand. [`VERSION_PIN`] has the v2 layout. Each other version has the
    /// v1 layout.
    ///
    /// A serializer must never define this layout (I-6). The caller ran
    /// [`Fields::validate`] first, so the conversions cannot wrap, each
    /// digest has 32 bytes, and a v2 key id has 16 bytes.
    fn encode_mac_input(&self) -> Vec<u8> {
        let k = u32::try_from(self.k).expect("validate keeps k in 1..=255");
        let n = u32::try_from(self.n).expect("validate keeps n in 2..=256");
        let ciphertext_len =
            u64::try_from(self.ciphertext_len).expect("validate refuses a negative length");
        let stripe_len =
            u64::try_from(self.stripe_len).expect("validate refuses a negative length");
        let pin = self.version == VERSION_PIN;
        let header_len = if pin { V2_HEADER_LEN } else { V1_HEADER_LEN };
        let mut input = Vec::with_capacity(header_len + DIGEST_LEN * self.digests.len());
        input.extend_from_slice(&self.version.to_be_bytes());
        if pin {
            input.extend_from_slice(&self.mac_source.to_be_bytes());
            // validate keeps the key id of version 2 at 16 bytes.
            input.extend_from_slice(&self.mac_key_id);
        }
        input.extend_from_slice(&k.to_be_bytes());
        input.extend_from_slice(&n.to_be_bytes());
        input.extend_from_slice(&ciphertext_len.to_be_bytes());
        input.extend_from_slice(&stripe_len.to_be_bytes());
        for digest in &self.digests {
            input.extend_from_slice(digest);
        }
        input
    }
}

/// The decoded manifest: the [`Fields`] and the MAC. [`open`] gives a
/// manifest only when each check passed.
///
/// Each field that has an effect on restore is in [`Fields`] and in
/// `macInput`. Nothing else may be read.
pub struct Manifest {
    pub(crate) fields: Fields,
    /// The MAC: 32 bytes after [`open`]. It is not a part of `macInput`.
    pub(crate) mac: Vec<u8>,
}

impl fmt::Debug for Manifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Manifest")
            .field("fields", &self.fields)
            .field("mac", &self.mac)
            .finish()
    }
}

impl Manifest {
    /// The fields. They are also the write input to seal the manifest again.
    pub fn fields(&self) -> &Fields {
        &self.fields
    }

    /// The MAC of the fields.
    pub fn mac(&self) -> &[u8] {
        &self.mac
    }

    /// The Go `validateShape`: the field checks and the MAC length.
    pub(crate) fn validate_shape(&self) -> Result<(), Error> {
        self.fields.validate()?;
        if self.mac.len() != MAC_LEN {
            return Err(Error::Malformed);
        }
        Ok(())
    }

    /// The Go `macInput`: the shape check runs first, so the conversions to
    /// unsigned types cannot wrap a negative value.
    pub(crate) fn mac_input(&self) -> Result<Vec<u8>, Error> {
        self.validate_shape()?;
        Ok(self.fields.encode_mac_input())
    }
}

// The MAC key clears its bytes on drop only if the type of its field does
// (AD-6). With a field type that does not clear on drop, this item does not
// compile. The test of the drop of `ClearOnDrop` checks the clear itself.
const _: fn(&MacKey) = |key| {
    fn clears_on_drop<T: ZeroizeOnDrop>(_: &T) {}
    clears_on_drop(&key.0);
};

// A MAC key with no drop glue cannot clear its bytes.
const _: () = assert!(core::mem::needs_drop::<MacKey>());

/// The HMAC-SHA256 key of a manifest.
///
/// The key is a secret (AD-6). It has no `Clone`. Its `Debug` output shows
/// no byte. Its bytes are cleared when it is dropped. The crate depends on
/// no workspace crate (D4), so the key does not use the secret type of
/// `envelope-age`.
///
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<envelope_manifest::MacKey>();
/// ```
pub struct MacKey(ClearOnDrop<[u8; MAC_LEN]>);

impl MacKey {
    /// Makes a MAC key from its bytes. The caller clears its own copy.
    pub fn new(bytes: &[u8; MAC_LEN]) -> MacKey {
        MacKey(ClearOnDrop::new(*bytes))
    }

    /// Gives the bytes of the key.
    pub(crate) fn as_bytes(&self) -> &[u8; MAC_LEN] {
        self.0.get()
    }
}

impl ZeroizeOnDrop for MacKey {}

impl fmt::Debug for MacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacKey").finish_non_exhaustive()
    }
}

/// Gives the HMAC key that a manifest names.
///
/// [`open`] calls [`MacKeySource::key_id_for`] first. It must decrypt
/// nothing (I-11). [`MacKeySource::key_for`] comes only after the key id
/// matched, and it can need a device.
pub trait MacKeySource {
    /// Gives the MAC key id that the source expects for the version and the
    /// MAC source of a manifest. Empty for version 1.
    ///
    /// # Errors
    ///
    /// An error of the source. [`open`] gives it unchanged.
    fn key_id_for(&self, version: u32, source: u32) -> Result<Vec<u8>, Error>;

    /// Gives the MAC key for the version and the MAC source of a manifest.
    ///
    /// # Errors
    ///
    /// An error of the source. [`open`] gives it unchanged.
    fn key_for(&self, version: u32, source: u32) -> Result<MacKey, Error>;
}

/// Decrypts a manifest blob.
pub trait Opener {
    /// Gives the plaintext of the blob.
    ///
    /// # Errors
    ///
    /// An error of the opener. [`open`] gives it unchanged.
    fn decrypt_bytes(&self, blob: &[u8]) -> Result<Vec<u8>, Error>;
}

/// Encrypts a manifest body.
pub trait Sealer {
    /// Gives the blob of the body.
    ///
    /// # Errors
    ///
    /// An error of the sealer. [`seal`] gives it unchanged.
    fn encrypt_bytes(&self, plain: &[u8]) -> Result<Vec<u8>, Error>;
}

/// Gives `ceil(ciphertext_len / k)`. Split computes it, and [`open`]
/// computes it again and compares, after the MAC.
///
/// The arithmetic is the arithmetic of the Go `int64`: the addition wraps.
/// Thus a length near `i64::MAX` gives a negative value, and [`open`] then
/// gives [`Error::Inconsistent`].
///
/// # Panics
///
/// Panics if `k` is zero, as the Go division does. [`open`] calls it only
/// after the shape check, which refuses `k < 1`.
pub fn stripe_len(ciphertext_len: i64, k: i64) -> i64 {
    ciphertext_len
        .wrapping_add(k.wrapping_sub(1))
        .wrapping_div(k)
}

/// Checks the fields, computes the MAC, writes the JSON body and encrypts it
/// with `sealer`.
///
/// The order is the Go order: the check of the pin version, the field
/// checks, the HMAC, the JSON and the sealer. The JSON body is byte for byte
/// the Go body. [`VERSION_PIN`] is written only with [`MAC_SOURCE_PIN`] and
/// a 16-byte key id.
///
/// # Errors
///
/// - [`Error::UnknownMacSource`] for [`VERSION_PIN`] with a source that is
///   not [`MAC_SOURCE_PIN`].
/// - [`Error::Malformed`] if a field check fails.
/// - The error of the sealer, unchanged.
pub fn seal(fields: &Fields, mac_key: &MacKey, sealer: &dyn Sealer) -> Result<Vec<u8>, Error> {
    if fields.version == VERSION_PIN && fields.mac_source != MAC_SOURCE_PIN {
        return Err(Error::UnknownMacSource);
    }
    fields.validate()?;
    let mac = hmac_sha256(mac_key, &fields.encode_mac_input());
    let body = json::write(fields, &mac);
    sealer.encrypt_bytes(&body)
}

/// Decrypts the blob, then checks the version, the shape, the MAC source,
/// the key id, the MAC and the internal consistency, in that order.
///
/// Each step runs only if each step before it passed. The function gives a
/// [`Manifest`] only when each check passed. The key source is called only
/// after the shape check and the check of the MAC source, and
/// [`MacKeySource::key_for`] only after the key id matched.
///
/// # Errors
///
/// - The error of the opener, unchanged.
/// - [`Error::Syntax`], [`Error::Base64`] or [`Error::Malformed`] if the
///   body is not a JSON manifest.
/// - [`Error::UnsupportedVersion`] for a version that is not [`VERSION`]
///   or [`VERSION_PIN`].
/// - [`Error::Malformed`] if the shape check fails.
/// - [`Error::UnknownMacSource`] for [`VERSION_PIN`] with a source that is
///   not [`MAC_SOURCE_SCALAR`] or [`MAC_SOURCE_PIN`].
/// - The error of the key source, unchanged.
/// - [`Error::MacKeyIdMismatch`], [`Error::MacMismatch`] or
///   [`Error::Inconsistent`].
pub fn open(
    blob: &[u8],
    source: &dyn MacKeySource,
    opener: &dyn Opener,
) -> Result<Manifest, Error> {
    let body = opener.decrypt_bytes(blob)?;
    // Unknown keys must be inert: extra JSON keys are dropped, not refused.
    let manifest = json::read(&body)?;
    let (version, mac_source) = (manifest.fields.version, manifest.fields.mac_source);
    if version != VERSION && version != VERSION_PIN {
        return Err(Error::UnsupportedVersion);
    }
    manifest.validate_shape()?;
    if version == VERSION_PIN && !known_mac_source(mac_source) {
        return Err(Error::UnknownMacSource);
    }
    let want_id = source.key_id_for(version, mac_source)?;
    // A usability aid, never a security boundary: the field is chosen by
    // the writer of the manifest, and this path can only refuse. The
    // compare is constant time, as Go `hmac.Equal` is.
    if !bool::from(want_id.as_slice().ct_eq(&manifest.fields.mac_key_id)) {
        return Err(Error::MacKeyIdMismatch);
    }
    let input = manifest.mac_input()?;
    let mac = {
        let mac_key = source.key_for(version, mac_source)?;
        hmac_sha256(&mac_key, &input)
    };
    if !bool::from(mac.as_slice().ct_eq(&manifest.mac)) {
        return Err(Error::MacMismatch);
    }
    if manifest.fields.stripe_len != stripe_len(manifest.fields.ciphertext_len, manifest.fields.k) {
        return Err(Error::Inconsistent);
    }
    Ok(manifest)
}

/// Tells if `source` is a MAC source that this format knows. Go
/// `knownMACSource`.
///
/// The scalar source is known, so a v2 manifest with the scalar source goes
/// to the key source, and the MAC refuses it.
fn known_mac_source(source: u32) -> bool {
    source == MAC_SOURCE_SCALAR || source == MAC_SOURCE_PIN
}

/// The HMAC-SHA256 of `input` under `key`.
pub(crate) fn hmac_sha256(key: &MacKey, input: &[u8]) -> [u8; MAC_LEN] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key.as_bytes())
        .expect("HMAC takes a key of each length");
    mac.update(input);
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests;
