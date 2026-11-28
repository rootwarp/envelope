//! The identity set of one run, and the view of one manifest.
//!
//! The Go sources are the native parts of `internal/key/set.go` and
//! `internal/key/decrypt.go`. The rule is ADR-0015: one call of
//! `envelope_age::decrypt` for each identity, and the errors joined.

use std::cell::Cell;
use std::fmt;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use zeroize::Zeroizing;

use crate::error::Error;
use crate::identity::Identity;
use crate::identity_file::IdentityFile;
use crate::mac::{MAC_SOURCE_PIN, MAC_SOURCE_SCALAR, MacKey, VERSION_PIN, VERSION_SCALAR};

/// The ordered identities of one run.
///
/// The order is the decrypt order: the identities of each `-identity` path,
/// in path order and in file order. A later phase adds plugin identities
/// after the native identities.
///
/// The set holds no secret other than its identities, and each identity
/// clears its scalar on drop. Thus the set clears on drop. It has no
/// `Clone`, and its `Debug` output shows no key byte.
///
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<envelope_key::Set>();
/// ```
pub struct Set {
    identities: Vec<Identity>,
    /// The number of `-identity` paths.
    paths: usize,
    /// The cancel token of the run. The set reads it immediately before each
    /// attempt.
    cancel: Arc<AtomicBool>,
    /// The number of entries to the decrypt loop, for the tests that prove
    /// that a function decrypts nothing (I-11).
    #[cfg(test)]
    entries: Cell<usize>,
}

impl fmt::Debug for Set {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Set")
            .field("identities", &self.identities.len())
            .field("paths", &self.paths)
            .finish_non_exhaustive()
    }
}

impl Set {
    /// Reads each identity file of `paths` and makes the set. Go `LoadSet`.
    ///
    /// Each path is read with one bounded read and parsed before the next
    /// path is opened, so a later open failure cannot replace an earlier
    /// parse failure. `cancel` is the token of the run.
    ///
    /// # Errors
    ///
    /// - The errors of [`IdentityFile::read`] and [`IdentityFile::natives`].
    ///   No error holds a part of an identity line.
    /// - [`Error::NotSingleIdentity`] if the files hold no identity.
    pub fn load(paths: &[PathBuf], cancel: Arc<AtomicBool>) -> Result<Set, Error> {
        let mut identities = Vec::new();
        for path in paths {
            let file = IdentityFile::read(path)?;
            identities.extend(file.natives()?);
        }
        Set::new(identities, paths.len(), cancel)
    }

    /// Makes the set of files that the command already read. Go `LoadFiles`.
    ///
    /// # Errors
    ///
    /// The errors of [`IdentityFile::natives`], and
    /// [`Error::NotSingleIdentity`] if the files hold no identity.
    pub fn from_files(files: &[IdentityFile], cancel: Arc<AtomicBool>) -> Result<Set, Error> {
        let mut identities = Vec::new();
        for file in files {
            identities.extend(file.natives()?);
        }
        Set::new(identities, files.len(), cancel)
    }

    fn new(identities: Vec<Identity>, paths: usize, cancel: Arc<AtomicBool>) -> Result<Set, Error> {
        if identities.is_empty() {
            return Err(Error::NotSingleIdentity);
        }
        Ok(Set {
            identities,
            paths,
            cancel,
            #[cfg(test)]
            entries: Cell::new(0),
        })
    }

    /// Makes a set of `identities` with no path, for a test.
    #[cfg(test)]
    pub(crate) fn of(identities: Vec<Identity>, cancel: Arc<AtomicBool>) -> Set {
        Set {
            identities,
            paths: 0,
            cancel,
            entries: Cell::new(0),
        }
    }

    /// The number of entries to the decrypt loop, for a test in another
    /// module.
    #[cfg(test)]
    pub(crate) fn entries(&self) -> usize {
        self.entries.get()
    }

    /// The identities in decrypt order.
    pub fn identities(&self) -> &[Identity] {
        &self.identities
    }

    /// Tells if the run has exactly one `-identity` path, and the path holds
    /// exactly one native X25519 identity. The caller also checks that there
    /// is no `-recipient`. Go `BareFileIdentity`.
    pub fn bare_file_identity(&self) -> bool {
        self.paths == 1 && matches!(self.identities.as_slice(), [one] if one.has_scalar())
    }

    /// Decrypts `blob` with each identity in its own call, in decrypt order,
    /// and gives the first plaintext and the identity that opened it.
    ///
    /// A failure of one identity does not stop the loop. The failures are
    /// joined, so one identity cannot hide the diagnosis of another.
    ///
    /// # Errors
    ///
    /// - [`Error::Crypt`] with [`envelope_crypt::Error::BlobTooLarge`] for a
    ///   blob over the cap, before any attempt.
    /// - [`Error::Joined`] with the error of each attempt, in decrypt order.
    ///   If the cancel token is set before an attempt, the last member is
    ///   [`envelope_crypt::Error::Canceled`] and no other identity is tried.
    pub fn decrypt_bytes(&self, blob: &[u8]) -> Result<(Zeroizing<Vec<u8>>, &Identity), Error> {
        let (plain, at) = self.decrypt_bytes_at(blob)?;
        Ok((plain, &self.identities[at]))
    }

    /// [`Set::decrypt_bytes`], with the index of the identity that opened
    /// the blob.
    fn decrypt_bytes_at(&self, blob: &[u8]) -> Result<(Zeroizing<Vec<u8>>, usize), Error> {
        if blob.len() > envelope_crypt::MAX_BYTES {
            return Err(envelope_crypt::Error::BlobTooLarge.into());
        }
        self.each_identity(|identity| {
            envelope_crypt::decrypt_bytes(blob, identity.age()).map_err(Error::Crypt)
        })
    }

    /// Decrypts a payload to `dst` in two phases, and gives the number of
    /// plaintext bytes.
    ///
    /// The selection tries identities until one gives a reader. The copy to
    /// `dst` runs only after that, and only one time. The boundary is that
    /// reader, not the first byte written: a chunk that fails authentication
    /// gives nothing, but the same ciphertext fails under each identity, so a
    /// later attempt cannot succeed and must not append a second plaintext
    /// after a partial write. `open` is called one time for each attempt,
    /// because a reader given to a refused header is already consumed.
    ///
    /// # Errors
    ///
    /// - [`Error::Joined`] if no identity gives a reader, as for
    ///   [`Set::decrypt_bytes`].
    /// - [`Error::Io`] for a failure of the copy: a payload chunk that fails,
    ///   a read error of the source, or a write error of `dst`. No other
    ///   identity is tried after the copy starts.
    pub fn decrypt_to<R: Read, W: Write + ?Sized>(
        &self,
        dst: &mut W,
        mut open: impl FnMut() -> R,
    ) -> Result<u64, Error> {
        let (mut payload, _) = self.each_identity(|identity| {
            envelope_crypt::open(open(), identity.age()).map_err(Error::Crypt)
        })?;
        envelope_crypt::copy(&mut payload, dst).map_err(Error::Io)
    }

    /// Runs `attempt` for each identity in decrypt order until one succeeds,
    /// and gives its value and the index of the identity.
    fn each_identity<T>(
        &self,
        mut attempt: impl FnMut(&Identity) -> Result<T, Error>,
    ) -> Result<(T, usize), Error> {
        #[cfg(test)]
        self.entries.set(self.entries.get() + 1);
        if self.identities.is_empty() {
            return Err(envelope_crypt::Error::WrongIdentity.into());
        }
        let mut errors = Vec::new();
        for (at, identity) in self.identities.iter().enumerate() {
            // The check is immediately before the attempt, so a cancel in
            // an earlier attempt stops the loop here.
            if self.cancel.load(Ordering::SeqCst) {
                errors.push(envelope_crypt::Error::Canceled.into());
                return Err(Error::Joined(errors));
            }
            match attempt(identity) {
                Ok(value) => return Ok((value, at)),
                Err(error) => errors.push(error),
            }
        }
        Err(Error::Joined(errors))
    }

    /// Gives the MAC key id that a manifest of `version` and `mac_source`
    /// must name: empty for version 1. Go `KeyIDFor`.
    ///
    /// The function decrypts nothing (I-11). The key id check can only refuse
    /// a manifest, never accept one, because only the MAC decides.
    ///
    /// # Errors
    ///
    /// - [`Error::NotSingleIdentity`] for a set with no identity.
    /// - [`Error::NoPin`] for version 2 with the pin source. At this stage
    ///   no run has a bundle.
    /// - [`Error::MacSourceUnsupported`] for each other pair.
    pub fn key_id_for(&self, version: u32, mac_source: u32) -> Result<Vec<u8>, Error> {
        if self.identities.is_empty() {
            return Err(Error::NotSingleIdentity);
        }
        match (version, mac_source) {
            (VERSION_SCALAR, MAC_SOURCE_SCALAR) => Ok(Vec::new()),
            (VERSION_PIN, MAC_SOURCE_PIN) => Err(Error::NoPin),
            _ => Err(Error::MacSourceUnsupported),
        }
    }

    /// Gives the MAC key of the set for `version` and `mac_source`. Go
    /// `KeyFor`.
    ///
    /// For version 1, the key is that of the first identity with a scalar.
    /// This is an existence probe only, so that a run with no scalar fails
    /// closed before a manifest is read. It is not the key that a manifest
    /// is verified under: use [`Set::manifest_keys`] for that.
    ///
    /// # Errors
    ///
    /// - [`Error::NotSingleIdentity`] for a set with no identity.
    /// - [`Error::NoScalar`] for version 1 if no identity has a scalar.
    /// - [`Error::NoPin`] for version 2 with the pin source.
    /// - [`Error::MacSourceUnsupported`] for each other pair.
    pub fn key_for(&self, version: u32, mac_source: u32) -> Result<MacKey, Error> {
        if self.identities.is_empty() {
            return Err(Error::NotSingleIdentity);
        }
        match (version, mac_source) {
            (VERSION_SCALAR, MAC_SOURCE_SCALAR) => self
                .identities
                .iter()
                .find(|identity| identity.has_scalar())
                .ok_or(Error::NoScalar)?
                .manifest_mac_key(),
            (VERSION_PIN, MAC_SOURCE_PIN) => Err(Error::NoPin),
            _ => Err(Error::MacSourceUnsupported),
        }
    }

    /// Gives a new view of the set for one manifest.
    pub fn manifest_keys(&self) -> ManifestKeys<'_> {
        ManifestKeys {
            set: self,
            opener: Cell::new(None),
        }
    }
}

/// The view of a [`Set`] that opens one manifest. Go `ManifestKeys`.
///
/// The view is the opener and the MAC key source of `envelope_manifest::open`.
/// D8 does not let this crate depend on `envelope-manifest`, so the caller
/// implements the two traits of that crate with these methods:
///
/// - `Opener::decrypt_bytes` calls [`ManifestKeys::decrypt_bytes`].
/// - `MacKeySource::key_id_for` calls [`ManifestKeys::key_id_for`].
/// - `MacKeySource::key_for` calls [`ManifestKeys::key_for`].
///
/// The binding is for one manifest, not for the run: two v1 manifests in
/// one run can be opened by different identities, and the MAC key of each
/// manifest comes from the identity that decrypted that blob (I-10). The
/// view records that identity. Thus the opens of one view must not
/// interleave, and the view is not `Sync`.
///
/// Do not try each loaded scalar until one MAC verifies. Then a manifest
/// encrypted to one identity and authenticated under another would open:
/// that is each identity of the set, not the identity that can decrypt this
/// blob.
pub struct ManifestKeys<'a> {
    set: &'a Set,
    /// The index of the identity that opened the last blob, or `None`.
    opener: Cell<Option<usize>>,
}

impl fmt::Debug for ManifestKeys<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManifestKeys")
            .field("opener", &self.opener.get())
            .finish_non_exhaustive()
    }
}

impl ManifestKeys<'_> {
    /// Decrypts `blob` with the set and records the identity that opened it.
    /// A failure records no identity. A later [`ManifestKeys::key_for`] for
    /// version 1 reads that record.
    ///
    /// # Errors
    ///
    /// The errors of [`Set::decrypt_bytes`].
    pub fn decrypt_bytes(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let result = self.set.decrypt_bytes_at(blob);
        self.opener.set(result.as_ref().ok().map(|(_, at)| *at));
        result.map(|(plain, _)| plain)
    }

    /// Gives the MAC key id of the set. A key id belongs to the pin of the
    /// run, not to the identity that opened the blob. The function decrypts
    /// nothing (I-11).
    ///
    /// # Errors
    ///
    /// The errors of [`Set::key_id_for`].
    pub fn key_id_for(&self, version: u32, mac_source: u32) -> Result<Vec<u8>, Error> {
        self.set.key_id_for(version, mac_source)
    }

    /// Gives the MAC key of this manifest. For version 1 with the scalar
    /// source, the key is the key of the recorded opener. Each other pair
    /// goes to the set.
    ///
    /// # Errors
    ///
    /// - [`Error::NoScalar`] for version 1 if no identity is recorded, or if
    ///   the recorded identity has no scalar. Another scalar of the set is
    ///   never tried.
    /// - The errors of [`Set::key_for`] for each other pair.
    pub fn key_for(&self, version: u32, mac_source: u32) -> Result<MacKey, Error> {
        if (version, mac_source) != (VERSION_SCALAR, MAC_SOURCE_SCALAR) {
            return self.set.key_for(version, mac_source);
        }
        // The recorded opener only. Another scalar of the set must not be
        // tried.
        let at = self.opener.get().ok_or(Error::NoScalar)?;
        self.set.identities[at].manifest_mac_key()
    }
}

#[cfg(test)]
mod tests;
