//! The identity set of a restore, and the bridge from a manifest view of the
//! set to the traits of `envelope-manifest`.
//!
//! D5 and D8 do not let `envelope-key` depend on `envelope-manifest`. Thus
//! this crate implements `Opener` and `MacKeySource` for
//! [`envelope_key::ManifestKeys`].

use std::path::{Path, PathBuf};
use std::sync::Arc;

use envelope_key::{Identity, IdentityFile, LineKind, ManifestKeys, Set};
use envelope_manifest::{MAC_SOURCE_SCALAR, MacKeySource, Opener, VERSION};

use crate::Cancel;
use crate::error::{Error, Feature};

/// Reads each identity file of `paths`, in path order, and makes the set.
/// Go `LoadSet`.
///
/// Each file is read and parsed before the next path is opened, as Go
/// `LoadSet` does, so a later open failure cannot replace an earlier
/// failure. A bundle gives its identity lines and its pin, and a plugin line
/// gives a plugin identity that cannot decrypt (FR-RS-11). A hybrid line
/// gives [`Error::NotBuilt`] before the parse.
///
/// # Errors
///
/// - The errors of [`IdentityFile::read`] and of the parse, with the Go
///   texts. No error holds a part of an identity line.
/// - [`Error::NotBuilt`] with [`Feature::HybridKeys`].
pub(crate) fn load_set(paths: &[PathBuf], cancel: &Cancel) -> Result<Set, Error> {
    let mut files = Vec::with_capacity(paths.len());
    for path in paths {
        let file = IdentityFile::read(path)?;
        refuse_hybrid(&file)?;
        // The parse of this file comes before the read of the next path. A
        // file with no identity is not an error here: only the full set
        // must hold one. The set parses the files again, and the identities
        // of this check are cleared on drop.
        match Set::from_files(std::slice::from_ref(&file), Arc::clone(cancel.flag())) {
            Ok(_) | Err(envelope_key::Error::NotSingleIdentity) => {}
            Err(error) => return Err(error.into()),
        }
        files.push(file);
    }
    Ok(Set::from_files(&files, Arc::clone(cancel.flag()))?)
}

/// Gives [`Error::NotBuilt`] with [`Feature::HybridKeys`] for a file with a
/// hybrid identity line, also in a bundle. Hybrid keys come in a later
/// phase.
pub(crate) fn refuse_hybrid(file: &IdentityFile) -> Result<(), Error> {
    if file.line_kinds().contains(&LineKind::Hybrid) {
        return Err(Error::NotBuilt(Feature::HybridKeys));
    }
    Ok(())
}

/// The path in the text of a wrong identity: the source of the first
/// identity with a scalar, else the first `-identity` path. Go
/// `identitySource`.
pub(crate) fn identity_source(set: &Set, paths: &[PathBuf]) -> PathBuf {
    let scalar = set
        .identities()
        .iter()
        .filter(|identity| identity.has_scalar())
        .chain(set.identities())
        .find_map(|identity| identity.source());
    scalar
        .or_else(|| paths.first().map(PathBuf::as_path))
        .map(Path::to_path_buf)
        .unwrap_or_default()
}

/// Fails closed if the set has no v1 MAC key, before a manifest is read. Go
/// calls `KeyFor(1, 0)` here and clears the key.
///
/// A set with a pin and no scalar is a v2 run: the open of the manifest
/// resolves the pin, and the probe would stop the run before the manifest
/// is read. Thus a bundle whose only identity is a plugin stub gets the
/// diagnosis of the plugin identity, as in Go.
pub(crate) fn probe_v1_key(set: &Set) -> Result<(), Error> {
    let scalar = set.identities().iter().any(Identity::has_scalar);
    if scalar || !set.has_pin() {
        drop(set.key_for(VERSION, MAC_SOURCE_SCALAR)?);
    }
    Ok(())
}

/// The opener and the MAC key source of one manifest: one view of the set.
/// The MAC key of a v1 manifest is then the key of the identity that
/// decrypted the blob (I-10). For a v2 manifest, the view gives the recorded
/// key id of the pin with no decrypt, and the MAC key of the pin, which the
/// set unwraps one time (I-11). The bridge passes each version and source
/// through unchanged.
pub(crate) struct Bridge<'a, 'b>(pub(crate) &'a ManifestKeys<'b>);

impl Opener for Bridge<'_, '_> {
    fn decrypt_bytes(&self, blob: &[u8]) -> Result<Vec<u8>, envelope_manifest::Error> {
        self.0
            .decrypt_bytes(blob)
            .map(|mut plain| std::mem::take(&mut *plain))
            .map_err(envelope_manifest::Error::other)
    }
}

impl MacKeySource for Bridge<'_, '_> {
    fn key_id_for(&self, version: u32, source: u32) -> Result<Vec<u8>, envelope_manifest::Error> {
        self.0
            .key_id_for(version, source)
            .map_err(envelope_manifest::Error::other)
    }

    fn key_for(
        &self,
        version: u32,
        source: u32,
    ) -> Result<envelope_manifest::MacKey, envelope_manifest::Error> {
        self.0
            .key_for(version, source)
            .map(|key| envelope_manifest::MacKey::new(key.as_bytes()))
            .map_err(envelope_manifest::Error::other)
    }
}

/// Tells if the error of `envelope_manifest::open` is, or holds, the wrong
/// identity sentinel. This is Go `errors.Is(err, crypt.ErrWrongIdentity)`.
pub(crate) fn is_wrong_identity(error: &envelope_manifest::Error) -> bool {
    holds_crypt(error, &|crypt| {
        matches!(crypt, envelope_crypt::Error::WrongIdentity)
    })
}

/// Tells if the error of `envelope_manifest::open` is, or holds, a cancel:
/// the set read the token before an identity attempt.
pub(crate) fn is_canceled(error: &envelope_manifest::Error) -> bool {
    holds_crypt(error, &|crypt| {
        matches!(crypt, envelope_crypt::Error::Canceled)
    })
}

/// Tells if the error of `envelope_manifest::open` holds an error of
/// `envelope-crypt` that `matches`.
fn holds_crypt(
    error: &envelope_manifest::Error,
    matches: &dyn Fn(&envelope_crypt::Error) -> bool,
) -> bool {
    let envelope_manifest::Error::Other(inner) = error else {
        return false;
    };
    inner
        .downcast_ref::<envelope_key::Error>()
        .is_some_and(|key| key.any_crypt(matches))
}

#[cfg(test)]
mod tests;
