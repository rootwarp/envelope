//! The input set of one shard directory: the manifest, then the selection of
//! the shards. The Go sources are `internal/pipeline/inset.go` and the
//! helpers of `internal/pipeline/restore.go`, for one `-in` directory.
//!
//! # The selection pass
//!
//! The pass reads and checks each slot in index order, as Go does. It keeps
//! the bytes of a shard only if the reconstruction needs them (architecture
//! section 9.3, I-12):
//!
//! - For a slot in `0..k`, it keeps the usable copy. `d` is the number of
//!   data slots with no usable copy.
//! - For a slot in `k..n`, it keeps the usable copy while fewer than `d`
//!   parity shards are kept. It reads each other copy in blocks of 64 KiB,
//!   hashes it, compares the digest and releases it.
//!
//! `have` counts each slot with a usable copy, so the stderr lines and the
//! counts of the errors are those of the Go binary.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use envelope_erasure::{ShardHasher, digest};
use envelope_filetxn::OsError;
use envelope_key::Set;
use envelope_manifest::Manifest;

use crate::deps::Deps;
use crate::error::{Error, Feature};
use crate::keys::{Bridge, identity_source, is_wrong_identity};
use crate::{Cancel, Session};

/// The name of the manifest file in a shard directory.
pub(crate) const MANIFEST_NAME: &str = "manifest.age";

/// The size of a block of the digest check of a released shard.
const HASH_BLOCK: usize = 64 * 1024;

/// `O_NONBLOCK`, so that a FIFO at a shard path cannot stop the restore. Go
/// `readOpenFlags`.
#[cfg(target_os = "linux")]
const O_NONBLOCK: i32 = 0o4000;
/// `O_NONBLOCK`, so that a FIFO at a shard path cannot stop the restore. Go
/// `readOpenFlags`.
#[cfg(not(target_os = "linux"))]
const O_NONBLOCK: i32 = 0x0004;

/// The name of the shard file of index `index`: `shard-00` to `shard-255`.
pub(crate) fn shard_name(index: usize) -> String {
    format!("shard-{index:02}")
}

/// Opens `path` for reading, with `O_NONBLOCK`.
fn open_read(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open(path)
}

/// Reads `manifest.age` at `path`. Go `readManifestBlob`.
///
/// # Errors
///
/// - [`Error::NoManifest`] if the path does not exist.
/// - [`Error::File`] for a failed open, stat or read.
/// - [`Error::ManifestNotRegular`] and [`Error::ManifestTooLarge`].
pub(crate) fn read_manifest_blob(path: &Path) -> Result<Vec<u8>, Error> {
    let file = match open_read(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(Error::NoManifest(path.to_path_buf()));
        }
        Err(error) => return Err(OsError::new("open", path, error).into()),
    };
    let meta = file
        .metadata()
        .map_err(|error| OsError::new("stat", path, error))?;
    if !meta.file_type().is_file() {
        return Err(Error::ManifestNotRegular(path.to_path_buf()));
    }
    if meta.len() > envelope_crypt::MAX_BYTES as u64 {
        return Err(Error::ManifestTooLarge(path.to_path_buf()));
    }
    read_capped(file, meta.len(), envelope_crypt::MAX_BYTES)
        .map_err(|error| OsError::new("read", path, error).into())
}

/// Reads `reader` to its end or to `cap` bytes, as Go `io.ReadAll` of an
/// `io.LimitReader`. `size` is the first capacity of the buffer.
fn read_capped(mut reader: impl Read, size: u64, cap: usize) -> io::Result<Vec<u8>> {
    let mut blob = Vec::with_capacity(usize::try_from(size).unwrap_or(cap).min(cap));
    let mut block = [0u8; 8192];
    while blob.len() < cap {
        let want = block.len().min(cap - blob.len());
        match reader.read(&mut block[..want]) {
            Ok(0) => break,
            Ok(n) => blob.extend_from_slice(&block[..n]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(blob)
}

/// The shard set of one directory after the selection pass.
pub(crate) struct ShardSet {
    /// The number of data shards.
    pub(crate) k: usize,
    /// The number of shards.
    pub(crate) n: usize,
    /// The length of the ciphertext in the data shards.
    pub(crate) ciphertext_len: u64,
    /// `n` positional slots (I-7). A slot holds a kept shard, or `None`.
    pub(crate) slots: Vec<Option<Vec<u8>>>,
    /// The number of slots with a usable copy.
    pub(crate) have: usize,
    /// Each slot with a shard file but no usable copy: the unusable slots,
    /// then the slots that failed their digest, each group in index order.
    /// This is the order of the stderr lines. Go `FailedIndex`.
    pub(crate) failed: Vec<usize>,
    /// Each slot with no shard file, in index order. Go `MissingIndex`.
    pub(crate) missing: Vec<usize>,
}

/// Opens the manifest of `dir` and selects the shards. Go `openShardSet`
/// for one directory.
///
/// The manifest is read before the identity files, so the manifest errors
/// come before an identity error, as in Go. An identity bundle gives
/// [`Error::NotBuilt`] with `bundle`, the feature of the command.
///
/// The pass reads each copy of each slot, so it is also the full scan of
/// `verify`: Go `scanAll` changes nothing for one directory.
///
/// # Errors
///
/// The errors of [`read_manifest_blob`], of the identity load, of
/// `envelope_manifest::open` and of the selection pass.
pub(crate) fn open_shard_set(
    session: &Session,
    identity_paths: &[PathBuf],
    dir: &Path,
    bundle: Feature,
    status: &mut dyn Write,
) -> Result<(ShardSet, Set), Error> {
    let manifest_path = envelope_filetxn::join(dir, MANIFEST_NAME);
    let blob = read_manifest_blob(&manifest_path)?;
    let set = crate::keys::load_set(identity_paths, session.cancel(), bundle)?;
    crate::keys::probe_v1_key(&set)?;
    let manifest = open_manifest(&set, &blob, &manifest_path, identity_paths)?;
    let shards = select_shards(session.cancel(), session.deps(), &manifest, dir, status)?;
    Ok((shards, set))
}

/// Opens the blob with one new view of the set. A wrong identity names the
/// identity path, and each other error names the manifest path, as in Go.
fn open_manifest(
    set: &Set,
    blob: &[u8],
    manifest_path: &Path,
    identity_paths: &[PathBuf],
) -> Result<Manifest, Error> {
    let keys = set.manifest_keys();
    let bridge = Bridge(&keys);
    envelope_manifest::open(blob, &bridge, &bridge).map_err(|error| {
        let path = if is_wrong_identity(&error) {
            identity_source(set, identity_paths)
        } else {
            manifest_path.to_path_buf()
        };
        Error::Manifest { error, path }
    })
}

/// What one copy of a slot is.
#[derive(Debug, PartialEq, Eq)]
enum Copy {
    /// No file at the path.
    Absent,
    /// Not a regular file of the stripe length, or a read failed.
    Unusable,
    /// The digest is not the digest of the manifest.
    FailedDigest,
    /// The digest matched. The bytes are kept if the reconstruction needs
    /// them.
    Usable(Option<Vec<u8>>),
}

/// Reads and checks the copy at `path`. Go `loadShard` and the digest
/// compare. If `keep` is false, the bytes are hashed in blocks and
/// released.
///
/// # Errors
///
/// [`Error::Canceled`] if the token is set before the open.
fn load_shard(
    cancel: &Cancel,
    deps: &Deps,
    path: &Path,
    stripe_len: u64,
    want: &[u8],
    keep: bool,
) -> Result<Copy, Error> {
    if let Some(at_load_shard) = &deps.at_load_shard {
        at_load_shard(path);
    }
    if cancel.is_set() {
        return Err(Error::Canceled);
    }
    let file = match open_read(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Copy::Absent),
        Err(_) => return Ok(Copy::Unusable),
    };
    let Ok(meta) = file.metadata() else {
        return Ok(Copy::Unusable);
    };
    if !meta.file_type().is_file() || meta.len() != stripe_len {
        return Ok(Copy::Unusable);
    }
    // The limit is one byte more than the stripe, so a file that grew after
    // the stat is unusable, as in Go.
    Ok(check_copy(
        file.take(stripe_len + 1),
        stripe_len,
        want,
        keep,
    ))
}

/// Reads one copy of `stripe_len` bytes and compares its digest with `want`.
/// A kept copy is read into one buffer. Each other copy is read in blocks
/// of [`HASH_BLOCK`] bytes and released (I-12).
fn check_copy(mut reader: impl Read, stripe_len: u64, want: &[u8], keep: bool) -> Copy {
    if keep {
        let Some(bytes) = read_exact_len(&mut reader, stripe_len) else {
            return Copy::Unusable;
        };
        if digest(&bytes).as_slice() != want {
            return Copy::FailedDigest;
        }
        return Copy::Usable(Some(bytes));
    }
    let Some(sum) = hash_exact_len(&mut reader, stripe_len) else {
        return Copy::Unusable;
    };
    if sum.as_slice() != want {
        return Copy::FailedDigest;
    }
    Copy::Usable(None)
}

/// Reads exactly `len` bytes into one buffer of that size, and checks that
/// the reader then ends. Gives `None` for a read error or another length.
fn read_exact_len(reader: &mut impl Read, len: u64) -> Option<Vec<u8>> {
    let size = usize::try_from(len).ok()?;
    let mut bytes = vec![0u8; size];
    let mut got = 0;
    while got < size {
        match reader.read(&mut bytes[got..]) {
            Ok(0) => return None,
            Ok(n) => got += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    at_end(reader).then_some(bytes)
}

/// Hashes the bytes of `reader` in blocks. Gives the digest if the reader
/// gives exactly `len` bytes, and `None` for a read error or another length.
fn hash_exact_len(reader: &mut impl Read, len: u64) -> Option<[u8; envelope_erasure::DIGEST_LEN]> {
    let mut hasher = ShardHasher::new();
    let mut block = vec![0u8; HASH_BLOCK];
    let mut total = 0u64;
    loop {
        match reader.read(&mut block) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&block[..n]);
                total += n as u64;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    (total == len).then(|| hasher.finalize())
}

/// Tells if `reader` has no more bytes. A read error is not an end.
fn at_end(reader: &mut impl Read) -> bool {
    let mut probe = [0u8; 1];
    loop {
        match reader.read(&mut probe) {
            Ok(0) => return true,
            Ok(_) => return false,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
}

/// The selection pass for one directory. Go `selectShards` with
/// `scanAll == false` and one directory.
///
/// The stderr lines keep the two-phase order of Go: each "unusable" line,
/// then each "failed digest" line.
///
/// # Errors
///
/// [`Error::Canceled`] if the token is set before a shard open.
fn select_shards(
    cancel: &Cancel,
    deps: &Deps,
    manifest: &Manifest,
    dir: &Path,
    status: &mut dyn Write,
) -> Result<ShardSet, Error> {
    let fields = manifest.fields();
    // The shape check of the manifest keeps 1 <= k < n <= 256 and the
    // lengths at zero or more.
    let k = usize::try_from(fields.k).expect("an open manifest has a valid k");
    let n = usize::try_from(fields.n).expect("an open manifest has a valid n");
    let stripe_len = u64::try_from(fields.stripe_len).expect("an open manifest has a length");
    let ciphertext_len =
        u64::try_from(fields.ciphertext_len).expect("an open manifest has a length");

    let mut slots: Vec<Option<Vec<u8>>> = (0..n).map(|_| None).collect();
    let mut unusable = Vec::new();
    let mut failed_digest = Vec::new();
    let mut missing = Vec::new();
    let mut usable = 0usize;
    let mut lost_data = 0usize;
    let mut kept_parity = 0usize;
    for (index, want) in fields.digests.iter().enumerate() {
        let keep = keep_every_shard(deps) || index < k || kept_parity < lost_data;
        let path = envelope_filetxn::join(dir, &shard_name(index));
        match load_shard(cancel, deps, &path, stripe_len, want, keep)? {
            Copy::Absent => missing.push(index),
            Copy::Unusable => unusable.push(index),
            Copy::FailedDigest => failed_digest.push(index),
            Copy::Usable(bytes) => {
                usable += 1;
                if index >= k && bytes.is_some() {
                    kept_parity += 1;
                }
                slots[index] = bytes;
            }
        }
        if index < k && slots[index].is_none() {
            lost_data += 1;
        }
    }
    let failed = [unusable.as_slice(), &failed_digest].concat();
    // A status line that cannot be written does not stop the restore, as in
    // Go.
    for index in unusable {
        let _ = writeln!(status, "unusable shard at index {index}");
    }
    for index in failed_digest {
        let _ = writeln!(status, "failed digest at index {index}");
    }
    // Go counts a shard with no bytes as absent.
    let have = if stripe_len == 0 { 0 } else { usable };
    Ok(ShardSet {
        k,
        n,
        ciphertext_len,
        slots,
        have,
        failed,
        missing,
    })
}

/// Tells if the selection keeps each usable copy. A test compares the
/// selection with such a pass. Production keeps only the needed copies.
#[cfg(test)]
fn keep_every_shard(deps: &Deps) -> bool {
    deps.keep_every_shard
}

/// Tells if the selection keeps each usable copy: never in production.
#[cfg(not(test))]
fn keep_every_shard(_: &Deps) -> bool {
    false
}

#[cfg(test)]
mod tests;
