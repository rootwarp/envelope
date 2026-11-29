//! The input set of the `-in` directories: the directories, the manifest,
//! then the selection of the shards. The Go sources are
//! `internal/pipeline/inset.go` and the helpers of
//! `internal/pipeline/restore.go`. ADR 0009, ADR 0010, ADR 0011 and ADR 0016
//! give the rules.
//!
//! # The manifest
//!
//! Each directory can hold a copy of `manifest.age`. The run reads each
//! copy, groups the equal blobs by SHA-256 and decrypts one blob of each
//! group. Two authentic manifests agree if and only if their MACs are
//! equal. A conflict stops the run before a shard is read.
//!
//! # The selection pass
//!
//! The pass reads and checks each slot in index order, and each copy of a
//! slot in `-in` order, as Go does. The first usable copy of a slot wins.
//! The pass keeps the bytes of a shard only if the reconstruction needs
//! them (architecture section 9.3, I-12):
//!
//! - For a slot in `0..k`, it keeps the first usable copy. `d` is the number
//!   of data slots with no usable copy.
//! - For a slot in `k..n`, it keeps the first usable copy while fewer than
//!   `d` parity shards are kept. It reads each other copy in blocks of
//!   64 KiB, hashes it, compares the digest and releases it.
//!
//! `have` counts each slot with a usable copy, so the stderr lines and the
//! counts of the errors are those of the Go binary.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use envelope_erasure::{ShardHasher, digest};
use envelope_filetxn::OsError;
use envelope_key::Set;
use envelope_manifest::Manifest;

use crate::deps::Deps;
use crate::error::{Error, manifest_text, with_path};
use crate::identity;
use crate::keys::{Bridge, identity_source, is_canceled, is_wrong_identity};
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

/// The shard set after the selection pass.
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
    /// Each slot with a shard file but no usable copy, grouped by the reason
    /// of its first rejected copy: the unusable slots, then the slots that
    /// failed their digest, each group in index order. This is the order of
    /// the stderr lines. Go `FailedIndex`.
    pub(crate) failed: Vec<usize>,
    /// Each slot with no shard file in any `-in` directory, in index order.
    /// Go `MissingIndex`.
    pub(crate) missing: Vec<usize>,
}

/// Opens the manifest of the `-in` directories and selects the shards. Go
/// `openShardSet`.
///
/// The steps are in the Go order:
///
/// 1. Check the directories and remove the second spelling of a directory
///    ([`resolve_in_dirs`]). Each output form follows the list after this
///    step: one directory gives the lines of one directory.
/// 2. Read each `manifest.age`, before the identity files, so that the
///    manifest errors come before an identity error.
/// 3. Load the identities. A set of plugin identities only stops with no
///    terminal. With a plugin identity, write `using <path>` and the budget
///    line (module `identity`). Then choose the manifest
///    ([`choose_manifest`]). Two authentic manifests that do not agree stop
///    the run before a shard is read.
/// 4. Select the shards ([`select_shards`]). `scan_all` is the only
///    difference between `verify` (true) and `restore` (false), as ADR 0011
///    gives.
///
/// # Errors
///
/// [`Error::NoInDirectory`], the errors of [`resolve_in_dirs`], the
/// manifest errors, the identity errors, [`Error::ConflictingManifests`]
/// and the errors of the selection pass.
pub(crate) fn open_shard_set(
    session: &Session,
    identity_paths: &[PathBuf],
    in_dirs: &[PathBuf],
    scan_all: bool,
    status: &mut dyn Write,
) -> Result<(ShardSet, Set), Error> {
    if in_dirs.is_empty() {
        return Err(Error::NoInDirectory);
    }
    let dirs = resolve_in_dirs(in_dirs)?;
    // Each output form follows the list after the dedup, never the number
    // of -in values: two spellings of one directory give the output of one
    // directory.
    let multi = dirs.len() > 1;

    let (candidates, searched) = gather_manifests(&dirs);
    if candidates.is_empty() {
        return Err(no_manifest_err(multi, searched));
    }
    if candidates.iter().all(|candidate| candidate.blob.is_err()) {
        let first = candidates.into_iter().next().expect("a candidate exists");
        return Err(first.blob.expect_err("each read failed"));
    }
    let (groups, order) = group_candidates(candidates);

    // Each plugin attempt of the set starts its plugin through the transport
    // of the session, and writes on the terminal of the session.
    let set = crate::keys::load_set(identity_paths, session.cancel())?
        .with_transport(session.transport())
        .with_terminal(session.terminal());
    // A set of plugin identities only stops here with no terminal, before
    // any plugin starts. A native identity with a scalar never needs it.
    identity::refuse_without_terminal(&set, session)?;
    if !identity::has_native_scalar(&set) {
        identity::note_first_plugin(&set, session, status);
    }
    // Each term of the budget is known here, and no plugin identity was
    // tried yet.
    identity::announce_budget(status, dirs.len(), groups.len(), &set);
    crate::keys::probe_v1_key(&set)?;
    let identity_path = identity_source(&set, identity_paths);
    let manifest = choose_manifest(
        &set,
        session.deps(),
        &groups,
        order,
        &identity_path,
        multi,
        status,
    )?;
    drop(groups);
    // Positional slots (I-7): no code compacts them.
    let shards = select_shards(
        session.cancel(),
        session.deps(),
        &manifest,
        &dirs,
        Scan {
            all: scan_all,
            multi,
        },
        status,
    )?;
    Ok((shards, set))
}

/// Checks the `-in` directories and removes each later spelling of a
/// directory. Go `resolveInDirs`.
///
/// With one directory, nothing is checked: the absent manifest is then the
/// diagnosis, and that Go text does not change. With two or more, each
/// directory must exist, be a directory and open, before anything is
/// read. Two values are one directory if their device and inode are equal
/// (Go `os.SameFile`), not if their strings are equal. The first spelling
/// is kept, and each diagnostic uses it as the operator gave it.
///
/// # Errors
///
/// - [`Error::InDir`] for a failed stat or open.
/// - [`Error::InDirNotDirectory`] for a value that is not a directory.
pub(crate) fn resolve_in_dirs(given: &[PathBuf]) -> Result<Vec<PathBuf>, Error> {
    if let [one] = given {
        return Ok(vec![one.clone()]);
    }
    let mut kept: Vec<(PathBuf, (u64, u64))> = Vec::with_capacity(given.len());
    for dir in given {
        let meta =
            fs::metadata(dir).map_err(|error| Error::InDir(OsError::new("stat", dir, error)))?;
        if !meta.is_dir() {
            return Err(Error::InDirNotDirectory(dir.clone()));
        }
        // Mode 0000 passes the stat. The open refuses it.
        File::open(dir).map_err(|error| Error::InDir(OsError::new("open", dir, error)))?;
        let id = (meta.dev(), meta.ino());
        if kept.iter().all(|(_, other)| *other != id) {
            kept.push((dir.clone(), id));
        }
    }
    Ok(kept.into_iter().map(|(dir, _)| dir).collect())
}

/// One `manifest.age` that the run found: its path and its bytes, or the
/// error of its read.
pub(crate) struct Candidate {
    /// `<dir>/manifest.age`, Go `filepath.Join` of the directory as given.
    pub(crate) path: PathBuf,
    /// The bytes of the file, or the error of the read.
    pub(crate) blob: Result<Vec<u8>, Error>,
}

/// Reads `manifest.age` of each directory, in `-in` order. Go
/// `gatherManifests`.
///
/// An absent file gives no candidate: that is the normal case of a scatter.
/// Each other read gives a candidate, also a failed read. The second value
/// is each path that the function searched.
pub(crate) fn gather_manifests(dirs: &[PathBuf]) -> (Vec<Candidate>, Vec<PathBuf>) {
    let mut candidates = Vec::new();
    let mut searched = Vec::with_capacity(dirs.len());
    for dir in dirs {
        let path = envelope_filetxn::join(dir, MANIFEST_NAME);
        searched.push(path.clone());
        match read_manifest_blob(&path) {
            Err(Error::NoManifest(_)) => {}
            blob => candidates.push(Candidate { path, blob }),
        }
    }
    (candidates, searched)
}

/// The error of a run with no manifest. Go `noManifestErr`: the branch is on
/// `multi`, the flag of each other output form.
pub(crate) fn no_manifest_err(multi: bool, mut searched: Vec<PathBuf>) -> Error {
    if multi {
        Error::NoManifestSearched(searched)
    } else {
        Error::NoManifest(searched.swap_remove(0))
    }
}

/// The candidates whose blobs are byte for byte equal. Go `manifestGroup`.
pub(crate) struct ManifestGroup {
    /// The blob of the group.
    pub(crate) blob: Vec<u8>,
    /// The path of each member, in `-in` order. The first path is the
    /// representative.
    pub(crate) paths: Vec<PathBuf>,
}

/// One candidate in `-in` order. Go `memberRef`.
pub(crate) enum Member {
    /// A candidate whose read failed. Each one is a group of its own, so
    /// each failed path gets its own diagnostic.
    Unread(Error),
    /// Member `k` of the group `group`.
    Copy {
        /// The index of the group.
        group: usize,
        /// The index of the path in the group.
        k: usize,
    },
}

/// Groups the candidates whose read succeeded by the SHA-256 of the blob
/// that the run already read (ADR 0016). Go `groupCandidates`.
///
/// Equal blobs decrypt to equal bodies and equal MACs, so one decrypt
/// decides for the group. Three rules make the dedup invisible:
///
/// 1. The dedup removes decrypts, never diagnostics. [`choose_manifest`]
///    replays the outcome of a group for each member, at the position of
///    the member in `-in` order.
/// 2. Only a read that succeeded is grouped. Each failed read is a member of
///    its own ([`Member::Unread`]).
/// 3. The version and the MAC key come from each decrypt, never before it.
///
/// The second value has one member for each candidate, in `-in` order. It
/// is the only record of the positions.
pub(crate) fn group_candidates(candidates: Vec<Candidate>) -> (Vec<ManifestGroup>, Vec<Member>) {
    let mut groups: Vec<ManifestGroup> = Vec::with_capacity(candidates.len());
    let mut order = Vec::with_capacity(candidates.len());
    // Local to this call: at most one entry for each candidate.
    let mut seen: HashMap<[u8; envelope_erasure::DIGEST_LEN], usize> = HashMap::new();
    for Candidate { path, blob } in candidates {
        let blob = match blob {
            Ok(blob) => blob,
            Err(error) => {
                order.push(Member::Unread(error));
                continue;
            }
        };
        let sum = digest(&blob);
        if let Some(&group) = seen.get(&sum) {
            order.push(Member::Copy {
                group,
                k: groups[group].paths.len(),
            });
            groups[group].paths.push(path);
            continue;
        }
        seen.insert(sum, groups.len());
        order.push(Member::Copy {
            group: groups.len(),
            k: 0,
        });
        groups.push(ManifestGroup {
            blob,
            paths: vec![path],
        });
    }
    (groups, order)
}

/// Chooses the manifest of the run. Go `chooseManifest`.
///
/// Two manifests that authenticated agree if and only if their MACs are
/// equal (ADR 0010). The pass is in `-in` order. A group opens at its first
/// member, and its outcome is replayed for each later member at the
/// position of that member. A conflict stops the pass at once, so no group
/// after it opens and no shard is read.
///
/// The failure of each candidate is buffered. If a manifest is chosen and
/// the run has many directories, each failure goes to `status`, one line
/// for each, in `-in` order. If no manifest authenticates, the error is the
/// first failure in `-in` order and `status` gets nothing. A wrong identity
/// then names `identity_path`, and each line on `status` names the
/// manifest path.
///
/// # Errors
///
/// [`Error::ConflictingManifests`], or the first failure.
pub(crate) fn choose_manifest(
    set: &Set,
    deps: &Deps,
    groups: &[ManifestGroup],
    order: Vec<Member>,
    identity_path: &Path,
    multi: bool,
    status: &mut dyn Write,
) -> Result<Manifest, Error> {
    let mut chosen: Option<(Manifest, &Path)> = None;
    let mut first_error: Option<Error> = None;
    let mut notes: Vec<Vec<u8>> = Vec::new();
    // For each group: None before its open, then the text of its open
    // error, or None in the inner option for a manifest that opened.
    let mut outcomes: Vec<Option<Option<Vec<u8>>>> = vec![None; groups.len()];
    for member in order {
        let (group, k) = match member {
            Member::Unread(error) => {
                // read_manifest_blob already gave an error with the path.
                notes.push(error.render());
                first_error.get_or_insert(error);
                continue;
            }
            Member::Copy { group, k } => (group, k),
        };
        let ManifestGroup { blob, paths } = &groups[group];
        if outcomes[group].is_none() {
            let failure = match open_manifest(set, blob, deps) {
                Ok(manifest) => {
                    match &chosen {
                        None => chosen = Some((manifest, &paths[0])),
                        Some((first, first_path)) if first.mac() != manifest.mac() => {
                            return Err(Error::ConflictingManifests {
                                first: first_path.to_path_buf(),
                                second: paths[0].clone(),
                                mixed: first.fields().version != manifest.fields().version,
                            });
                        }
                        Some(_) => {}
                    }
                    None
                }
                Err(error) => {
                    // A signal stops the run here. The cancel is not the
                    // failure of one copy, so it is never a note.
                    let error = match canceled(error, &paths[k]) {
                        Ok(cancel) => return Err(cancel),
                        Err(error) => error,
                    };
                    let text = manifest_text(&error);
                    if first_error.is_none() {
                        let path = if is_wrong_identity(&error) {
                            identity_path.to_path_buf()
                        } else {
                            paths[k].clone()
                        };
                        first_error = Some(Error::Manifest { error, path });
                    }
                    Some(text)
                }
            };
            outcomes[group] = Some(failure);
        }
        if let Some(Some(text)) = &outcomes[group] {
            notes.push(with_path(text, &paths[k]));
        }
    }
    let Some((manifest, _)) = chosen else {
        return Err(first_error.expect("each member that is not chosen sets the first error"));
    };
    if multi {
        // A status line that cannot be written does not stop the run, as
        // in Go.
        for note in notes {
            let _ = status.write_all(&[note.as_slice(), b"\n"].concat());
        }
    }
    Ok(manifest)
}

/// Gives the error of the run if `error` holds a cancel, and gives back
/// each other error.
///
/// The set reads the token before each identity attempt. A cancel after a
/// failed attempt joins that failure and the cancel. Only the cancel is
/// kept, so each cancel in a manifest decrypt gives one line,
/// `context canceled: <path>`, with the path of the manifest.
fn canceled(
    error: envelope_manifest::Error,
    path: &Path,
) -> Result<Error, envelope_manifest::Error> {
    if !is_canceled(&error) {
        return Err(error);
    }
    Ok(Error::Manifest {
        error: envelope_manifest::Error::other(envelope_key::Error::Joined(vec![
            envelope_key::Error::Crypt(envelope_crypt::Error::Canceled),
        ])),
        path: path.to_path_buf(),
    })
}

/// Opens the blob with one new view of the set. The MAC key of a v1
/// manifest is then the key of the identity that decrypted the blob (I-10).
fn open_manifest(
    set: &Set,
    blob: &[u8],
    deps: &Deps,
) -> Result<Manifest, envelope_manifest::Error> {
    let keys = set.manifest_keys();
    let bridge = Bridge(&keys);
    record_open(deps, blob);
    envelope_manifest::open(blob, &bridge, &bridge)
}

/// Records the SHA-256 of each blob that a test run decrypts: the counting
/// opener of the Go tests. Then calls the test hook with the number of the
/// decrypt, before the decrypt.
#[cfg(test)]
fn record_open(deps: &Deps, blob: &[u8]) {
    deps.manifest_opens.borrow_mut().push(digest(blob));
    if let Some(before_manifest_open) = &deps.before_manifest_open {
        before_manifest_open(deps.manifest_opens.borrow().len());
    }
}

/// Records nothing in production.
#[cfg(not(test))]
fn record_open(_: &Deps, _: &[u8]) {}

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

/// The scan flags of the selection pass.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Scan {
    /// Read each copy of each slot: `verify`. Else stop at the first usable
    /// copy of a slot: `restore` (ADR 0011).
    pub(crate) all: bool,
    /// The run has two or more directories after the dedup. Each stderr
    /// line then names the path of the copy.
    pub(crate) multi: bool,
}

/// The reason of the first rejected copy of a slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reject {
    /// Not a regular file of the stripe length, or a read failed.
    Unusable,
    /// The digest is not the digest of the manifest.
    Digest,
}

/// The selection pass. Go `selectShards`.
///
/// For each slot in index order, the pass reads the copy in each directory,
/// in `-in` order. The first usable copy of a slot wins, and a later copy
/// never replaces it. `restore` stops at that copy and opens no later
/// directory for the slot. `verify` (`scan.all`) reads each copy and reports
/// each copy that is not usable.
///
/// The pass keeps the bytes of a copy only if the reconstruction needs
/// them (I-12): the first usable copy of a data slot, and the first usable
/// copy of a parity slot while fewer parity shards are kept than data slots
/// are lost. Each other copy is hashed in blocks and released. Thus the pass
/// keeps at most `k` shards for any number of directories.
///
/// The stderr lines keep the two-phase order of Go: each "unusable" line,
/// then each "failed digest" line, each phase in the order of the reads.
/// With many directories, each line names the path of the copy.
///
/// # Errors
///
/// [`Error::Canceled`] if the token is set before a shard open.
fn select_shards(
    cancel: &Cancel,
    deps: &Deps,
    manifest: &Manifest,
    dirs: &[PathBuf],
    scan: Scan,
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
    let mut unusable_lines = Vec::new();
    let mut digest_lines = Vec::new();
    let mut failed_unusable = Vec::new();
    let mut failed_digest = Vec::new();
    let mut missing = Vec::new();
    let mut usable = 0usize;
    let mut lost_data = 0usize;
    let mut kept_parity = 0usize;
    for (index, want) in fields.digests.iter().enumerate() {
        let name = shard_name(index);
        let mut found = false;
        let mut first_reject = None;
        for dir in dirs {
            if found && !scan.all {
                break;
            }
            let keep = !found && (keep_every_shard(deps) || index < k || kept_parity < lost_data);
            let path = envelope_filetxn::join(dir, &name);
            let reject = match load_shard(cancel, deps, &path, stripe_len, want, keep)? {
                Copy::Absent => continue,
                Copy::Unusable => {
                    unusable_lines.push((index, path));
                    Reject::Unusable
                }
                Copy::FailedDigest => {
                    digest_lines.push((index, path));
                    Reject::Digest
                }
                Copy::Usable(bytes) => {
                    if !found {
                        found = true;
                        usable += 1;
                        if index >= k && bytes.is_some() {
                            kept_parity += 1;
                        }
                        slots[index] = bytes;
                    }
                    continue;
                }
            };
            first_reject.get_or_insert(reject);
        }
        if !found {
            match first_reject {
                Some(Reject::Unusable) => failed_unusable.push(index),
                Some(Reject::Digest) => failed_digest.push(index),
                None => missing.push(index),
            }
            if index < k {
                lost_data += 1;
            }
        }
    }
    write_lines(
        status,
        "unusable shard at index",
        &unusable_lines,
        scan.multi,
    );
    write_lines(status, "failed digest at index", &digest_lines, scan.multi);
    // Go counts a shard with no bytes as absent.
    let have = if stripe_len == 0 { 0 } else { usable };
    Ok(ShardSet {
        k,
        n,
        ciphertext_len,
        slots,
        have,
        failed: [failed_unusable, failed_digest].concat(),
        missing,
    })
}

/// Writes one line `<text> <index>` for each rejected copy, with `: <path>`
/// if the run has many directories. The path keeps each byte that is not
/// UTF-8. A status line that cannot be written does not stop the restore,
/// as in Go.
fn write_lines(status: &mut dyn Write, text: &str, lines: &[(usize, PathBuf)], multi: bool) {
    for (index, path) in lines {
        let line = if multi {
            [
                format!("{text} {index}: ").as_bytes(),
                path.as_os_str().as_bytes(),
                b"\n",
            ]
            .concat()
        } else {
            format!("{text} {index}\n").into_bytes()
        };
        let _ = status.write_all(&line);
    }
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
