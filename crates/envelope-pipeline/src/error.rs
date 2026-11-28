//! The error of a command. Each text is the Go text.

use std::ffi::OsStr;
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use envelope_filetxn::OsError;

/// A feature that a later phase adds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Feature {
    /// Hybrid `mlkem768x25519` keys.
    HybridKeys,
}

impl Feature {
    /// The text of the error: `<feature> is not built yet`.
    fn text(self) -> &'static str {
        match self {
            Feature::HybridKeys => "hybrid keys are not built yet",
        }
    }
}

/// The error of a command.
///
/// Each variant that names a path holds the path as the operator gave it, or
/// as Go `filepath.Join` makes it. [`Error::render`] gives the Go text with
/// the bytes of each path.
#[derive(Debug)]
pub enum Error {
    /// An identity operation failed. The text is the Go text.
    Key(envelope_key::Error),
    /// The input needs a feature that is not built yet. The command changed
    /// no file. The exit code is 1.
    NotBuilt(Feature),
    /// The command has no `-in` directory. The parser of the binary refuses
    /// this case first.
    NoInDirectory,
    /// The `.partial` file of an earlier restore exists. Go
    /// `ErrPartialExists` with the path.
    PartialExists(PathBuf),
    /// A check of an `-in` directory failed: the stat or the open. Go
    /// `-in <dir>: <error>` of `resolveInDirs`, with the directory as the
    /// operator gave it. Only a run with two or more `-in` values checks
    /// the directories.
    InDir(OsError),
    /// An `-in` value is not a directory. Go `-in <dir>: not a directory`.
    InDirNotDirectory(PathBuf),
    /// The shard directory has no `manifest.age`. Go `ErrNoManifest` with the
    /// path of the manifest.
    NoManifest(PathBuf),
    /// No `-in` directory of a run with many directories has
    /// `manifest.age`. Go `ErrNoManifest` with each path that was searched,
    /// in `-in` order.
    NoManifestSearched(Vec<PathBuf>),
    /// The pin of the identity bundle did not give the MAC key of a v2
    /// split. Go `identity bundle pin: %w` of `pinErr`. The value is the
    /// error of the unwrap. No shard and no manifest was written.
    Pin(envelope_key::Error),
    /// `split` has no `-recipient`, and the identity bundle records a plugin
    /// recipient. This build cannot encrypt to it (FR-RS-11), so the split
    /// refuses the recorded set before `-out` is touched. The value is the
    /// refusal of [`envelope_key::parse_recipients`]. This error is not a Go
    /// error: the Go binary uses the plugin.
    RecordedPluginRecipient(envelope_key::Error),
    /// `recipient` of a file with a plugin identity and no bundle: the stub
    /// holds no public key. Go `ErrNoLocalRecipient` with the hint of
    /// `errNoLocalRecipient`.
    NoLocalRecipient,
    /// Two manifests authenticated and their MACs are not equal (ADR 0010).
    /// Go `ErrConflictingManifests`. No shard was read.
    ConflictingManifests {
        /// The manifest that the run chose first, in `-in` order.
        first: PathBuf,
        /// The manifest that does not agree with `first`.
        second: PathBuf,
        /// The two manifests have different versions.
        mixed: bool,
    },
    /// `manifest.age` is not a regular file.
    ManifestNotRegular(PathBuf),
    /// `manifest.age` is larger than the cap of `envelope-crypt`. Go
    /// `ErrManifestTooLarge` with the path.
    ManifestTooLarge(PathBuf),
    /// A call of the operating system failed, with the text of Go
    /// `*os.PathError`.
    File(OsError),
    /// The manifest did not open. The text is the error and the path: the
    /// path of the manifest, or the identity path for a wrong identity, as
    /// in Go.
    Manifest {
        /// The error of `envelope_manifest::open`.
        error: envelope_manifest::Error,
        /// The path after the error text.
        path: PathBuf,
    },
    /// An error of the coder, for example too few usable shards.
    Erasure(envelope_erasure::Error),
    /// No shard matched the manifest. Go `ErrStaleManifest` in the text of
    /// the Go restore.
    StaleManifest {
        /// The number of shards of the manifest.
        n: usize,
        /// The number of shards that a restore needs: `k`.
        need: usize,
    },
    /// The cancel token was set. The text is the Go text of
    /// `context.Canceled`.
    Canceled,
    /// `verify` decrypted the payload, and at least one shard file had no
    /// usable copy. Go `ErrDamaged`.
    Damaged,
    /// The `.partial` file could not be made. Go `create <path>: <error>`.
    CreatePartial(OsError),
    /// The decrypt of the payload failed, or the token was set before the
    /// commit. Go `payload: <error>`.
    Payload(Box<Error>),
    /// The sync of the `.partial` file failed. Go `sync <path>: <error>`.
    SyncPartial(OsError),
    /// The rename succeeded, and the sync of the directory failed. Go
    /// `ErrDirSync` with the output path.
    DirSync {
        /// The output path.
        out: PathBuf,
        /// The error of the directory sync.
        error: envelope_filetxn::Error,
    },
    /// The rename onto the output path failed. Go `rename onto <out>:
    /// <error>`.
    Rename {
        /// The output path.
        out: PathBuf,
        /// The error of the rename.
        error: envelope_filetxn::Error,
    },
    /// The `-out` directory of `split` has an entry. Go `ErrOutDirNotEmpty`
    /// with the directory as the operator gave it.
    OutDirNotEmpty(PathBuf),
    /// The ciphertext is shorter than `k` bytes, so a shard would be empty.
    /// The text names the two numbers, as in Go.
    CiphertextTooShort {
        /// The length of the ciphertext.
        len: u64,
        /// The number of data shards.
        k: usize,
    },
    /// The encrypt of the input failed. The text is the error of
    /// `envelope-crypt`, unchanged, as in Go.
    Encrypt(envelope_crypt::Error),
    /// The seal of the manifest failed. The text is the error of
    /// `envelope_manifest::seal`, unchanged, as in Go.
    Seal(envelope_manifest::Error),
    /// A step of a file transaction failed: for example the rename of
    /// `manifest.age.tmp` or the sync of a parent directory. The text is the
    /// Go text of the step.
    Txn(envelope_filetxn::Error),
    /// A command failed, and the removal of its own files also failed. The
    /// text has one line for each error, as Go `errors.Join` gives.
    Abort {
        /// The error of the command.
        error: Box<Error>,
        /// The error of the removal.
        abort: envelope_filetxn::Error,
    },
}

/// Gives `text`, `": "` and the bytes of `path`.
pub(crate) fn with_path(text: &[u8], path: &Path) -> Vec<u8> {
    [text, b": ", path.as_os_str().as_bytes()].concat()
}

/// Gives `prefix`, the bytes of `path`, `": "` and `inner`.
fn path_prefix(prefix: &[u8], path: &Path, inner: &[u8]) -> Vec<u8> {
    [prefix, path.as_os_str().as_bytes(), b": ", inner].concat()
}

/// The text of an error of `envelope_manifest::open`. The error of the key
/// source is an [`envelope_key::Error`], whose bytes the function keeps.
pub(crate) fn manifest_text(error: &envelope_manifest::Error) -> Vec<u8> {
    match error {
        envelope_manifest::Error::Other(inner) => match inner.downcast_ref::<envelope_key::Error>()
        {
            Some(key) => key.render(),
            None => inner.to_string().into_bytes(),
        },
        other => other.to_string().into_bytes(),
    }
}

impl Error {
    /// Tells if the error is a recipient string that this build cannot use:
    /// [`envelope_key::Error::BadRecipient`], also as a member of a joined
    /// error. This is Go `errors.Is(err, ErrBadRecipient)`. The binary makes
    /// a usage error from it.
    pub fn is_bad_recipient(&self) -> bool {
        match self {
            Error::Key(error) => error.any(&|e| matches!(e, envelope_key::Error::BadRecipient(_))),
            _ => false,
        }
    }

    /// The Go text of the error, as bytes. A path can hold bytes that are not
    /// UTF-8, and the binary writes them as they are.
    pub fn render(&self) -> Vec<u8> {
        match self {
            Error::Key(error) => error.render(),
            Error::NotBuilt(feature) => feature.text().as_bytes().to_vec(),
            Error::Pin(error) => [b"identity bundle pin: ".as_slice(), &error.render()].concat(),
            Error::RecordedPluginRecipient(error) => [
                b"the identity bundle records a recipient that this build cannot encrypt to; \
                  give native recipients with -recipient: "
                    .as_slice(),
                &error.render(),
            ]
            .concat(),
            Error::NoLocalRecipient => [
                envelope_key::Error::NoLocalRecipient.render().as_slice(),
                b": record it with envelope bind, or get it from the plugin's own listing",
            ]
            .concat(),
            Error::NoInDirectory => b"at least one -in directory is required".to_vec(),
            Error::PartialExists(path) => {
                with_path(b"a .partial file from a previous run is present", path)
            }
            Error::InDir(error) => path_prefix(b"-in ", error.path(), &error.render()),
            Error::InDirNotDirectory(path) => path_prefix(b"-in ", path, b"not a directory"),
            Error::NoManifest(path) => with_path(b"no manifest.age in the shard directory", path),
            Error::NoManifestSearched(paths) => {
                let searched: Vec<&[u8]> = paths
                    .iter()
                    .map(|path| path.as_os_str().as_bytes())
                    .collect();
                [
                    b"no manifest.age in the shard directory: searched ".as_slice(),
                    &searched.join(b", ".as_slice()),
                ]
                .concat()
            }
            Error::ConflictingManifests {
                first,
                second,
                mixed,
            } => {
                let tail: &[u8] = if *mixed {
                    b": these directories hold manifests from different splits"
                } else {
                    b" describe different shard sets"
                };
                [
                    b"conflicting manifests: ".as_slice(),
                    first.as_os_str().as_bytes(),
                    b" and ",
                    second.as_os_str().as_bytes(),
                    tail,
                ]
                .concat()
            }
            Error::ManifestNotRegular(path) => {
                with_path(b"manifest.age is not a regular file", path)
            }
            Error::ManifestTooLarge(path) => with_path(b"manifest.age exceeds size limit", path),
            Error::File(error) => error.render(),
            Error::Manifest { error, path } => with_path(&manifest_text(error), path),
            Error::Erasure(error) => error.to_string().into_bytes(),
            Error::StaleManifest { n, need } => format!(
                "0 of {n} shards matched the manifest \u{2014} the manifest may not belong to \
                 this shard set.: {}: no shard matched the manifest",
                envelope_erasure::Error::TooFewShards {
                    need: *need,
                    have: 0
                }
            )
            .into_bytes(),
            Error::Canceled => b"context canceled".to_vec(),
            Error::Damaged => {
                b"shard set is damaged: at least one shard failed its digest".to_vec()
            }
            Error::CreatePartial(error) => path_prefix(b"create ", error.path(), &error.render()),
            Error::Payload(error) => [b"payload: ".as_slice(), &error.render()].concat(),
            Error::SyncPartial(error) => path_prefix(b"sync ", error.path(), &error.render()),
            Error::DirSync { out, error } => path_prefix(
                b"output written but directory could not be synced: ",
                out,
                &error.render(),
            ),
            Error::Rename { out, error } => path_prefix(b"rename onto ", out, &error.render()),
            Error::Abort { error, abort } => {
                [error.render().as_slice(), b"\n", &abort.render()].concat()
            }
            Error::OutDirNotEmpty(out) => with_path(b"output directory is not empty", out),
            Error::CiphertextTooShort { len, k } => {
                format!("ciphertext is {len} bytes, shorter than k={k}").into_bytes()
            }
            Error::Encrypt(error) => error.to_string().into_bytes(),
            Error::Seal(error) => manifest_text(error),
            Error::Txn(error) => error.render(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&OsStr::from_bytes(&self.render()).to_string_lossy())
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Key(error) | Error::Pin(error) | Error::RecordedPluginRecipient(error) => {
                Some(error)
            }
            Error::File(error)
            | Error::InDir(error)
            | Error::CreatePartial(error)
            | Error::SyncPartial(error) => Some(error),
            Error::Manifest { error, .. } => Some(error),
            Error::Erasure(error) => Some(error),
            Error::Payload(error) | Error::Abort { error, .. } => Some(error.as_ref()),
            Error::DirSync { error, .. } | Error::Rename { error, .. } | Error::Txn(error) => {
                Some(error)
            }
            Error::Encrypt(error) => Some(error),
            Error::Seal(error) => Some(error),
            Error::NotBuilt(_)
            | Error::NoLocalRecipient
            | Error::NoInDirectory
            | Error::PartialExists(_)
            | Error::InDirNotDirectory(_)
            | Error::NoManifest(_)
            | Error::NoManifestSearched(_)
            | Error::ConflictingManifests { .. }
            | Error::ManifestNotRegular(_)
            | Error::ManifestTooLarge(_)
            | Error::StaleManifest { .. }
            | Error::Canceled
            | Error::Damaged
            | Error::OutDirNotEmpty(_)
            | Error::CiphertextTooShort { .. } => None,
        }
    }
}

impl From<envelope_key::Error> for Error {
    fn from(error: envelope_key::Error) -> Error {
        Error::Key(error)
    }
}

impl From<OsError> for Error {
    fn from(error: OsError) -> Error {
        Error::File(error)
    }
}

impl From<envelope_erasure::Error> for Error {
    fn from(error: envelope_erasure::Error) -> Error {
        Error::Erasure(error)
    }
}

#[cfg(test)]
mod tests;
