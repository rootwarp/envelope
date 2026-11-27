//! File transactions: create, commit, abort and directory sync.
//!
//! The Go source is `internal/filetxn/filetxn.go`. A [`Txn`] records which
//! paths one file operation made and if that operation committed. Thus
//! [`Txn::abort`] removes only those paths (I-15).
//!
//! [`Txn::create`] always opens with `O_WRONLY | O_CREAT | O_EXCL` and takes
//! the mode as a parameter. The transaction does no chmod and owns no write
//! tail. Directories are not transactional.
//!
//! The crate depends on the standard library only (D13).
//!
//! # Errors
//!
//! Each error text is the Go text. [`OsError`] is a failed call of the
//! operating system with the text of Go `*os.PathError`, and [`errno_text`]
//! gives the Go text of an errno. The binary uses the same function for its
//! stdout.
//!
//! # Sync on darwin
//!
//! [`sync_file`] is the sync of Go `File.Sync`. [`std::fs::File::sync_all`]
//! of Rust 1.99 is `fcntl(F_FULLFSYNC)` on darwin and `fsync` on Linux, and
//! it repeats the call on `EINTR`. It has no fallback for `ENOTSUP`. The Go
//! code calls `fsync` after an `ENOTSUP` from `F_FULLFSYNC`, for example on
//! an SMB mount. On darwin, [`sync_file`] does the same. The call of `fsync`
//! is the only unsafe code of the crate. [`Txn::sync_dir`] uses
//! [`sync_file`] and then tolerates `ENOTSUP` and `EINVAL`, as the Go code
//! does.
#![deny(unsafe_code)]

mod clean;
mod errno;
#[cfg(target_vendor = "apple")]
mod fsync;
mod os_error;
mod rename;

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

pub use clean::{dir, join};
pub use os_error::{OsError, errno_text};
pub use rename::rename;

#[cfg(test)]
use errno::EEXIST;
use errno::{EINVAL, ENOENT, ENOTSUP};
use os_error::write_lossy;

/// A function that renames `from` to `to`.
pub type RenameFn = Box<dyn Fn(&Path, &Path) -> Result<(), Error>>;
/// A function that removes one path.
pub type RemoveFn = Box<dyn Fn(&Path) -> Result<(), Error>>;
/// A function that syncs one directory.
pub type SyncDirFn = Box<dyn Fn(&Path) -> Result<(), Error>>;

/// The seams of a transaction. Each `None` is production: [`rename`],
/// [`fs::remove_file`], and a directory sync that opens the directory and
/// calls [`sync_file`].
#[derive(Default)]
pub struct Options {
    /// Replaces the rename of [`Txn::commit`].
    pub rename: Option<RenameFn>,
    /// Replaces the removal of [`Txn::abort`].
    pub remove: Option<RemoveFn>,
    /// Replaces the directory sync. Its error has the same tolerance as the
    /// production sync.
    pub sync_dir: Option<SyncDirFn>,
}

impl fmt::Debug for Options {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Options")
            .field("rename", &self.rename.is_some())
            .field("remove", &self.remove.is_some())
            .field("sync_dir", &self.sync_dir.is_some())
            .finish()
    }
}

/// The error of a transaction.
#[derive(Debug)]
pub enum Error {
    /// A call of the operating system failed.
    Os(OsError),
    /// [`Txn::commit`] got a source that this transaction did not make.
    /// Nothing was renamed.
    NotOwned,
    /// The cancel token was set before the rename. Nothing was renamed.
    Canceled,
    /// [`Txn::abort`] could not remove one or more paths. The list is in the
    /// order of the removals.
    Remove(Vec<RemoveFailure>),
}

/// One path that [`Txn::abort`] could not remove.
#[derive(Debug)]
pub struct RemoveFailure {
    /// The path.
    pub path: PathBuf,
    /// The error of the removal.
    pub error: Error,
}

impl Error {
    /// The Go text of the error, as bytes. A path can hold bytes that are not
    /// UTF-8.
    pub fn render(&self) -> Vec<u8> {
        match self {
            Error::Os(error) => error.render(),
            Error::NotOwned => b"commit source was not created by this transaction".to_vec(),
            Error::Canceled => b"context canceled".to_vec(),
            Error::Remove(failures) => {
                // errors.Join puts a newline between the members.
                let mut out = Vec::new();
                for (i, failure) in failures.iter().enumerate() {
                    if i > 0 {
                        out.push(b'\n');
                    }
                    out.extend_from_slice(b"could not remove ");
                    out.extend_from_slice(failure.path.as_os_str().as_bytes());
                    out.extend_from_slice(b": ");
                    out.extend_from_slice(&failure.error.render());
                }
                out
            }
        }
    }

    /// The errno of an OS error.
    fn raw_os_error(&self) -> Option<i32> {
        match self {
            Error::Os(error) => error.raw_os_error(),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_lossy(f, &self.render())
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Os(error) => Some(error),
            _ => None,
        }
    }
}

impl From<OsError> for Error {
    fn from(error: OsError) -> Error {
        Error::Os(error)
    }
}

/// The record of one file operation: the paths that it made and if it
/// committed.
#[derive(Debug)]
pub struct Txn {
    dir: PathBuf,
    options: Options,
    created: Vec<PathBuf>,
    committed: bool,
}

/// Starts a transaction. Its directory sync syncs `dir`. The function does
/// not make `dir`.
pub fn begin(dir: impl Into<PathBuf>, options: Options) -> Txn {
    Txn {
        dir: dir.into(),
        options,
        created: Vec::new(),
        committed: false,
    }
}

impl Txn {
    /// Opens `path` with `O_WRONLY | O_CREAT | O_EXCL` and the mode `mode`.
    /// The transaction owns the path only if the open succeeds.
    ///
    /// # Errors
    ///
    /// Gives the error of the open, with the op `open`. An existing path
    /// gives the kind [`std::io::ErrorKind::AlreadyExists`].
    pub fn create(&mut self, path: &Path, mode: u32) -> Result<File, OsError> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(path)
            .map_err(|error| OsError::new("open", path, error))?;
        self.created.push(path.to_path_buf());
        Ok(file)
    }

    /// Tells if [`Txn::create`] succeeded for `path`.
    pub fn owns(&self, path: &Path) -> bool {
        self.created.iter().any(|created| created == path)
    }

    /// Renames `from` to `to`. The rename is the commit point. The function
    /// reads `cancel` immediately before the rename. After the rename it
    /// syncs the directory.
    ///
    /// # Errors
    ///
    /// - [`Error::NotOwned`] if this transaction did not make `from`.
    /// - [`Error::Canceled`] if `cancel` is set. Nothing is renamed.
    /// - The error of the rename. The transaction is not committed.
    /// - The error of the directory sync. The transaction is committed.
    ///
    /// The function removes no file.
    pub fn commit(&mut self, cancel: &AtomicBool, from: &Path, to: &Path) -> Result<(), Error> {
        if !self.owns(from) {
            return Err(Error::NotOwned);
        }
        if cancel.load(Ordering::SeqCst) {
            return Err(Error::Canceled);
        }
        match &self.options.rename {
            Some(rename) => rename(from, to)?,
            None => rename(from, to)?,
        }
        self.committed = true;
        self.sync_dir()
    }

    /// Marks a file that was made at its final path as the commit. After
    /// this call, [`Txn::abort`] removes nothing.
    pub fn done(&mut self) {
        self.committed = true;
    }

    /// Syncs the directory of [`begin`]. `EINVAL` and `ENOTSUP` from the sync
    /// are tolerated: they tell that the file system has no directory sync.
    ///
    /// # Errors
    ///
    /// Gives the error of the open of the directory, and each other error of
    /// the sync.
    pub fn sync_dir(&self) -> Result<(), Error> {
        if let Some(sync_dir) = &self.options.sync_dir {
            return tolerate_dir_sync(sync_dir(&self.dir));
        }
        let dir = File::open(&self.dir).map_err(|e| OsError::new("open", &self.dir, e))?;
        tolerate_dir_sync(
            sync_file(&dir).map_err(|e| Error::Os(OsError::new("sync", &self.dir, e))),
        )
    }

    /// Removes each path that the transaction owns, in the reverse order of
    /// creation, if the transaction did not commit. A committed transaction
    /// removes nothing.
    ///
    /// # Errors
    ///
    /// Gives [`Error::Remove`] with each failed removal. A path that does not
    /// exist is not a failure.
    pub fn abort(&mut self) -> Result<(), Error> {
        if self.committed {
            return Ok(());
        }
        let mut failures = Vec::new();
        for path in self.created.iter().rev() {
            let result = match &self.options.remove {
                Some(remove) => remove(path),
                None => {
                    fs::remove_file(path).map_err(|e| Error::Os(OsError::new("remove", path, e)))
                }
            };
            match result {
                Err(error) if error.raw_os_error() != Some(ENOENT) => {
                    failures.push(RemoveFailure {
                        path: path.clone(),
                        error,
                    });
                }
                _ => {}
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(Error::Remove(failures))
        }
    }
}

/// Syncs the data and the metadata of `file` to the disk, as Go `File.Sync`
/// does.
///
/// On darwin the function calls `fcntl(F_FULLFSYNC)` through
/// [`File::sync_all`]. If that call gives `ENOTSUP`, the function calls
/// `fsync`. On Linux the function calls `fsync`. Each call is done again
/// after `EINTR`.
///
/// # Errors
///
/// Gives the error of the last call.
pub fn sync_file(file: &File) -> io::Result<()> {
    #[cfg(target_vendor = "apple")]
    {
        sync_with_fallback(|| file.sync_all(), || fsync::plain_fsync(file))
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        file.sync_all()
    }
}

/// Calls `full`. If it gives `ENOTSUP`, calls `plain` and gives its result.
/// This is the decision of Go `poll.FD.Fsync` on darwin.
#[cfg_attr(
    all(not(target_vendor = "apple"), not(test)),
    expect(
        dead_code,
        reason = "only darwin has the fallback; tests use it on each OS"
    )
)]
fn sync_with_fallback(
    full: impl FnOnce() -> io::Result<()>,
    plain: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    match full() {
        Err(error) if error.raw_os_error() == Some(ENOTSUP) => plain(),
        other => other,
    }
}

/// Gives `Ok` for `EINVAL` and `ENOTSUP`, and the result for each other
/// error.
fn tolerate_dir_sync(result: Result<(), Error>) -> Result<(), Error> {
    match result {
        Err(error) if matches!(error.raw_os_error(), Some(EINVAL | ENOTSUP)) => Ok(()),
        other => other,
    }
}

#[cfg(test)]
mod tests;
