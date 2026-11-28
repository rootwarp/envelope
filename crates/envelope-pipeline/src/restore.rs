//! `restore`: the file of a v1 or a v2 shard set from one or more
//! directories. The Go source is `Restore` and `decryptToFile` of
//! `internal/pipeline/restore.go`. A v2 manifest gets its MAC key from the
//! pin of a bundle through [`envelope_key::ManifestKeys`], with no code
//! here.
//!
//! The steps (architecture section 9.4):
//!
//! 1. Refuse a leftover `.partial`. Open the shard set ([`crate::inset`]).
//! 2. If fewer than `k` slots have a usable copy, give the two counts, or
//!    the stale-manifest diagnosis if no slot has one.
//! 3. Fill the missing data shards. Release the parity shards.
//! 4. Decrypt from a reader that chains the `k` data shards and stops at the
//!    ciphertext length. No joined copy exists.
//! 5. Write the plaintext to `.partial` with mode 0600, sync, close, and
//!    commit by rename.
//!
//! The reader checks the token on each read, so a signal becomes a read
//! error and the transaction removes `.partial`. A failure removes only the
//! `.partial` that this run made (I-15) and does not change `-out`.

use std::ffi::OsString;
use std::fs::{self, File, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use envelope_crypt::Canceled;
use envelope_erasure::Coder;
use envelope_filetxn::OsError;
use envelope_key::Set;

use crate::error::Error;
use crate::inset::{ShardSet, open_shard_set};
use crate::{Cancel, RestoreOptions, Session};

/// The mode of the `.partial` file and of the restored file.
const PARTIAL_MODE: u32 = 0o600;

/// The path of the `.partial` file of `out`: the bytes of `out` and
/// `.partial`, as Go `opts.OutPath + ".partial"`.
pub(crate) fn partial_path(out: &Path) -> PathBuf {
    let mut partial = OsString::from(out.as_os_str());
    partial.push(".partial");
    PathBuf::from(partial)
}

/// Restores the file of the shard set in `options.in_dirs` to
/// `options.out_path`.
pub(crate) fn restore(
    session: &Session,
    options: &RestoreOptions,
    status: &mut dyn Write,
) -> Result<(), Error> {
    let out = &options.out_path;
    // Advisory: O_EXCL on .partial is the real gate. The check is here so
    // that a leftover is reported before the shards are read.
    let partial = partial_path(out);
    match fs::symlink_metadata(&partial) {
        Ok(_) => return Err(Error::PartialExists(partial)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(OsError::new("lstat", &partial, error).into()),
    }

    // restore stops at the first usable copy of each slot (ADR 0011).
    let (shards, set) = open_shard_set(
        session,
        &options.identity_paths,
        &options.in_dirs,
        false,
        status,
    )?;
    usable(&shards)?;
    let data = reconstruct(session, shards)?;
    let written = decrypt_to_file(session, out, &data, &set)?;
    // A status line that cannot be written does not fail the restore, as in
    // Go.
    let line = status_line(written, out);
    let _ = status.write_all(&line);
    Ok(())
}

/// The last status line: `restored <n> bytes to <out>`. The path keeps each
/// byte that is not UTF-8, as in Go.
fn status_line(written: u64, out: &Path) -> Vec<u8> {
    [
        format!("restored {written} bytes to ").as_bytes(),
        out.as_os_str().as_bytes(),
        b"\n",
    ]
    .concat()
}

/// Gives the error of too few usable shards. Go `usableErr`.
pub(crate) fn usable(shards: &ShardSet) -> Result<(), Error> {
    if shards.have >= shards.k {
        return Ok(());
    }
    if shards.have == 0 {
        // The MAC binds the owner, not a point in time: each current shard
        // fails its digest under an old manifest.
        return Err(Error::StaleManifest {
            n: shards.n,
            need: shards.k,
        });
    }
    Err(envelope_erasure::Error::TooFewShards {
        need: shards.k,
        have: shards.have,
    }
    .into())
}

/// The `k` data shards and the length of the ciphertext in them.
pub(crate) struct DataShards {
    shards: Vec<Vec<u8>>,
    ciphertext_len: u64,
}

/// Fills the missing data shards, releases the parity shards and gives the
/// data shards in index order.
pub(crate) fn reconstruct(session: &Session, shards: ShardSet) -> Result<DataShards, Error> {
    let ShardSet {
        k,
        n,
        ciphertext_len,
        mut slots,
        ..
    } = shards;
    if let Some(at_reconstruct) = &session.deps().at_reconstruct {
        at_reconstruct(&slots);
    }
    Coder::new(k, n)?.reconstruct_data(&mut slots)?;
    // The parity shards are not needed after the reconstruction.
    slots.truncate(k);
    let shards = slots
        .into_iter()
        .map(|slot| slot.expect("the reconstruction fills each data slot"))
        .collect();
    Ok(DataShards {
        shards,
        ciphertext_len,
    })
}

/// A reader of the ciphertext: the data shards in index order, to the
/// ciphertext length. The bytes after the ciphertext are padding and are
/// never read. The reader checks the token before each read.
pub(crate) struct CiphertextReader<'a> {
    shards: &'a [Vec<u8>],
    /// The index of the current shard.
    index: usize,
    /// The offset in the current shard.
    offset: usize,
    /// The ciphertext bytes that are not read yet.
    remaining: u64,
    cancel: Cancel,
}

impl<'a> CiphertextReader<'a> {
    pub(crate) fn new(data: &'a DataShards, cancel: Cancel) -> CiphertextReader<'a> {
        CiphertextReader {
            shards: &data.shards,
            index: 0,
            offset: 0,
            remaining: data.ciphertext_len,
            cancel,
        }
    }
}

impl Read for CiphertextReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cancel.is_set() {
            return Err(Canceled.into_io());
        }
        while let Some(shard) = self.shards.get(self.index) {
            if self.remaining == 0 || buf.is_empty() {
                return Ok(0);
            }
            let available = &shard[self.offset..];
            if available.is_empty() {
                self.index += 1;
                self.offset = 0;
                continue;
            }
            let limit = usize::try_from(self.remaining).unwrap_or(usize::MAX);
            let n = buf.len().min(available.len()).min(limit);
            buf[..n].copy_from_slice(&available[..n]);
            self.offset += n;
            self.remaining -= n as u64;
            return Ok(n);
        }
        Ok(0)
    }
}

/// The plaintext destination: the `.partial` file. Each error of a write
/// has the text of Go `*os.PathError`: `write <path>: <errno text>`.
pub(crate) struct PartialWriter<'a, W> {
    inner: W,
    path: &'a Path,
}

impl<'a, W: Write> PartialWriter<'a, W> {
    pub(crate) fn new(inner: W, path: &'a Path) -> PartialWriter<'a, W> {
        PartialWriter { inner, path }
    }

    /// Gives the error of the file as an [`OsError`] in an [`io::Error`]
    /// of the same kind. The kind `Interrupted` stays as it is, so that a
    /// copy tries the write again.
    fn go_error(&self, error: io::Error) -> io::Error {
        if error.kind() == io::ErrorKind::Interrupted {
            return error;
        }
        let kind = error.kind();
        io::Error::new(kind, OsError::new("write", self.path, error))
    }
}

impl<W: Write> Write for PartialWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf).map_err(|error| self.go_error(error))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush().map_err(|error| self.go_error(error))
    }
}

/// The error of the payload decrypt: Go `payload: <error>`. A write error of
/// the `.partial` keeps the bytes of its path.
pub(crate) fn payload_error(error: envelope_key::Error) -> Error {
    let inner = match error {
        envelope_key::Error::Io(io) if io.get_ref().is_some_and(|e| e.is::<OsError>()) => {
            let os = io
                .into_inner()
                .expect("the error has an inner error")
                .downcast::<OsError>()
                .expect("the inner error is an OsError");
            Error::File(*os)
        }
        other => Error::Key(other),
    };
    Error::Payload(Box::new(inner))
}

/// Decrypts the ciphertext of `data` to `dst` and gives the number of
/// plaintext bytes. The reader of each attempt chains the data shards
/// ([`CiphertextReader`]) and checks the token on each read. The seams
/// `wrap_ciphertext` and `wrap_dst` wrap the reader and `dst`.
///
/// # Errors
///
/// The errors of [`Set::decrypt_to`]. [`payload_error`] gives the Go text.
pub(crate) fn decrypt_payload(
    session: &Session,
    data: &DataShards,
    set: &Set,
    dst: &mut dyn Write,
) -> Result<u64, envelope_key::Error> {
    let cancel = session.cancel();
    let deps = session.deps();
    let open = || -> Box<dyn Read + '_> {
        let reader = Box::new(CiphertextReader::new(data, cancel.clone()));
        match &deps.wrap_ciphertext {
            Some(wrap) => wrap(reader),
            None => reader,
        }
    };
    match &deps.wrap_dst {
        Some(wrap) => set.decrypt_to(&mut wrap(dst, cancel), open),
        None => set.decrypt_to(dst, open),
    }
}

/// Decrypts the ciphertext to `.partial` and commits it to `out` by
/// rename. Gives the number of plaintext bytes. Go `decryptToFile`.
fn decrypt_to_file(
    session: &Session,
    out: &Path,
    data: &DataShards,
    set: &Set,
) -> Result<u64, Error> {
    let partial = partial_path(out);
    // The transaction removes only what it made. Restore aborts until the
    // commit publishes the .partial.
    let mut txn = envelope_filetxn::begin(envelope_filetxn::dir(out), session.deps().txn_options());
    // O_EXCL: never truncate a leftover .partial. That file holds plaintext.
    let file = txn
        .create(&partial, PARTIAL_MODE)
        .map_err(Error::CreatePartial)?;
    let result = write_and_commit(session, file, &mut txn, &partial, out, data, set);
    if result.is_ok() {
        return result;
    }
    // A failure of the removal is joined to the error. A clean failure is
    // not wrapped.
    match txn.abort() {
        Ok(()) => result,
        Err(abort) => Err(Error::Abort {
            error: Box::new(result.expect_err("the result is an error")),
            abort,
        }),
    }
}

/// The steps of [`decrypt_to_file`] after the create. The file is closed on
/// each return, before the caller aborts.
fn write_and_commit(
    session: &Session,
    mut file: File,
    txn: &mut envelope_filetxn::Txn,
    partial: &Path,
    out: &Path,
    data: &DataShards,
    set: &Set,
) -> Result<u64, Error> {
    // 0600 holds under each umask, and O_EXCL removes the case of an
    // existing file. Thus this chmod is a second guard.
    file.set_permissions(Permissions::from_mode(PARTIAL_MODE))
        .map_err(|error| OsError::new("chmod", partial, error))?;

    let written = {
        let mut dst = PartialWriter::new(&mut file, partial);
        // The payload is authenticated here.
        decrypt_payload(session, data, set, &mut dst).map_err(payload_error)?
    };
    session
        .deps()
        .sync_partial(&file)
        .map_err(|error| Error::SyncPartial(OsError::new("sync", partial, error)))?;
    // The standard library gives no error of the close. The data is synced
    // at this point (known-differences.md).
    drop(file);

    match txn.commit(session.cancel().flag(), partial, out) {
        Ok(()) => Ok(written),
        Err(envelope_filetxn::Error::Canceled) => Err(Error::Payload(Box::new(Error::Canceled))),
        Err(error) => {
            // The directory sync comes after the rename, so a sync error
            // comes when the .partial is gone.
            if matches!(fs::symlink_metadata(partial), Err(e) if e.kind() == io::ErrorKind::NotFound)
            {
                return Err(Error::DirSync {
                    out: out.to_path_buf(),
                    error,
                });
            }
            Err(Error::Rename {
                out: out.to_path_buf(),
                error,
            })
        }
    }
}

#[cfg(test)]
mod tests;
