//! The file identity: generate, create and load.
//!
//! The Go source is `internal/key/key.go`, the X25519 parts.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use envelope_age::{KeyError, x25519};
use envelope_filetxn::{self as filetxn, OsError, Txn};
use zeroize::Zeroizing;

use crate::error::Error;
use crate::identity_file::IdentityFile;

/// The mode of a new identity file.
const IDENTITY_MODE: u32 = 0o600;

/// One X25519 identity. The identity is a secret: it has no `Clone`, its
/// `Debug` output shows no key byte, and its scalar is cleared on drop.
///
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<envelope_key::Identity>();
/// ```
pub struct Identity {
    x25519: x25519::Identity,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity").finish_non_exhaustive()
    }
}

impl Identity {
    pub(crate) fn from_x25519(x25519: x25519::Identity) -> Identity {
        Identity { x25519 }
    }

    /// Makes a new X25519 identity from the random source of the system.
    ///
    /// # Errors
    ///
    /// Gives [`Error::Random`] if the random source fails.
    pub fn generate() -> Result<Identity, Error> {
        let x25519 = x25519::Identity::generate().map_err(|e| match e {
            KeyError::Random(_) => Error::Random(e),
            // generate gives no other error. A parse text is never shown.
            KeyError::MalformedRecipient(_) | KeyError::MalformedSecretKey(_) => {
                Error::InvalidIdentity
            }
        })?;
        Ok(Identity::from_x25519(x25519))
    }

    /// Gives the `age1` recipient string of the identity, as Go
    /// `RecipientString` does.
    ///
    /// # Errors
    ///
    /// An X25519 identity always has a recipient. The error is for the kinds
    /// of identity that later phases add, as in Go: a plugin identity has no
    /// local recipient.
    pub fn recipient_string(&self) -> Result<String, Error> {
        Ok(self.x25519.to_recipient().to_string())
    }

    /// Gives the content of a new identity file: the identity line and a
    /// newline. The value is cleared on drop.
    fn file_content(&self) -> Zeroizing<Vec<u8>> {
        let line = self.x25519.to_identity_string();
        let mut data = Zeroizing::new(Vec::with_capacity(line.len() + 1));
        data.extend_from_slice(line.as_bytes());
        data.push(b'\n');
        data
    }
}

/// Generates an identity and writes it to a new file at `path` with mode
/// 0600. The function never changes an existing file.
///
/// # Errors
///
/// - [`Error::IdentityExists`] if a file or a directory is at `path`.
/// - The error of a step of the durability sequence, with the Go text. The
///   file is then removed.
/// - [`Error::Random`] if the random source fails.
pub fn create(path: &Path) -> Result<Identity, Error> {
    create_with(path, Seams::default())
}

/// Reads the identity file at `path` and parses exactly one X25519 identity.
///
/// # Errors
///
/// The errors of [`IdentityFile::read`] and [`IdentityFile::single`].
pub fn load(path: &Path) -> Result<Identity, Error> {
    IdentityFile::read(path)?.single()
}

/// A function that syncs one open file.
type SyncFile = fn(&File) -> io::Result<()>;

/// The seams of [`create`]. The default is production.
struct Seams {
    /// The seams of the transaction.
    txn: filetxn::Options,
    /// If set, the write stops after the bytes are written and before the
    /// sync, with this error.
    fail_write: Option<Box<dyn Fn() -> Error>>,
    /// The file sync. The default is [`filetxn::sync_file`], so each test
    /// that keeps it runs the production sync.
    sync_file: SyncFile,
}

impl Default for Seams {
    fn default() -> Seams {
        Seams {
            txn: filetxn::Options::default(),
            fail_write: None,
            sync_file: filetxn::sync_file,
        }
    }
}

fn create_with(path: &Path, seams: Seams) -> Result<Identity, Error> {
    let identity = Identity::generate()?;
    write_new_0600(path, &identity.file_content(), seams)?;
    Ok(identity)
}

/// The durability sequence of `keygen`: create with `O_EXCL` and mode 0600,
/// write, sync, close, chmod 0600, and a sync of the directory. A failure
/// after the create removes the file, so that a retry does not find it.
fn write_new_0600(path: &Path, data: &[u8], seams: Seams) -> Result<(), Error> {
    let Seams {
        txn,
        fail_write,
        sync_file,
    } = seams;
    let mut txn = filetxn::begin(filetxn::dir(path), txn);
    let file = match txn.create(path, IDENTITY_MODE) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(Error::IdentityExists),
        Err(e) => return Err(e.into()),
    };
    if let Err(error) = write_opened(&txn, file, path, data, fail_write.as_deref(), sync_file) {
        // The error of the write is the error of the command. A failed
        // removal has no other place to go, as in Go.
        let _ = txn.abort();
        return Err(error);
    }
    txn.done();
    Ok(())
}

fn write_opened(
    txn: &Txn,
    mut file: File,
    path: &Path,
    data: &[u8],
    fail_write: Option<&dyn Fn() -> Error>,
    sync_file: SyncFile,
) -> Result<(), Error> {
    file.write_all(data)
        .map_err(|e| OsError::new("write", path, e))?;
    if let Some(fail) = fail_write {
        return Err(fail());
    }
    sync_file(&file).map_err(|e| OsError::new("sync", path, e))?;
    // The drop closes the file. The standard library gives no error of the
    // close. The data is synced at this point.
    drop(file);
    // O_CREAT applies the mode only to a new file, and the umask can remove
    // bits. The chmod makes the mode 0600 in each case.
    fs::set_permissions(path, fs::Permissions::from_mode(IDENTITY_MODE))
        .map_err(|e| OsError::new("chmod", path, e))?;
    txn.sync_dir()?;
    Ok(())
}

#[cfg(test)]
mod tests;
