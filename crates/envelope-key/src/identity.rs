//! The file identity: generate, create and load.
//!
//! The Go source is `internal/key/key.go`: the X25519 identity, and the
//! hybrid identity with no scalar.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use envelope_age::{KeyError, Secret, hybrid, x25519};
use envelope_filetxn::{self as filetxn, OsError, Txn};

use crate::error::Error;
use crate::identity_file::IdentityFile;
use crate::mac::{self, MacKey};

/// The mode of a new identity file.
pub(crate) const IDENTITY_MODE: u32 = 0o600;

/// The kind of an identity. Go `Kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A native identity: X25519 or hybrid. It decrypts with no process.
    Native,
    /// A plugin identity, from a line with the prefix `AGE-PLUGIN-`. Each
    /// decrypt with it starts the plugin `age-plugin-<name>` one time.
    Plugin,
}

/// One identity of a file: a native X25519 identity, a native hybrid
/// identity or a plugin identity. The identity is a secret: it has no
/// `Clone`, its `Debug` output shows no key byte and no part of the line,
/// and its key is cleared on drop.
///
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<envelope_key::Identity>();
/// ```
pub struct Identity {
    key: Key,
    /// The `-identity` path that gave the identity, for diagnoses. It is
    /// never key material.
    source: Option<PathBuf>,
}

/// The key of an identity.
///
/// The X25519 and the hybrid identity are in a box from their construction.
/// Thus a move of an [`Identity`], for example when a `Vec` grows, copies
/// only the pointer and leaves no copy of the key in freed memory.
enum Key {
    X25519(Box<x25519::Identity>),
    /// A hybrid `mlkem768x25519` identity. It has no X25519 scalar, so it
    /// has no v1 manifest MAC key. Go keeps it in `native`.
    Hybrid(Box<hybrid::Identity>),
    /// A plugin identity, in a box, so the identity stays small. The plugin
    /// gets the full line in `add-identity`.
    Plugin(Box<PluginKey>),
    /// A native identity with no X25519 scalar: a test double of
    /// [`envelope_age::Identity`].
    #[cfg(test)]
    Double(Box<dyn envelope_age::Identity>),
}

/// The key of a plugin identity.
struct PluginKey {
    /// The plugin name in lower case, as Go `plugin.ParseIdentity` gives.
    name: String,
    /// The identity line, as the file gives it. It is a secret: no output
    /// and no error holds it (I-17).
    line: Secret<String>,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity").finish_non_exhaustive()
    }
}

impl Identity {
    pub(crate) fn from_x25519(x25519: Box<x25519::Identity>) -> Identity {
        Identity {
            key: Key::X25519(x25519),
            source: None,
        }
    }

    pub(crate) fn from_hybrid(hybrid: Box<hybrid::Identity>) -> Identity {
        Identity {
            key: Key::Hybrid(hybrid),
            source: None,
        }
    }

    /// Makes a plugin identity of the plugin `name` and the identity line
    /// `line`.
    pub(crate) fn plugin(name: String, line: Secret<String>) -> Identity {
        Identity {
            key: Key::Plugin(Box::new(PluginKey { name, line })),
            source: None,
        }
    }

    /// Records the path that gave the identity.
    pub(crate) fn with_source(mut self, path: &Path) -> Identity {
        self.source = Some(path.to_path_buf());
        self
    }

    /// Makes a native identity from a test double. It has no scalar and no
    /// source.
    #[cfg(test)]
    pub(crate) fn from_double(double: impl envelope_age::Identity + 'static) -> Identity {
        Identity {
            key: Key::Double(Box::new(double)),
            source: None,
        }
    }

    /// The `-identity` path that gave the identity, or `None` for an
    /// identity that no file gave.
    pub fn source(&self) -> Option<&Path> {
        self.source.as_deref()
    }

    /// The kind of the identity. Go `Kind`.
    pub fn kind(&self) -> Kind {
        match &self.key {
            Key::Plugin(_) => Kind::Plugin,
            Key::X25519(_) | Key::Hybrid(_) => Kind::Native,
            #[cfg(test)]
            Key::Double(_) => Kind::Native,
        }
    }

    /// The plugin name of a plugin identity, in lower case, or `None` for a
    /// native identity. Go `PluginName`. The name is public: it names the
    /// binary `age-plugin-<name>`, and a diagnosis names that binary, as in
    /// Go. The rest of the identity line is a secret (I-17).
    pub fn plugin_name(&self) -> Option<&str> {
        match &self.key {
            Key::Plugin(plugin) => Some(&plugin.name),
            Key::X25519(_) | Key::Hybrid(_) => None,
            #[cfg(test)]
            Key::Double(_) => None,
        }
    }

    /// Tells if the identity has an X25519 scalar, and thus a v1 manifest MAC
    /// key. Go `HasScalar`.
    pub fn has_scalar(&self) -> bool {
        match &self.key {
            Key::X25519(_) => true,
            Key::Hybrid(_) | Key::Plugin(_) => false,
            #[cfg(test)]
            Key::Double(_) => false,
        }
    }

    /// Gives a new v1 manifest MAC key: HKDF-SHA256 of the X25519 scalar,
    /// with the Go salt and info. Go `ManifestMACKey`.
    ///
    /// # Errors
    ///
    /// Gives [`Error::NoScalar`] if the identity has no X25519 scalar. The
    /// function never derives a key from zeros.
    pub fn manifest_mac_key(&self) -> Result<MacKey, Error> {
        match &self.key {
            Key::X25519(x25519) => Ok(mac::derive_scalar_mac_key(x25519.scalar())),
            Key::Hybrid(_) | Key::Plugin(_) => Err(Error::NoScalar),
            #[cfg(test)]
            Key::Double(_) => Err(Error::NoScalar),
        }
    }

    /// The identity line of a plugin identity, or `None` for a native
    /// identity. The line is a secret.
    pub(crate) fn plugin_line(&self) -> Option<&str> {
        match &self.key {
            Key::Plugin(plugin) => Some(plugin.line.expose()),
            Key::X25519(_) | Key::Hybrid(_) => None,
            #[cfg(test)]
            Key::Double(_) => None,
        }
    }

    /// The identity for one call of `envelope_age::decrypt`, or `None` for a
    /// plugin identity. The set makes the identity of a plugin attempt
    /// with its transport.
    pub(crate) fn age(&self) -> Option<&dyn envelope_age::Identity> {
        match &self.key {
            Key::X25519(x25519) => Some(x25519.as_ref()),
            Key::Hybrid(hybrid) => Some(hybrid.as_ref()),
            Key::Plugin(_) => None,
            #[cfg(test)]
            Key::Double(double) => Some(double.as_ref()),
        }
    }

    /// The address of the boxed key, for the tests that prove that a move
    /// of the identity does not move the scalar.
    #[cfg(test)]
    pub(crate) fn key_address(&self) -> usize {
        match &self.key {
            Key::X25519(x25519) => std::ptr::from_ref::<x25519::Identity>(x25519.as_ref()).addr(),
            Key::Hybrid(hybrid) => std::ptr::from_ref::<hybrid::Identity>(hybrid.as_ref()).addr(),
            Key::Plugin(plugin) => plugin.line.expose().as_ptr().addr(),
            Key::Double(double) => std::ptr::from_ref(double.as_ref()).cast::<u8>().addr(),
        }
    }

    /// Makes a new X25519 identity from the random source of the system.
    ///
    /// # Errors
    ///
    /// Gives [`Error::Random`] if the random source fails.
    pub fn generate() -> Result<Identity, Error> {
        Ok(Identity::from_x25519(generate_x25519()?))
    }

    /// Gives the recipient string of the identity, as Go `RecipientString`
    /// does: `age1…` for an X25519 identity, and `age1pq1…` for a hybrid
    /// identity.
    ///
    /// # Errors
    ///
    /// An X25519 and a hybrid identity always have a recipient. Gives
    /// [`Error::NoLocalRecipient`] for a plugin identity, as in Go, and
    /// [`Error::NoNativeRecipient`] for a native identity with no recipient
    /// string.
    pub fn recipient_string(&self) -> Result<String, Error> {
        match &self.key {
            Key::Hybrid(hybrid) => Ok(hybrid.to_recipient().to_string()),
            _ => Ok(self.x25519_recipient()?.to_string()),
        }
    }

    /// Gives the X25519 recipient of the identity, for the recipient set of
    /// a v1 split. Go `NewRecipientSet` parses X25519 strings only, so a
    /// hybrid identity gives [`Error::NoNativeRecipient`]. A v1 split never
    /// has a hybrid identity, because the identity has no scalar.
    pub(crate) fn x25519_recipient(&self) -> Result<x25519::Recipient, Error> {
        match &self.key {
            Key::X25519(x25519) => Ok(x25519.to_recipient()),
            Key::Hybrid(_) => Err(Error::NoNativeRecipient),
            Key::Plugin(_) => Err(Error::NoLocalRecipient),
            #[cfg(test)]
            Key::Double(_) => Err(Error::NoNativeRecipient),
        }
    }
}

/// Makes a new X25519 identity from the random source of the system, in a
/// box.
fn generate_x25519() -> Result<Box<x25519::Identity>, Error> {
    x25519::Identity::generate()
        .map(Box::new)
        .map_err(|e| match e {
            KeyError::Random(_) => Error::Random(e),
            // generate gives no other error. A parse text is never shown.
            KeyError::MalformedRecipient(_) | KeyError::MalformedSecretKey(_) => {
                Error::InvalidIdentity
            }
        })
}

/// Gives the content of a new identity file: the identity line and a
/// newline. The value is cleared on drop.
fn file_content(x25519: &x25519::Identity) -> Secret<Vec<u8>> {
    let line = x25519.to_identity_string();
    let mut data = Secret::new(Vec::with_capacity(line.expose().len() + 1));
    data.expose_mut()
        .extend_from_slice(line.expose().as_bytes());
    data.expose_mut().push(b'\n');
    data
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
pub(crate) type SyncFile = fn(&File) -> io::Result<()>;

/// The seams of [`create`]. The default is production.
pub(crate) struct Seams {
    /// The seams of the transaction.
    pub(crate) txn: filetxn::Options,
    /// If set, the write stops after the bytes are written and before the
    /// sync, with this error.
    pub(crate) fail_write: Option<Box<dyn Fn() -> Error>>,
    /// The file sync. The default is [`filetxn::sync_file`], so each test
    /// that keeps it runs the production sync.
    pub(crate) sync_file: SyncFile,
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
    let x25519 = generate_x25519()?;
    write_new_0600(path, file_content(&x25519).expose(), seams)?;
    Ok(Identity::from_x25519(x25519))
}

/// The durability sequence of `keygen`: create with `O_EXCL` and mode 0600,
/// write, sync, close, chmod 0600, and a sync of the directory. A failure
/// after the create removes the file, so that a retry does not find it.
pub(crate) fn write_new_0600(path: &Path, data: &[u8], seams: Seams) -> Result<(), Error> {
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

pub(crate) fn write_opened(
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
