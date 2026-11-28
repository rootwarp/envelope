//! `split`: a v1 or a v2 shard set from one input file. The Go source is
//! `SplitOptions`, `ValidateKN` and `Split` of `internal/pipeline/split.go`.
//!
//! The steps (architecture section 9.2):
//!
//! 1. Check `(k, n)`. Read the identity file one time, and build the set.
//!    A bare file with a hybrid line gives the error of the Go load, or it
//!    has no set in this phase: it is then the v2 path with no pin. A bundle
//!    with a hybrid line gives the text of a feature that is not built yet,
//!    but a mixed `-recipient` set is refused as in Go if the bundle loads
//!    in Go.
//! 2. Decide v1 or v2 from one boolean: v1 if and only if the identity is a
//!    bare file identity and there is no `-recipient` (I-9).
//! 3. Resolve the recipient set: for v1 the recipient of the identity, for
//!    v2 the `-recipient` set or the recorded set of the bundle. A bad
//!    string, and a recorded plugin recipient, fail here, before `-out` is
//!    touched. A `-recipient` set that shares no string with the recorded
//!    set gives a warning on the status writer.
//! 4. Check that `-out` is absent or empty. Then the label rule of age
//!    refuses a mixed set, and a set of hybrid recipients. Go refuses a
//!    mixed set at the encrypt, after it makes `-out` and opens `-in`. The
//!    port makes no file: it gives the Go error of these two steps if a
//!    check with no change finds it, and then the label error. Make `-out`
//!    with mode 0700.
//! 5. Seal the header. Size the ciphertext buffer one time to `k · stripe`
//!    from the header length and the size of the input file.
//! 6. Encrypt the input into the buffer. Check the token. Pad with zeros.
//! 7. v2 only: unwrap the pin and get the MAC key and its id. This is after
//!    the payload encryption and before the first shard write. A failure
//!    removes nothing, because the split made no file yet.
//! 8. Write each data shard from a view of the buffer, and each parity
//!    shard from one reused row buffer, in index order. Each write is
//!    `O_EXCL` with mode 0644, and each shard is hashed. The token is
//!    checked immediately before each write.
//! 9. Seal the manifest. Sync the directory. Write `manifest.age.tmp`, and
//!    commit by rename (I-8). The rename checks the token.
//!
//! A cancel removes each file that the split made and keeps `-out` (I-15).
//! Each other failure keeps the files, as in Go: a crash between the
//! shards and the manifest leaves shards that no restore uses, and never a
//! false success.
//!
//! # Memory
//!
//! The split holds one ciphertext buffer of `k · stripe` bytes and one
//! parity row of `stripe` bytes (I-12, architecture section 11). If the
//! input is not a regular file, its size is not known: the buffer then
//! grows as the ciphertext comes, and the split still works.

use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use envelope_crypt::Canceled;
use envelope_erasure::{Coder, ShardHasher};
use envelope_filetxn::{OsError, Txn};
use envelope_key::{BadRecipient, IdentityFile, MacKey, RecipientSet, Set};
use envelope_manifest::{Fields, MAC_SOURCE_PIN, MAC_SOURCE_SCALAR, Sealer, VERSION, VERSION_PIN};

use crate::error::Error;
use crate::keys::refuse_hybrid;
use crate::{Cancel, Session};

/// The mode of `-out`.
const OUT_MODE: u32 = 0o700;

/// The mode of each shard and of the manifest.
const FILE_MODE: u32 = 0o644;

/// The name of the manifest.
const MANIFEST: &str = "manifest.age";

/// The options of [`Session::split`]. The Go source is `SplitOptions` in
/// `internal/pipeline/split.go`, with no `Terminal`: the Rust binary starts
/// no plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitOptions {
    /// The identity file of `-identity`.
    pub identity_path: PathBuf,
    /// The input file of `-in`.
    pub in_path: PathBuf,
    /// The output directory of `-out`.
    pub out_dir: PathBuf,
    /// The recipient strings of `-recipient`, in the order given and as the
    /// operator gave them. They are public strings, never a parsed
    /// recipient. An empty list encrypts to the identity of a bare file
    /// identity (v1), or to the recorded set of a bundle (v2).
    pub recipients: Vec<OsString>,
    /// The number of data shards: `-k`.
    pub k: usize,
    /// The number of shards in total: `-n`.
    pub n: usize,
}

/// Checks the shard counts of `-k` and `-n` with the rules of Go
/// `ValidateKN`: `1 <= k < n <= 256`. The binary calls it before any
/// pipeline call, so a bad geometry touches no file. Gives `(k, n)`.
///
/// The values are the 64-bit values of the parser. The function checks the
/// sign and the order first, so a negative value and a value above the
/// range of `usize` get the same error as in Go.
///
/// # Errors
///
/// [`Error::Erasure`] with the first rule that fails, in this order: `k`
/// below 1, `n` not above `k`, `n` above 256. Each text is the Go text.
pub fn validate_kn(k: i64, n: i64) -> Result<(usize, usize), Error> {
    use envelope_erasure::Error::{InvalidK, InvalidN, TooManyShards};
    if k < 1 {
        return Err(Error::Erasure(InvalidK));
    }
    if n <= k {
        return Err(Error::Erasure(InvalidN));
    }
    // Here 1 <= k < n. A value that does not fit in usize is above 256.
    let k = usize::try_from(k).map_err(|_| Error::Erasure(TooManyShards))?;
    let n = usize::try_from(n).map_err(|_| Error::Erasure(TooManyShards))?;
    envelope_erasure::validate(k, n)?;
    Ok((k, n))
}

/// What a split wrote. It holds counts, lengths and a path only, never a
/// byte of the payload. Go `SplitReport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitReport {
    /// The output directory, as the operator gave it.
    pub out_dir: PathBuf,
    /// The number of data shards.
    pub k: usize,
    /// The number of shards in total.
    pub n: usize,
    /// The length of the ciphertext.
    pub ciphertext_len: u64,
    /// The length of each shard: `ceil(ciphertext_len / k)`.
    pub stripe_len: u64,
}

/// The keys of one split: the recipient set, the set of the identity file,
/// and the v1 MAC key. A v2 split has no MAC key here: step 7 gets it from
/// the pin. A bare file of a hybrid identity has no set in this phase, and
/// no pin: step 7 gives `ErrNoPin`, as in Go.
struct SplitKeys {
    recipients: RecipientSet,
    set: Option<Set>,
    v1_mac_key: Option<MacKey>,
}

/// The MAC key of the manifest, and the fields that name its source.
struct ManifestKey {
    key: MacKey,
    version: u32,
    mac_source: u32,
    mac_key_id: Vec<u8>,
}

/// Splits `options.in_path` into a v1 or a v2 shard set in `options.out_dir`.
pub(crate) fn split(
    session: &Session,
    options: &SplitOptions,
    status: &mut dyn Write,
) -> Result<SplitReport, Error> {
    let (k, n) = (options.k, options.n);
    // Before any file call, so a bad (k, n) cannot leave a directory.
    envelope_erasure::validate(k, n)?;
    if session.cancel().is_set() {
        return Err(Error::Canceled);
    }
    let keys = split_keys(session, options, status)?;

    let out = &options.out_dir;
    refuse_occupied(out)?;
    if let Err(error) = keys.recipients.check_labels() {
        return Err(refused_set(out, &options.in_path, error));
    }
    mkdir_all_durable(out, session)?;
    // 0700 under each realistic umask. The chmod is a second guard, kept for
    // symmetry with the 0644 writes that a umask can change.
    fs::set_permissions(out, Permissions::from_mode(OUT_MODE))
        .map_err(|error| OsError::new("chmod", out, error))?;

    // The transaction removes only what it made. Only a cancel aborts.
    let mut txn = envelope_filetxn::begin(out, session.deps().txn_options());
    let input = File::open(&options.in_path)
        .map_err(|error| OsError::new("open", &options.in_path, error))?;
    let mut buffer = ciphertext(session, &keys.recipients, input, &options.in_path, k)?;
    abort_canceled(session, &mut txn)?;
    let ciphertext_len = buffer.len() as u64;
    // The coder never sees a ciphertext shorter than k, so no shard is
    // empty. The text names both numbers.
    if buffer.len() < k {
        return Err(Error::CiphertextTooShort {
            len: ciphertext_len,
            k,
        });
    }

    let coder = Coder::new(k, n)?;
    let stripe_len = coder.stripe_len(ciphertext_len);
    let stripe = usize::try_from(stripe_len).expect("the buffer holds the stripes");
    // The padding is zeros. A buffer of k · stripe bytes does not grow.
    buffer.resize(k * stripe, 0);
    if let Some(at_ciphertext) = &session.deps().at_ciphertext {
        at_ciphertext(&buffer);
    }
    // Step 7: after the payload encryption, before the first shard write.
    let mac_key = match manifest_key(keys.v1_mac_key, keys.set.as_ref()) {
        Ok(key) => key,
        Err(error) => {
            // The split made no file yet, so the abort removes nothing.
            let _ = txn.abort();
            return Err(error);
        }
    };
    let digests = write_shards(session, &mut txn, out, &coder, &buffer, stripe)?;
    drop(buffer);

    let fields = Fields {
        version: mac_key.version,
        mac_source: mac_key.mac_source,
        mac_key_id: mac_key.mac_key_id,
        k: i64::try_from(k).expect("validate keeps k at or below 255"),
        n: i64::try_from(n).expect("validate keeps n at or below 256"),
        ciphertext_len: i64::try_from(ciphertext_len).expect("the buffer length fits in i64"),
        stripe_len: i64::try_from(stripe_len).expect("the stripe fits in i64"),
        digests,
    };
    let mac_key = envelope_manifest::MacKey::new(mac_key.key.as_bytes());
    let sealed = envelope_manifest::seal(&fields, &mac_key, &SetSealer(&keys.recipients))
        .map_err(Error::Seal)?;

    abort_canceled(session, &mut txn)?;
    txn.sync_dir().map_err(|error| Error::DirSync {
        out: out.clone(),
        error,
    })?;
    commit_manifest(session, &mut txn, out, &sealed)?;

    // A status line that cannot be written does not fail the split, as in
    // Go.
    let _ = status.write_all(&status_lines(ciphertext_len, n, out));
    Ok(SplitReport {
        out_dir: out.clone(),
        k,
        n,
        ciphertext_len,
        stripe_len,
    })
}

/// The two status lines: `encrypted <c> bytes` and `wrote <n> shards to
/// <out>`. The path keeps each byte that is not UTF-8, as in Go.
fn status_lines(ciphertext_len: u64, n: usize, out: &Path) -> Vec<u8> {
    [
        format!("encrypted {ciphertext_len} bytes\nwrote {n} shards to ").as_bytes(),
        out.as_os_str().as_bytes(),
        b"\n",
    ]
    .concat()
}

/// Reads the identity file one time, decides the manifest version, and
/// gives the keys of the split (steps 1 to 3).
///
/// v1 if and only if the identity is a bare file identity and there is no
/// `-recipient` (I-9). The boolean is decided before `-in` or `-out` is
/// touched. The recipient strings are parsed after the set is built, as in
/// Go. The caller checks the label rule of age.
fn split_keys(
    session: &Session,
    options: &SplitOptions,
    status: &mut dyn Write,
) -> Result<SplitKeys, Error> {
    let file = read_identity(session, &options.identity_path)?;
    if let Some(load) = file.bare_hybrid() {
        load?;
        return bare_hybrid_keys(&file, &options.recipients);
    }
    if let Err(error) = refuse_hybrid(&file) {
        return hybrid_bundle_keys(&file, &options.recipients, status, error);
    }
    let cancel = Arc::clone(session.cancel().flag());
    let set = Set::from_files(std::slice::from_ref(&file), cancel)?;
    let v1 = set.bare_file_identity() && options.recipients.is_empty();
    let (recipients, v1_mac_key) = if v1 {
        let [identity] = set.identities() else {
            unreachable!("a bare file identity is one identity");
        };
        let mac_key = identity.manifest_mac_key()?;
        (envelope_key::new_recipient_set(identity)?, Some(mac_key))
    } else {
        (v2_recipients(&file, &set, &options.recipients)?, None)
    };
    warn_disjoint(&options.recipients, set.recorded_recipients(), status);
    Ok(SplitKeys {
        recipients,
        set: Some(set),
        v1_mac_key,
    })
}

/// The keys of a bare file of a hybrid identity that Go parses. Go loads the
/// identity with no scalar, so the split is v2 and Go `Single` gives its
/// error with no `-recipient`. With a `-recipient` set, the split runs to
/// step 7 and gives `ErrNoPin`, because the file has no pin. The set of this
/// phase cannot hold a hybrid identity, so the split has no set.
///
/// # Errors
///
/// - The error of [`IdentityFile::single`] with no `-recipient`: one hybrid
///   identity gives [`envelope_key::Error::NotX25519`].
/// - The errors of [`envelope_key::parse_recipients`] for the `-recipient`
///   set.
fn bare_hybrid_keys(file: &IdentityFile, recipients: &[OsString]) -> Result<SplitKeys, Error> {
    if recipients.is_empty() {
        return Err(file
            .single()
            .err()
            .map_or(Error::Key(envelope_key::Error::NoPin), Error::Key));
    }
    Ok(SplitKeys {
        recipients: envelope_key::parse_recipients(recipients)?,
        set: None,
        v1_mac_key: None,
    })
}

/// The keys of a bundle with a hybrid line, for a `-recipient` set with a
/// hybrid recipient. Go loads the bundle if each field and each line is
/// valid. Go then parses the strings, writes the disjoint warning, and
/// refuses a mixed set at the encrypt. The keys have no set: the label
/// check of the caller refuses the set before the pin step, with the text of
/// the mixed set or of the hybrid keys.
///
/// # Errors
///
/// - `not_built` for a bundle that Go does not load, for no `-recipient`,
///   and for a `-recipient` set of X25519 recipients only. Each one needs
///   the hybrid identity of a later phase.
/// - The errors of [`envelope_key::parse_recipients`] for the `-recipient`
///   set of a bundle that Go loads.
fn hybrid_bundle_keys(
    file: &IdentityFile,
    recipients: &[OsString],
    status: &mut dyn Write,
    not_built: Error,
) -> Result<SplitKeys, Error> {
    let Some(Ok(recorded)) = file.hybrid_bundle_recipients() else {
        return Err(not_built);
    };
    if recipients.is_empty() {
        return Err(not_built);
    }
    let set = envelope_key::parse_recipients(recipients)?;
    // A set that the label check passes needs the pin of the hybrid bundle.
    if set.check_labels().is_ok() {
        return Err(not_built);
    }
    warn_disjoint(recipients, &recorded, status);
    Ok(SplitKeys {
        recipients: set,
        set: None,
        v1_mac_key: None,
    })
}

/// The error of a split whose recipient set the label rule refuses. Go
/// refuses the set at the encrypt, after it makes `-out` and opens `-in`.
/// The port makes no file. It gives the Go error of the mkdir that comes
/// before the first directory is made, then the Go error of the open of
/// `-in`, and then `error`.
fn refused_set(out: &Path, in_path: &Path, error: envelope_key::Error) -> Error {
    // The stat of `out` finds each error of mkdir_all_durable that comes
    // before a mkdir: a parent that is a file makes the stat of `out` fail.
    if let Err(mkdir) = missing_dir(out) {
        return mkdir;
    }
    if let Err(open) = File::open(in_path) {
        return OsError::new("open", in_path, open).into();
    }
    Error::Key(error)
}

/// The recipient set of a v2 split: the `-recipient` set, else the recorded
/// set of the bundle.
///
/// A file with no recorded set and no `-recipient` gives the error of Go:
/// the parse error of `Single`, else `ErrNoPin`. A recorded plugin
/// recipient gives [`Error::RecordedPluginRecipient`], because this build
/// cannot encrypt to it (FR-RS-11). Each other refusal of a recorded string
/// is the error of [`envelope_key::parse_recipients`], as in Go.
fn v2_recipients(
    file: &IdentityFile,
    set: &Set,
    recipients: &[OsString],
) -> Result<RecipientSet, Error> {
    if !recipients.is_empty() {
        return Ok(envelope_key::parse_recipients(recipients)?);
    }
    let recorded = set.recorded_recipients();
    if recorded.is_empty() {
        return Err(file
            .single()
            .err()
            .map_or(Error::Key(envelope_key::Error::NoPin), Error::Key));
    }
    envelope_key::parse_recipients(recorded).map_err(|error| match error {
        envelope_key::Error::BadRecipient(BadRecipient::Plugin(_)) => {
            Error::RecordedPluginRecipient(error)
        }
        other => Error::Key(other),
    })
}

/// The warning of Go `warnDisjointRecipients`.
const DISJOINT_WARNING: &[u8] = b"recipient set shares no string with the bundle; a bundle \
                                  identity will not restore this payload\n";

/// Writes the warning for a `-recipient` set that shares no string with
/// the recorded set. Go `warnDisjointRecipients`. The compare uses the
/// strings as the operator gave them, before the trim, as in Go. A warning
/// that cannot be written does not fail the split.
fn warn_disjoint(chosen: &[OsString], recorded: &[String], status: &mut dyn Write) {
    if chosen.is_empty() || recorded.is_empty() {
        return;
    }
    let shares = chosen.iter().any(|string| {
        recorded
            .iter()
            .any(|recorded| string.as_bytes() == recorded.as_bytes())
    });
    if !shares {
        let _ = status.write_all(DISJOINT_WARNING);
    }
}

/// Gives the MAC key of the manifest: the v1 key of the identity, else the
/// key of the pin (step 7). The pin is unwrapped here, and only here. Go
/// `KeyFor(2, 1)` and `KeyIDFor(2, 1)`.
///
/// # Errors
///
/// For v2: [`Error::Key`] with [`envelope_key::Error::PinCorrupt`],
/// [`envelope_key::Error::NoPin`] or [`envelope_key::Error::AmbiguousPin`],
/// and [`Error::Pin`] for each other error of the unwrap. Go `pinErr`.
fn manifest_key(v1_mac_key: Option<MacKey>, set: Option<&Set>) -> Result<ManifestKey, Error> {
    if let Some(key) = v1_mac_key {
        return Ok(ManifestKey {
            key,
            version: VERSION,
            mac_source: MAC_SOURCE_SCALAR,
            mac_key_id: Vec::new(),
        });
    }
    // A file with no set has no pin: Go `KeyFor(2, 1)` gives ErrNoPin.
    let set = set.ok_or(Error::Key(envelope_key::Error::NoPin))?;
    let key = set
        .key_for(VERSION_PIN, MAC_SOURCE_PIN)
        .map_err(pin_error)?;
    let mac_key_id = set
        .key_id_for(VERSION_PIN, MAC_SOURCE_PIN)
        .map_err(pin_error)?;
    Ok(ManifestKey {
        key,
        version: VERSION_PIN,
        mac_source: MAC_SOURCE_PIN,
        mac_key_id,
    })
}

/// The error of a pin unwrap. Go `pinErr`: the three pin sentinels stay as
/// they are, and each other error gets the prefix `identity bundle pin:`.
fn pin_error(error: envelope_key::Error) -> Error {
    use envelope_key::Error::{AmbiguousPin, NoPin, PinCorrupt};
    if error.any(&|e| matches!(e, PinCorrupt(_) | NoPin | AmbiguousPin)) {
        Error::Key(error)
    } else {
        Error::Pin(error)
    }
}

/// Reads the identity file with one bounded read. Go `ReadIdentityFile`.
/// The split calls it one time: the set and the error of `Single` come from
/// the same bytes.
fn read_identity(session: &Session, path: &Path) -> Result<IdentityFile, Error> {
    #[cfg(test)]
    {
        let reads = &session.deps().identity_reads;
        reads.set(reads.get() + 1);
    }
    #[cfg(not(test))]
    let _ = session;
    Ok(IdentityFile::read(path)?)
}

/// Gives [`Error::OutDirNotEmpty`] if `out` is a directory with an entry. A
/// directory that cannot be read is not refused here: the steps after this
/// one give its error, as in Go.
fn refuse_occupied(out: &Path) -> Result<(), Error> {
    if let Ok(mut entries) = fs::read_dir(out)
        && entries.next().is_some()
    {
        return Err(Error::OutDirNotEmpty(out.to_path_buf()));
    }
    Ok(())
}

/// Makes `path` and each missing parent with mode 0700, and syncs the
/// parent of each directory that it makes. Go `mkdirAllDurable`. The texts
/// name the cleaned path, as in Go.
fn mkdir_all_durable(path: &Path, session: &Session) -> Result<(), Error> {
    let Some(path) = missing_dir(path)? else {
        return Ok(());
    };
    let parent = envelope_filetxn::dir(&path);
    if parent != path {
        mkdir_all_durable(&parent, session)?;
    }
    match DirBuilder::new().mode(OUT_MODE).create(&path) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => {
            return Err(OsError::new("mkdir", &path, error).into());
        }
        _ => {}
    }
    envelope_filetxn::begin(parent, session.deps().txn_options())
        .sync_dir()
        .map_err(Error::Txn)
}

/// The first step of [`mkdir_all_durable`] for `path`: the cleaned path if
/// it is missing, and `None` for a directory or for no path. An empty
/// element is ignored: this is Go filepath.Clean.
///
/// # Errors
///
/// The Go text `mkdir <path>: not a directory` for a path that is not a
/// directory, and the error of the stat for each other failure.
fn missing_dir(path: &Path) -> Result<Option<PathBuf>, Error> {
    let path = envelope_filetxn::join(path, "");
    if path.as_os_str().is_empty() || path == Path::new(".") {
        return Ok(None);
    }
    match fs::metadata(&path) {
        Ok(metadata) if metadata.is_dir() => Ok(None),
        Ok(_) => {
            let error = io::Error::new(io::ErrorKind::NotADirectory, "not a directory");
            Err(OsError::new("mkdir", &path, error).into())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Some(path)),
        Err(error) => Err(OsError::new("stat", &path, error).into()),
    }
}

/// Aborts the transaction if the token is set, and gives the cancel. The
/// error of the abort is not given, as in Go.
fn abort_canceled(session: &Session, txn: &mut Txn) -> Result<(), Error> {
    if session.cancel().is_set() {
        let _ = txn.abort();
        return Err(Error::Canceled);
    }
    Ok(())
}

/// The reader of the input: it reads the token before each read, so a
/// signal stops the encrypt. Each error of the file has the Go text `read
/// <path>: <errno text>`.
struct Input<'a> {
    file: File,
    path: &'a Path,
    cancel: &'a Cancel,
}

impl Read for Input<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cancel.is_set() {
            return Err(Canceled.into_io());
        }
        self.file.read(buf).map_err(|error| {
            if error.kind() == io::ErrorKind::Interrupted {
                return error;
            }
            io::Error::new(error.kind(), OsError::new("read", self.path, error))
        })
    }
}

/// Gives the length of the padded buffer of a ciphertext of
/// `ciphertext_len` bytes: `k · ceil(ciphertext_len / k)`.
fn padded_len(ciphertext_len: u64, k: usize) -> u64 {
    let k = k as u64;
    ciphertext_len.div_ceil(k).saturating_mul(k)
}

/// Encrypts the input into one buffer and gives it. The seam
/// `inject_ciphertext` replaces the encrypt.
///
/// For a regular file, the capacity of the buffer is the padded length of
/// the ciphertext of the file size, so neither the encrypt nor the padding
/// reallocates it. Else the buffer grows as the ciphertext comes.
fn ciphertext(
    session: &Session,
    recipients: &RecipientSet,
    file: File,
    path: &Path,
    k: usize,
) -> Result<Vec<u8>, Error> {
    if let Some(inject) = &session.deps().inject_ciphertext {
        return Ok(inject());
    }
    let sealed = recipients.seal()?;
    let size = file
        .metadata()
        .ok()
        .filter(fs::Metadata::is_file)
        .map_or(0, |metadata| metadata.len());
    let mut buffer = Vec::new();
    if let Ok(capacity) = usize::try_from(padded_len(sealed.ciphertext_len(size), k)) {
        #[cfg(test)]
        let capacity = session.deps().reserve_capacity.unwrap_or(capacity);
        // If the allocation fails, the buffer grows as the ciphertext comes,
        // and the system refuses memory at the same point as in Go.
        let _ = buffer.try_reserve_exact(capacity);
    }
    let input = Input {
        file,
        path,
        cancel: session.cancel(),
    };
    sealed
        .encrypt_into(&mut buffer, input)
        .map_err(encrypt_error)?;
    Ok(buffer)
}

/// The error of the encrypt: a cancel is the cancel, and an error of the
/// input file keeps the bytes of its path.
fn encrypt_error(error: envelope_crypt::Error) -> Error {
    match error {
        envelope_crypt::Error::Io(io) if Canceled::is(&io) => Error::Canceled,
        envelope_crypt::Error::Io(io) if io.get_ref().is_some_and(|e| e.is::<OsError>()) => {
            let os = io
                .into_inner()
                .expect("the error has an inner error")
                .downcast::<OsError>()
                .expect("the inner error is an OsError");
            Error::File(*os)
        }
        other => Error::Encrypt(other),
    }
}

/// Writes the `n` shards in index order and gives their digests. Each data
/// shard is a view of `buffer`. Each parity shard is encoded into one row
/// buffer that each parity shard reuses (I-12). The token is checked
/// immediately before each write.
fn write_shards(
    session: &Session,
    txn: &mut Txn,
    out: &Path,
    coder: &Coder,
    buffer: &[u8],
    stripe: usize,
) -> Result<Vec<Vec<u8>>, Error> {
    let data: Vec<&[u8]> = buffer.chunks_exact(stripe).collect();
    let mut digests = Vec::with_capacity(coder.n());
    for (index, shard) in data.iter().enumerate() {
        before_write(session, txn, index)?;
        digests.push(write_shard(txn, out, index, shard)?);
    }
    let mut row = parity_row(session, stripe);
    for index in coder.k()..coder.n() {
        coder.encode_row(index, &data, &mut row)?;
        before_write(session, txn, index)?;
        digests.push(write_shard(txn, out, index, &row)?);
    }
    Ok(digests)
}

/// Allocates the one parity row buffer of a split: `stripe` bytes (I-12).
fn parity_row(session: &Session, stripe: usize) -> Vec<u8> {
    #[cfg(test)]
    {
        let rows = &session.deps().parity_rows;
        rows.set(rows.get() + 1);
    }
    #[cfg(not(test))]
    let _ = session;
    vec![0u8; stripe]
}

/// Runs the seam `before_shard_write` and checks the token. Nothing runs
/// between this check and the create of the shard.
fn before_write(session: &Session, txn: &mut Txn, index: usize) -> Result<(), Error> {
    if let Some(before) = &session.deps().before_shard_write {
        before(index, session.cancel());
    }
    abort_canceled(session, txn)
}

/// Writes `data` as the shard `index` in `dir` and gives its digest. Go
/// `writeShard`.
pub(crate) fn write_shard(
    txn: &mut Txn,
    dir: &Path,
    index: usize,
    data: &[u8],
) -> Result<Vec<u8>, Error> {
    let path = envelope_filetxn::join(dir, &format!("shard-{index:02}"));
    let mut hasher = ShardHasher::new();
    write_exclusive(txn, &path, data, Some(&mut hasher))?;
    Ok(hasher.finalize().to_vec())
}

/// Makes `path` with `O_EXCL` and mode 0644 through the transaction, writes
/// `data`, hashes it into `hasher`, syncs and closes the file, and sets the
/// mode 0644. Go `writeExclusive`.
///
/// `O_EXCL` never truncates a file that appeared after the check of `-out`.
/// The path stays owned until the commit, so a cancel can still remove it.
fn write_exclusive(
    txn: &mut Txn,
    path: &Path,
    data: &[u8],
    hasher: Option<&mut ShardHasher>,
) -> Result<(), Error> {
    let mut file = txn.create(path, FILE_MODE)?;
    file.write_all(data)
        .map_err(|error| OsError::new("write", path, error))?;
    if let Some(hasher) = hasher {
        hasher.update(data);
    }
    envelope_filetxn::sync_file(&file).map_err(|error| OsError::new("sync", path, error))?;
    // The standard library gives no error of the close. The data is synced
    // at this point (known-differences.md).
    drop(file);
    // A umask such as 0027 changes 0644. The chmod sets the mode.
    fs::set_permissions(path, Permissions::from_mode(FILE_MODE))
        .map_err(|error| OsError::new("chmod", path, error))?;
    Ok(())
}

/// Writes `manifest.age.tmp` and commits it to `manifest.age` by rename.
/// The rename is the commit point of the split. A cancel before the rename
/// aborts. A failed rename and a failed sync keep the files, as in Go.
fn commit_manifest(
    session: &Session,
    txn: &mut Txn,
    out: &Path,
    sealed: &[u8],
) -> Result<(), Error> {
    if let Some(fail) = &session.deps().fail_manifest_write {
        fail()?;
    }
    let manifest = envelope_filetxn::join(out, MANIFEST);
    let mut tmp = manifest.clone().into_os_string();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    write_exclusive(txn, &tmp, sealed, None)?;
    #[cfg(test)]
    if let Some(after) = &session.deps().after_manifest_tmp {
        after();
    }
    // The commit checks the token immediately before the rename.
    match txn.commit(session.cancel().flag(), &tmp, &manifest) {
        Ok(()) => Ok(()),
        Err(envelope_filetxn::Error::Canceled) => {
            let _ = txn.abort();
            Err(Error::Canceled)
        }
        Err(error) => {
            // The directory sync comes after the rename, so a sync error
            // comes when the tmp file is gone.
            if matches!(fs::symlink_metadata(&tmp), Err(e) if e.kind() == io::ErrorKind::NotFound) {
                return Err(Error::DirSync {
                    out: out.to_path_buf(),
                    error,
                });
            }
            Err(Error::Txn(error))
        }
    }
}

/// The sealer of the manifest: the recipient set of the split.
struct SetSealer<'a>(&'a RecipientSet);

impl Sealer for SetSealer<'_> {
    fn encrypt_bytes(&self, plain: &[u8]) -> Result<Vec<u8>, envelope_manifest::Error> {
        self.0
            .encrypt_bytes(plain)
            .map_err(envelope_manifest::Error::other)
    }
}

#[cfg(test)]
mod tests;
