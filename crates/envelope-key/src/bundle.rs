//! The identity bundle, format v1. The Go source is `internal/key/bundle.go`.
//!
//! A bundle is a valid identity file for the `age` CLI. Each metadata line
//! starts with `#`, and the pin is standard base64 on one line, never armor:
//!
//! ```text
//! # envelope-bundle: v1
//! # envelope-mac-key-id: <32 lowercase hex characters>
//! # envelope-recipient: <recipient string>
//! # envelope-pin: <standard base64 of the age file of the seed>
//! <identity line>
//! ```
//!
//! The pin is the age ciphertext of a 32-byte seed, wrapped to the recorded
//! recipients. The v2 manifest MAC key and the public MAC key id come from
//! the seed through HKDF-SHA256 (ADR-0013). The seed is made one time, in
//! [`new_bundle`], and never again: a new seed makes each shard set of the
//! old seed fail as if it were forged.
//!
//! The parser fails closed. An unknown `# envelope-` field is an error,
//! because a later field can be necessary for the security of a bundle. A
//! bundle of the Go binary can record a plugin recipient and plugin identity
//! lines. The parser accepts them and starts no process (I-13), so that a
//! paper identity can unwrap the pin of such a bundle.

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use base64::Engine as _;
use base64::alphabet;
use base64::engine::general_purpose::STANDARD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use envelope_age::KeyError;
use envelope_filetxn::{self as filetxn, OsError};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::error::Error;
use crate::identity::{self, IDENTITY_MODE, Seams};
use crate::identity_file::{
    IdentityFile, LineKind, Lines, is_hybrid_identity, line_kind, parse_line, plugin_name,
    trim_end_cr,
};
use crate::mac::{MAC_KEY_ID_LEN, SEED_LEN, derive_pin_mac_key_id};
use crate::recipients::{RecipientSet, parse_recipients};
use crate::set::Set;

/// The largest bundle: 64 KiB for the full file. Go `bundleMaxBytes`.
const BUNDLE_MAX_BYTES: usize = 64 << 10;

/// The header line of format v1. Go `bundleHeader`.
const BUNDLE_HEADER: &str = "# envelope-bundle: v1";

/// The first part of each field line. Go `fieldPrefix`.
const FIELD_PREFIX: &str = "# envelope-";

/// The key of the MAC key id. Go `macKeyIDField`.
const MAC_KEY_ID_FIELD: &str = "mac-key-id";

/// The key of a recorded recipient. Go `recipientField`.
const RECIPIENT_FIELD: &str = "recipient";

/// The key of the pin. Go `pinField`.
const PIN_FIELD: &str = "pin";

/// The reader of the pin, as Go `base64.StdEncoding`: padding is necessary,
/// and padding bits that are not zero are accepted. The Go reader also
/// ignores each carriage return. [`decode_pin`] removes them first.
const PIN_READER: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireCanonical),
);

/// The seed of a pin. The seed is a secret (I-5): it has no `Clone`, its
/// `Debug` output shows no byte, and its bytes are cleared on drop. It is in
/// a box from its construction, so a move copies only the pointer. It is
/// never in a `String`.
pub(crate) struct Seed(Box<Zeroizing<[u8; SEED_LEN]>>);

// The seed clears its bytes on drop only if the type in its box does. With a
// type that does not clear on drop, this item does not compile.
const _: fn(&Seed) = |seed| {
    fn clears_on_drop<T: ZeroizeOnDrop>(_: &T) {}
    clears_on_drop(seed.0.as_ref());
};

impl fmt::Debug for Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Seed").finish_non_exhaustive()
    }
}

impl Seed {
    fn zeroed() -> Seed {
        Seed(Box::new(Zeroizing::new([0; SEED_LEN])))
    }

    /// Makes a new seed from the random source of the system (AD-15). Only
    /// [`new_bundle`] calls this function.
    fn generate() -> Result<Seed, Error> {
        let mut seed = Seed::zeroed();
        getrandom::fill(seed.0.as_mut_slice()).map_err(|e| Error::Random(KeyError::Random(e)))?;
        Ok(seed)
    }

    /// Copies the plaintext of a pin into a seed. Gives `None` if the
    /// plaintext is not 32 bytes.
    fn from_plaintext(plaintext: &[u8]) -> Option<Seed> {
        let bytes: &[u8; SEED_LEN] = plaintext.try_into().ok()?;
        let mut seed = Seed::zeroed();
        seed.0.copy_from_slice(bytes);
        Some(seed)
    }

    /// The bytes of the seed. A caller that copies them clears its copy.
    pub(crate) fn as_bytes(&self) -> &[u8; SEED_LEN] {
        &self.0
    }
}

/// An identity bundle of format v1. Go `Bundle`.
///
/// The bundle holds no seed: the pin is the age ciphertext of the seed. The
/// identity lines are secrets. They are cleared on drop, and the `Debug`
/// output shows only their count. The `Debug` output also shows only the
/// count of the recorded recipients, because the parser does not check a
/// recipient value. The bundle has no `Clone`.
///
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<envelope_key::Bundle>();
/// ```
pub struct Bundle {
    /// The path that the bundle was read from or written to.
    path: Option<PathBuf>,
    mac_key_id: [u8; MAC_KEY_ID_LEN],
    /// The recorded recipients, in file order, with no duplicate.
    recipients: Vec<String>,
    /// The age ciphertext of the seed, wrapped to the recorded recipients.
    pin: Vec<u8>,
    /// The identity lines, in file order.
    identities: Vec<Zeroizing<String>>,
}

impl fmt::Debug for Bundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Bundle")
            .field("path", &self.path)
            .field("mac_key_id", &lower_hex(&self.mac_key_id))
            // The parser does not check a recorded recipient, so a value
            // can hold an identity line (I-17). Only the count is shown.
            .field("recipients", &self.recipients.len())
            .field("pin", &self.pin.len())
            .field("identities", &self.identities.len())
            .finish()
    }
}

/// Makes a new bundle. Go `NewBundle`.
///
/// The function makes a new seed with `getrandom`, derives the MAC key id,
/// wraps the seed to `recipients`, and clears the seed before it returns. It
/// takes no bundle, so it cannot make a new seed for an existing bundle.
///
/// # Errors
///
/// - [`Error::BundleNoRecipient`] for an empty set, because such a bundle
///   cannot split and `recipient` has nothing to print.
/// - [`Error::InvalidIdentity`] for an empty list, or a line that is empty,
///   holds a newline or is not an identity line. [`Error::HybridKeys`] for a
///   hybrid identity line, but [`Error::IncompatibleRecipients`] if the set
///   is also mixed, as in Go.
/// - [`Error::Random`] if the random source fails.
/// - The errors of [`RecipientSet::encrypt_bytes`] if the pin cannot be
///   encrypted, for example [`Error::IncompatibleRecipients`] for a mixed
///   set.
pub fn new_bundle<S: AsRef<str>>(
    identity_lines: &[S],
    recipients: &RecipientSet,
) -> Result<Bundle, Error> {
    if recipients.is_empty() {
        return Err(Error::BundleNoRecipient { listing: true });
    }
    let identities = match normalize_identity_lines(identity_lines) {
        // Go parses a hybrid line and refuses a mixed set at the encrypt of
        // the pin. Thus the label error comes before the hybrid text.
        Err(Error::HybridKeys) => {
            recipients.check_labels()?;
            return Err(Error::HybridKeys);
        }
        other => other?,
    };
    let seed = Seed::generate()?;
    let mac_key_id = derive_pin_mac_key_id(seed.as_bytes());
    let pin = recipients.encrypt_bytes(seed.as_bytes())?;
    Ok(Bundle {
        path: None,
        mac_key_id,
        recipients: recipients.strings().to_vec(),
        pin,
        identities,
    })
}

impl Bundle {
    /// Reads and parses the bundle at `path`. Go `ReadBundle`.
    ///
    /// # Errors
    ///
    /// The errors of [`IdentityFile::read_bundle_file`] and
    /// [`Bundle::parse`].
    pub fn read(path: &Path) -> Result<Bundle, Error> {
        IdentityFile::read_bundle_file(path)?.bundle()
    }

    /// Parses `data` as a bundle of format v1. Go `parseBundle`.
    ///
    /// The rules are those of architecture section 4.6:
    ///
    /// - The header `# envelope-bundle: v1` is the first line that is not
    ///   empty.
    /// - A field is exactly `# envelope-<key>: <value>`, with one space after
    ///   the colon. A line that starts with `#` and not with `# envelope-` is
    ///   a comment.
    /// - `mac-key-id` is 32 lowercase hex characters, one time. `pin` is
    ///   standard base64 that is not empty, one time. Each `recipient` is
    ///   trimmed, and a duplicate is removed. One recipient is necessary.
    /// - Each other line that is not empty is an identity line: a plugin
    ///   identity or an X25519 identity. One is necessary.
    /// - A trailing carriage return of a line is removed.
    ///
    /// # Errors
    ///
    /// - [`Error::BundleTooLarge`] for more than 64 KiB, or a line of 64 KiB.
    /// - [`Error::InvalidIdentity`] for bytes that are not UTF-8, for no
    ///   identity line, and for a line that is not an identity line. The
    ///   error holds no part of the line.
    /// - [`Error::BundleVersion`] for a missing header or another version.
    /// - [`Error::BundleField`] for an unknown or malformed field, a line that
    ///   starts with white space, and a missing key id or pin.
    /// - [`Error::BundleNoRecipient`] for no recipient.
    /// - [`Error::HybridKeys`] for a hybrid identity line.
    pub fn parse(data: &[u8]) -> Result<Bundle, Error> {
        match parse_bundle(data)? {
            (_, true) => Err(Error::HybridKeys),
            (bundle, false) => Ok(bundle),
        }
    }

    /// The path that the bundle was read from or written to, or `None` for a
    /// bundle that no file gave.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// The public MAC key id of the pin.
    pub fn mac_key_id(&self) -> &[u8; MAC_KEY_ID_LEN] {
        &self.mac_key_id
    }

    /// The recorded recipients, in file order.
    pub fn recipients(&self) -> &[String] {
        &self.recipients
    }

    /// The age ciphertext of the seed.
    pub fn pin(&self) -> &[u8] {
        &self.pin
    }

    /// The identity lines, in file order. Each line is a secret: do not
    /// show it or copy it into a `String` that is not cleared.
    pub fn identity_lines(&self) -> impl ExactSizeIterator<Item = &str> {
        self.identities.iter().map(|line| line.as_str())
    }

    /// Encodes the bundle in the write order: the header, the key id, the
    /// recipients, the pin and the identity lines. Go `Marshal`. A bundle
    /// that was parsed gives the same bytes.
    ///
    /// The bytes hold the identity lines, so they are cleared on drop. They
    /// are in one buffer of the exact size.
    pub fn marshal(&self) -> Zeroizing<Vec<u8>> {
        let mac_key_id = lower_hex(&self.mac_key_id);
        let pin = STANDARD.encode(&self.pin);
        let len = BUNDLE_HEADER.len()
            + 1
            + field_len(MAC_KEY_ID_FIELD, &mac_key_id)
            + self
                .recipients
                .iter()
                .map(|r| field_len(RECIPIENT_FIELD, r))
                .sum::<usize>()
            + field_len(PIN_FIELD, &pin)
            + self.identities.iter().map(|l| l.len() + 1).sum::<usize>();
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        out.extend_from_slice(BUNDLE_HEADER.as_bytes());
        out.push(b'\n');
        push_field(&mut out, MAC_KEY_ID_FIELD, &mac_key_id);
        for recipient in &self.recipients {
            push_field(&mut out, RECIPIENT_FIELD, recipient);
        }
        push_field(&mut out, PIN_FIELD, &pin);
        for line in &self.identities {
            out.extend_from_slice(line.as_bytes());
            out.push(b'\n');
        }
        out
    }

    /// Wraps the same seed to the recorded recipients and `extra`. Go
    /// `AddRecipients`.
    ///
    /// The function parses the full recipient set first. Then it unwraps the
    /// pin with `set` and checks that the seed derives the recorded key id.
    /// Thus the key id does not change, and the function cannot make a new
    /// seed. A failure changes nothing.
    ///
    /// # Errors
    ///
    /// - [`Error::BundleNoRecipient`] for an empty `extra`.
    /// - The errors of [`parse_recipients`] for the full set, before the
    ///   unwrap. A recorded plugin recipient gives
    ///   [`crate::BadRecipient::Plugin`], because this build cannot wrap to
    ///   it.
    /// - [`Error::PinCorrupt`] if no identity of `set` unwraps the pin, or if
    ///   the seed does not derive the recorded key id.
    /// - The errors of [`RecipientSet::encrypt_bytes`] if the new pin cannot
    ///   be encrypted, after the unwrap, as in Go. A mixed set gives
    ///   [`Error::IncompatibleRecipients`].
    pub fn add_recipients(&mut self, set: &Set, extra: &RecipientSet) -> Result<(), Error> {
        if extra.is_empty() {
            return Err(Error::BundleNoRecipient { listing: true });
        }
        let all: Vec<&str> = self
            .recipients
            .iter()
            .chain(extra.strings())
            .map(String::as_str)
            .collect();
        let recipients = parse_recipients(&all)?;
        let seed = unwrap_pin(set, &self.pin, &self.mac_key_id)?;
        let pin = recipients.encrypt_bytes(seed.as_bytes())?;
        self.recipients = recipients.strings().to_vec();
        self.pin = pin;
        Ok(())
    }

    /// Replaces the identity lines and changes nothing else. Go
    /// `ReplaceIdentities`. The pin is kept byte for byte, so this function
    /// unwraps nothing.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidIdentity`] for an empty list, or a line that is empty,
    /// holds a newline or is not an identity line, and
    /// [`Error::HybridKeys`] for a hybrid line. A failure changes nothing.
    pub fn replace_identities<S: AsRef<str>>(&mut self, lines: &[S]) -> Result<(), Error> {
        self.identities = normalize_identity_lines(lines)?;
        Ok(())
    }

    /// Writes the bundle to a new file at `path` with the durability sequence
    /// of `keygen`: create with `O_EXCL` and mode 0600, write, sync, close,
    /// chmod 0600 and a sync of the directory. Go `WriteNew`. The function
    /// never changes an existing file.
    ///
    /// # Errors
    ///
    /// - The errors of the check that [`Bundle::parse`] reads the bytes
    ///   again, before any file is made.
    /// - [`Error::IdentityExists`] if a file or a directory is at `path`.
    /// - The error of a step of the sequence. The file is then removed.
    pub fn write_new(&mut self, path: &Path) -> Result<(), Error> {
        self.write_new_with(path, Seams::default())
    }

    fn write_new_with(&mut self, path: &Path, seams: Seams) -> Result<(), Error> {
        let data = self.checked_marshal()?;
        identity::write_new_0600(path, &data, seams)?;
        self.path = Some(path.to_path_buf());
        Ok(())
    }

    /// Replaces the file at `path`. Go `Replace`. The function writes
    /// `<path>.tmp` with the sequence of [`Bundle::write_new`], then renames
    /// it onto `path` and syncs the directory. The rename is the commit
    /// point. The function never writes `path` in place.
    ///
    /// `txn` holds the seams of the transaction. The default is production.
    /// `cancel` is read immediately before the rename.
    ///
    /// # Errors
    ///
    /// - The errors of the check that [`Bundle::parse`] reads the bytes
    ///   again, before any file is made.
    /// - [`Error::IdentityExists`] if `<path>.tmp` exists. That file is not
    ///   the file of this call, so it does not change.
    /// - The error of a write step, of the cancel token or of the rename.
    ///   The temporary file is then removed, and `path` does not change.
    /// - The error of the directory sync after the rename. The new file is
    ///   then at `path`.
    pub fn replace(
        &mut self,
        cancel: &AtomicBool,
        path: &Path,
        txn: filetxn::Options,
    ) -> Result<(), Error> {
        self.replace_with(
            cancel,
            path,
            Seams {
                txn,
                ..Seams::default()
            },
        )
    }

    fn replace_with(
        &mut self,
        cancel: &AtomicBool,
        path: &Path,
        seams: Seams,
    ) -> Result<(), Error> {
        let data = self.checked_marshal()?;
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        let Seams {
            txn,
            fail_write,
            sync_file,
        } = seams;
        let mut txn = filetxn::begin(filetxn::dir(path), txn);
        let file = match txn.create(&tmp, IDENTITY_MODE) {
            Ok(file) => file,
            // The file belongs to another operation: do not abort.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                return Err(Error::IdentityExists);
            }
            Err(e) => return Err(e.into()),
        };
        if let Err(error) =
            identity::write_opened(&txn, file, &tmp, &data, fail_write.as_deref(), sync_file)
        {
            // The error of the write is the error of the command.
            let _ = txn.abort();
            return Err(error);
        }
        if let Err(error) = txn.commit(cancel, &tmp, path) {
            // The abort removes the temporary file if the rename did not
            // occur, and nothing after the rename.
            let _ = txn.abort();
            return Err(error.into());
        }
        self.path = Some(path.to_path_buf());
        Ok(())
    }

    /// Gives the bytes of [`Bundle::marshal`] after a check that
    /// [`Bundle::parse`] reads them. Thus a write never makes a bundle that a
    /// read refuses. The bundle does not change.
    fn checked_marshal(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let data = self.marshal();
        if data.len() > BUNDLE_MAX_BYTES {
            return Err(Error::BundleTooLarge);
        }
        Bundle::parse(&data)?;
        Ok(data)
    }
}

impl IdentityFile {
    /// Reads the file at `path` for a bundle. Go `ReadBundleFile`.
    ///
    /// The stat comes first, so a missing path gives the Go text `stat
    /// <path>: ...`. A file over 64 KiB is refused before the open.
    ///
    /// # Errors
    ///
    /// - The error of the stat, with the Go text.
    /// - [`Error::BundleTooLarge`] for a file over 64 KiB.
    /// - The errors of [`IdentityFile::read`].
    pub fn read_bundle_file(path: &Path) -> Result<IdentityFile, Error> {
        let size = fs::metadata(path)
            .map_err(|e| OsError::new("stat", path, e))?
            .len();
        if size > BUNDLE_MAX_BYTES as u64 {
            return Err(Error::BundleTooLarge);
        }
        IdentityFile::read(path)
    }

    /// Parses the bytes as a bundle, with the path of the file. Go
    /// `IdentityFile.Bundle`.
    ///
    /// # Errors
    ///
    /// The errors of [`Bundle::parse`].
    pub fn bundle(&self) -> Result<Bundle, Error> {
        let mut bundle = Bundle::parse(self.data())?;
        bundle.path = Some(self.path().to_path_buf());
        Ok(bundle)
    }

    /// Gives the recorded recipients of a bundle that holds a hybrid
    /// identity line, if the bundle loads in Go: each field and each line
    /// is valid, and each hybrid line is a hybrid identity that Go parses.
    /// `None` for a file that is not a bundle, or that holds no line of
    /// [`LineKind::Hybrid`].
    ///
    /// The bundle of this phase cannot hold a hybrid identity. A split uses
    /// this function to give the Go result for a mixed `-recipient` set.
    ///
    /// # Errors
    ///
    /// The errors of [`Bundle::parse`] that come before the hybrid text.
    pub fn hybrid_bundle_recipients(&self) -> Option<Result<Vec<String>, Error>> {
        if !self.is_bundle() || !self.line_kinds().contains(&LineKind::Hybrid) {
            return None;
        }
        Some(parse_bundle(self.data()).map(|(bundle, _)| bundle.recipients))
    }
}

/// Unwraps the pin with `set` and checks that the seed derives `want_id`.
/// Go `unwrapPin`.
///
/// # Errors
///
/// [`Error::PinCorrupt`] with the error of the decrypt, or with no cause for
/// a plaintext that is not 32 bytes or a seed of another key id.
pub(crate) fn unwrap_pin(
    set: &Set,
    pin: &[u8],
    want_id: &[u8; MAC_KEY_ID_LEN],
) -> Result<Seed, Error> {
    let (plaintext, _) = set
        .decrypt_bytes(pin)
        .map_err(|e| Error::PinCorrupt(Some(Box::new(e))))?;
    checked_seed(&plaintext, want_id)
}

/// Copies the plaintext of a pin into a seed and checks that the seed
/// derives `want_id`, with a constant-time compare. The second half of Go
/// `unwrapPin` and of Go `unwrapPinMACKey`.
///
/// # Errors
///
/// [`Error::PinCorrupt`] with no cause for a plaintext that is not 32 bytes
/// or a seed of another key id.
pub(crate) fn checked_seed(
    plaintext: &[u8],
    want_id: &[u8; MAC_KEY_ID_LEN],
) -> Result<Seed, Error> {
    let seed = Seed::from_plaintext(plaintext).ok_or(Error::PinCorrupt(None))?;
    if !constant_time_eq(&derive_pin_mac_key_id(seed.as_bytes()), want_id) {
        return Err(Error::PinCorrupt(None));
    }
    Ok(seed)
}

/// Compares two key ids in a time that does not depend on their bytes, as Go
/// `hmac.Equal` does. A key id is public, but the compare is the Go compare.
pub(crate) fn constant_time_eq(a: &[u8; MAC_KEY_ID_LEN], b: &[u8; MAC_KEY_ID_LEN]) -> bool {
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// Splits the part of a field line after `# envelope-` into the key and the
/// value. Go `parseEnvelopeField`. The key is not empty and has only
/// lowercase ASCII letters, digits and `-`. Exactly one space follows the
/// colon.
fn parse_field(rest: &str) -> Option<(&str, &str)> {
    let (key, after) = rest.split_once(':')?;
    let valid_key = !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !valid_key || after.starts_with("  ") {
        return None;
    }
    Some((key, after.strip_prefix(' ')?))
}

/// Parses the MAC key id: exactly 32 lowercase hex characters. Go
/// `parseMACKeyID`.
fn parse_mac_key_id(value: &str) -> Result<[u8; MAC_KEY_ID_LEN], Error> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let value = value.as_bytes();
    if value.len() != 2 * MAC_KEY_ID_LEN {
        return Err(Error::BundleField);
    }
    let mut id = [0u8; MAC_KEY_ID_LEN];
    for (byte, [high, low]) in id.iter_mut().zip(value.as_chunks::<2>().0) {
        let (Some(high), Some(low)) = (digit(*high), digit(*low)) else {
            return Err(Error::BundleField);
        };
        *byte = (high << 4) | low;
    }
    Ok(id)
}

/// Decodes the pin as Go `base64.StdEncoding.DecodeString` does. The Go
/// reader ignores each carriage return, so this function removes them. An
/// empty pin is refused. Go `decodePin`.
fn decode_pin(value: &str) -> Result<Vec<u8>, Error> {
    let text: Vec<u8> = value.bytes().filter(|&b| b != b'\r').collect();
    match PIN_READER.decode(text) {
        Ok(pin) if !pin.is_empty() => Ok(pin),
        _ => Err(Error::BundleField),
    }
}

/// Parses a bundle as Go `parseBundle` does, and tells if it holds a hybrid
/// identity line that Go parses. Go parses the hybrid line, so each error
/// of a later line or field comes before the hybrid text.
fn parse_bundle(data: &[u8]) -> Result<(Bundle, bool), Error> {
    if data.len() > BUNDLE_MAX_BYTES {
        return Err(Error::BundleTooLarge);
    }
    if str::from_utf8(data).is_err() {
        return Err(Error::InvalidIdentity);
    }
    let mut saw_header = false;
    let mut mac_key_id = None;
    let mut recipients = Vec::new();
    let mut seen = HashSet::new();
    let mut pin = None;
    let mut identities = Vec::new();
    let mut hybrid = false;
    for line in Lines::new(data) {
        let Some(line) = line else {
            return Err(Error::BundleTooLarge);
        };
        // The bytes are UTF-8, and a line ends at an ASCII byte.
        let line = str::from_utf8(trim_end_cr(line)).map_err(|_| Error::InvalidIdentity)?;
        if line.is_empty() {
            continue;
        }
        if !saw_header {
            if line != BUNDLE_HEADER {
                return Err(Error::BundleVersion);
            }
            saw_header = true;
            continue;
        }
        if line.starts_with([' ', '\t']) {
            return Err(Error::BundleField);
        }
        if line.starts_with('#') {
            let Some(rest) = line.strip_prefix(FIELD_PREFIX) else {
                continue;
            };
            let (key, value) = parse_field(rest).ok_or(Error::BundleField)?;
            match key {
                MAC_KEY_ID_FIELD if mac_key_id.is_none() => {
                    mac_key_id = Some(parse_mac_key_id(value)?);
                }
                RECIPIENT_FIELD => {
                    let recipient = value.trim();
                    if recipient.is_empty() {
                        return Err(Error::BundleField);
                    }
                    if seen.insert(recipient) {
                        recipients.push(recipient.to_owned());
                    }
                }
                PIN_FIELD if pin.is_none() => pin = Some(decode_pin(value)?),
                // A second header, a second key id or pin, or a key that
                // this version does not know.
                _ => return Err(Error::BundleField),
            }
            continue;
        }
        match validate_identity_line(line) {
            Ok(()) => {}
            Err(Error::HybridKeys) => hybrid = true,
            Err(error) => return Err(error),
        }
        identities.push(Zeroizing::new(line.to_owned()));
    }
    if !saw_header {
        return Err(Error::BundleVersion);
    }
    let (Some(mac_key_id), Some(pin)) = (mac_key_id, pin) else {
        return Err(Error::BundleField);
    };
    if recipients.is_empty() {
        return Err(Error::BundleNoRecipient { listing: false });
    }
    if identities.is_empty() {
        return Err(Error::InvalidIdentity);
    }
    let bundle = Bundle {
        path: None,
        mac_key_id,
        recipients,
        pin,
        identities,
    };
    Ok((bundle, hybrid))
}

/// Checks each identity line of a new bundle and copies it into a value that
/// is cleared on drop. A trailing carriage return is removed. Go
/// `normalizeIdentityLines`.
///
/// Go parses a hybrid line, so a line after it that Go refuses gives its
/// error. [`Error::HybridKeys`] comes only after each line is checked.
fn normalize_identity_lines<S: AsRef<str>>(lines: &[S]) -> Result<Vec<Zeroizing<String>>, Error> {
    let mut out = Vec::with_capacity(lines.len());
    let mut hybrid = false;
    for line in lines {
        let line = line.as_ref().trim_end_matches('\r');
        if line.contains('\n') {
            return Err(Error::InvalidIdentity);
        }
        match validate_identity_line(line) {
            Ok(()) => {}
            Err(Error::HybridKeys) => hybrid = true,
            Err(error) => return Err(error),
        }
        out.push(Zeroizing::new(line.to_owned()));
    }
    if out.is_empty() {
        return Err(Error::InvalidIdentity);
    }
    if hybrid {
        return Err(Error::HybridKeys);
    }
    Ok(out)
}

/// Checks one identity line of a bundle. Go `validateIdentityLine`.
///
/// A plugin line must be a plugin identity, as Go `plugin.ParseIdentity`
/// gives: its bech32 human-readable part is `AGE-PLUGIN-<name>-`, with a
/// valid plugin name. Each other line must be an X25519 identity, as
/// `ParseIdentities` of the Go library parses it. A hybrid line that the Go
/// library parses gives the text of the hybrid keys, and each other hybrid
/// line is invalid. No error holds a part of the line (I-17).
fn validate_identity_line(line: &str) -> Result<(), Error> {
    match line_kind(line.as_bytes()) {
        LineKind::Plugin => validate_plugin_line(line),
        LineKind::X25519 => parse_line(line.as_bytes()).map(drop),
        LineKind::Hybrid if is_hybrid_identity(line.as_bytes()) => Err(Error::HybridKeys),
        LineKind::Hybrid | LineKind::Other => Err(Error::InvalidIdentity),
    }
}

/// Checks a plugin identity line as Go `plugin.ParseIdentity` does. See
/// [`plugin_name`].
fn validate_plugin_line(line: &str) -> Result<(), Error> {
    plugin_name(line).map(drop)
}

/// The length of one field line with its newline.
fn field_len(key: &str, value: &str) -> usize {
    FIELD_PREFIX.len() + key.len() + ": ".len() + value.len() + 1
}

/// Appends one field line with its newline.
fn push_field(out: &mut Vec<u8>, key: &str, value: &str) {
    out.extend_from_slice(FIELD_PREFIX.as_bytes());
    out.extend_from_slice(key.as_bytes());
    out.extend_from_slice(b": ");
    out.extend_from_slice(value.as_bytes());
    out.push(b'\n');
}

/// The lowercase hex text of `bytes`.
fn lower_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(2 * bytes.len());
    for &b in bytes {
        text.push(char::from(DIGITS[usize::from(b >> 4)]));
        text.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    text
}

#[cfg(test)]
mod tests;
