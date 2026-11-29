//! The error of the crate. Each text is the Go text.

use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use envelope_age::KeyError;
use envelope_filetxn::OsError;

use crate::clientui::INSERT_ROUND_CAP;
use crate::gostr::quote;

/// The error of an identity operation.
#[derive(Debug)]
pub enum Error {
    /// [`crate::create`] found a file at the path. The file did not change.
    /// Go `ErrIdentityExists`.
    IdentityExists,
    /// The identity file has no identity or more than one. Go
    /// `ErrNotSingleIdentity`.
    NotSingleIdentity,
    /// The one identity of the file is not an X25519 identity: it is a
    /// hybrid identity. Go `ErrNotX25519`.
    NotX25519,
    /// A line of the identity file is not an identity that this build can
    /// parse. Go `ErrInvalidIdentity`. The error holds no part of the line.
    InvalidIdentity,
    /// The identity file is larger than
    /// [`IDENTITY_FILE_MAX_BYTES`](crate::IDENTITY_FILE_MAX_BYTES). Go
    /// `ErrIdentityTooLarge`.
    IdentityTooLarge,
    /// A file operation failed. The text is the Go text of the operation.
    File(envelope_filetxn::Error),
    /// The random source of the system failed. The value is
    /// [`KeyError::Random`], whose text is the Go text of `filippo.io/age`.
    Random(KeyError),
    /// A line of an identity file is 64 KiB or longer. The text is the text
    /// of the Go line scanner, `bufio.ErrTooLong`.
    LineTooLong,
    /// The identity has no X25519 scalar, so it has no v1 manifest MAC key.
    /// Go `ErrNoScalar`.
    NoScalar,
    /// The pair of manifest version and MAC source is not a pair that a key
    /// source knows. Go `errMACSourceUnsupported`.
    MacSourceUnsupported,
    /// The manifest needs the pin of an identity bundle, and the run has no
    /// bundle. Go `ErrNoPin`.
    NoPin,
    /// Two identity bundles of the run record different MAC key ids. Go
    /// `ErrAmbiguousPin`. The set gives it at the point of need, never at
    /// the load.
    AmbiguousPin,
    /// A native identity that is not X25519 has no recipient string. Go
    /// `errNoNativeRecipient`.
    NoNativeRecipient,
    /// A plugin identity has no recipient string that Envelope can compute.
    /// Go `ErrNoLocalRecipient`.
    NoLocalRecipient,
    /// A plugin identity cannot decrypt, because the build has no plugin
    /// support. The text names the Go binary `envelope-legacy`. This error
    /// is not a Go error. The identity set does not give it, because each
    /// plugin identity now gets its attempt.
    NoPluginSupport,
    /// The binary `age-plugin-<name>` of a plugin identity is not on
    /// `PATH`. Go `ErrPluginNotInstalled`. The text names the binary and the
    /// ways to install it.
    PluginNotInstalled {
        /// The plugin name.
        name: String,
    },
    /// The plugin of a plugin identity did not follow the protocol: it did
    /// not start, it closed its output, or it sent bytes that are not a
    /// stanza. Go `ErrPluginProtocol`. The text names the binary only.
    PluginProtocol {
        /// The plugin name.
        name: String,
    },
    /// The plugin of a plugin identity failed, for example with an `error`
    /// stanza. Go `ErrPluginFailed`. The text names the binary and the
    /// `-identity` path, and ends with the one line of the plugin error.
    PluginFailed {
        /// The plugin name.
        name: String,
        /// The `-identity` path that gave the identity.
        source: Option<PathBuf>,
        /// The error of the client, `<name> plugin: <text>`, cut to one line
        /// of 240 bytes or less.
        line: String,
    },
    /// The plugin of a plugin identity found no stanza for the identity.
    /// The text is the Go text `<name> plugin: incorrect identity for
    /// recipient block`: Go keeps `age.ErrIncorrectIdentity` with the prefix
    /// of the client. The error is not the wrong identity sentinel of
    /// `envelope-crypt`, as in Go.
    PluginNoMatch {
        /// The plugin name.
        name: String,
    },
    /// A plugin identity needs a terminal, and the run has none: the open
    /// of `/dev/tty` failed. Go `ErrNoTerminal`. The set gives it for the
    /// attempt, and starts no plugin.
    NoTerminal,
    /// The UI of a plugin attempt answered yes to three confirmations of the
    /// plugin, and then answered no. Go `ErrInsertRounds`. The set joins this error
    /// into the error of the attempt. The text names the plugin binary, not
    /// a device.
    InsertRounds {
        /// The plugin name.
        name: String,
    },
    /// A recipient string is not a recipient that this build can use. This
    /// is the sentinel Go `ErrBadRecipient`. The text starts with `not an age
    /// recipient`.
    BadRecipient(BadRecipient),
    /// A recipient set holds a hybrid recipient and an X25519 recipient. age
    /// gives the hybrid recipient the label `postquantum`, and each
    /// recipient of a file must have the same labels. The text is the text
    /// of `filippo.io/age` v1.3.1 for the two types.
    IncompatibleRecipients,
    /// The header of an identity bundle is missing, or names a version that
    /// is not 1. Go `ErrBundleVersion`.
    BundleVersion,
    /// An identity bundle has an unknown `# envelope-` field, a field that is
    /// malformed or given two times, or no key id or pin. Go
    /// `ErrBundleField`.
    BundleField,
    /// An identity bundle is larger than 64 KiB. Go `ErrBundleTooLarge`.
    BundleTooLarge,
    /// An identity bundle has no recorded recipient, or a new bundle has no
    /// recipient to wrap the pin to. Go `ErrBundleNoRecipient`. If `listing`
    /// is true, the text tells where to get a recipient, as Go
    /// `errNoRecipient` does.
    BundleNoRecipient {
        /// The text tells where to get a recipient.
        listing: bool,
    },
    /// The pin of an identity bundle does not unwrap to a seed of the
    /// recorded key id. Go `ErrPinCorrupt`. The value is the error of the
    /// unwrap, if there is one: the text is then `<sentinel>: <error>`, as Go
    /// `fmt.Errorf("%w: %w")` gives.
    PinCorrupt(Option<Box<Error>>),
    /// An error of `envelope-crypt` for one identity or for the encrypt of a
    /// recipient set, unchanged.
    Crypt(envelope_crypt::Error),
    /// The copy of a payload failed. The value is the error of the reader or
    /// the writer, unchanged, as Go gives the error of `io.Copy`.
    Io(io::Error),
    /// The errors of each identity that was tried, in decrypt order. The text
    /// has one line for each member, as Go `errors.Join` gives, so that one
    /// identity cannot hide the diagnosis of another.
    Joined(Vec<Error>),
}

/// The reason of [`Error::BadRecipient`]. Each text starts with the Go text
/// `not an age recipient`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BadRecipient {
    /// The string is not a bech32 age recipient. The value is the string
    /// after the trim. A recipient is public, so the text quotes the string,
    /// as Go `%q` does.
    Malformed(Vec<u8>),
    /// The string holds an identity line. The error holds no part of the
    /// string, because an identity line is a secret (I-17).
    IdentityLine,
}

impl BadRecipient {
    /// The text of the error, as bytes.
    fn render(&self) -> Vec<u8> {
        let mut text = b"not an age recipient: ".to_vec();
        match self {
            BadRecipient::Malformed(recipient) => {
                text.extend_from_slice(quote(recipient).as_bytes());
            }
            BadRecipient::IdentityLine => text.extend_from_slice(IDENTITY_LINE_REASON.as_bytes()),
        }
        text
    }
}

/// The text of [`Error::NoPluginSupport`]. The text is not a Go text: the Go
/// binary starts the plugin.
const NO_PLUGIN_SUPPORT: &str =
    "plugin identity cannot decrypt: this build has no plugin support (use envelope-legacy)";

/// The sentinel texts of the plugin diagnoses. Go `ErrPluginNotInstalled`,
/// `ErrPluginFailed` and `ErrPluginProtocol` (`diagnose.go:22-24`).
pub(crate) const PLUGIN_NOT_INSTALLED: &str = "age plugin binary is not installed";
pub(crate) const PLUGIN_PROTOCOL: &str = "age plugin protocol error";
pub(crate) const PLUGIN_FAILED: &str = "age plugin failed";

/// The text of [`Error::IncompatibleRecipients`]: the text of
/// `incompatibleLabelsError` of `filippo.io/age` v1.3.1 for a post-quantum
/// label set and a classic label set.
const INCOMPATIBLE_RECIPIENTS: &str = "incompatible recipients: can't mix post-quantum and \
                                       classic recipients, or the file would be vulnerable to \
                                       quantum computers";

/// The text in place of a string that holds an identity line. The text is not
/// a Go text: the Go binary quotes the string.
const IDENTITY_LINE_REASON: &str = "the value is an identity line, which is secret";

impl Error {
    /// The Go text of the error, as bytes. A path can hold bytes that are not
    /// UTF-8.
    pub fn render(&self) -> Vec<u8> {
        match self {
            Error::IdentityExists => b"identity file already exists".to_vec(),
            Error::NotSingleIdentity => b"identity file must contain exactly one identity".to_vec(),
            Error::NotX25519 => b"identity is not an X25519 identity".to_vec(),
            Error::InvalidIdentity => b"identity file is invalid".to_vec(),
            Error::IdentityTooLarge => b"identity file exceeds size limit".to_vec(),
            Error::File(error) => error.render(),
            Error::Random(error) => error.to_string().into_bytes(),
            Error::LineTooLong => b"bufio.Scanner: token too long".to_vec(),
            Error::NoScalar => b"identity has no X25519 scalar".to_vec(),
            Error::MacSourceUnsupported => b"manifest MAC source is not supported".to_vec(),
            Error::NoPin => {
                b"no identity bundle in this run; create one with envelope bind".to_vec()
            }
            Error::AmbiguousPin => {
                b"two bundles in one run record different MAC keys; pass one".to_vec()
            }
            Error::NoNativeRecipient => b"native identity has no local recipient string".to_vec(),
            Error::NoLocalRecipient => b"plugin identity has no local recipient string".to_vec(),
            Error::NoPluginSupport => NO_PLUGIN_SUPPORT.as_bytes().to_vec(),
            Error::PluginNotInstalled { name } => format!(
                "{PLUGIN_NOT_INSTALLED}: age-plugin-{name} is not installed; install it with \
                 Homebrew, Nix, your distro package, or cargo install"
            )
            .into_bytes(),
            Error::PluginProtocol { name } => {
                format!("{PLUGIN_PROTOCOL}: age-plugin-{name}").into_bytes()
            }
            Error::PluginFailed { name, source, line } => {
                let mut text = format!("{PLUGIN_FAILED}: age-plugin-{name}").into_bytes();
                if let Some(source) = source {
                    text.extend_from_slice(b" (");
                    text.extend_from_slice(source.as_os_str().as_bytes());
                    text.push(b')');
                }
                text.extend_from_slice(b": ");
                text.extend_from_slice(line.as_bytes());
                text
            }
            Error::PluginNoMatch { name } => {
                format!("{name} plugin: incorrect identity for recipient block").into_bytes()
            }
            Error::NoTerminal => b"this identity needs a terminal to prompt on".to_vec(),
            Error::InsertRounds { name } => {
                format!("gave up waiting for age-plugin-{name} after {INSERT_ROUND_CAP} attempts")
                    .into_bytes()
            }
            Error::BadRecipient(error) => error.render(),
            Error::IncompatibleRecipients => INCOMPATIBLE_RECIPIENTS.as_bytes().to_vec(),
            Error::BundleVersion => b"identity bundle version is not supported".to_vec(),
            Error::BundleField => b"identity bundle has an unknown or malformed field".to_vec(),
            Error::BundleTooLarge => b"identity bundle exceeds size limit".to_vec(),
            Error::BundleNoRecipient { listing } => {
                let mut text = b"identity bundle requires at least one recipient".to_vec();
                if *listing {
                    text.extend_from_slice(
                        b": get the public recipient from the plugin's own listing",
                    );
                }
                text
            }
            Error::PinCorrupt(cause) => {
                let mut text = b"identity bundle pin is corrupt".to_vec();
                if let Some(cause) = cause {
                    text.extend_from_slice(b": ");
                    text.extend_from_slice(&cause.render());
                }
                text
            }
            Error::Crypt(error) => error.to_string().into_bytes(),
            Error::Io(error) => error.to_string().into_bytes(),
            Error::Joined(errors) => {
                let mut text = Vec::new();
                for (i, error) in errors.iter().enumerate() {
                    if i > 0 {
                        text.push(b'\n');
                    }
                    text.extend_from_slice(&error.render());
                }
                text
            }
        }
    }

    /// Tells if this error, a member of a joined error or the cause of a
    /// corrupt pin, at each depth, matches `matches`. This is Go `errors.Is`
    /// for the members of a join and for a wrapped cause.
    /// For example, the pipeline finds a wrong identity in a joined error
    /// with `error.any(&|e| matches!(e, Error::Crypt(WrongIdentity)))`.
    pub fn any(&self, matches: &dyn Fn(&Error) -> bool) -> bool {
        if matches(self) {
            return true;
        }
        match self {
            Error::Joined(errors) => errors.iter().any(|error| error.any(matches)),
            // Go `%w: %w` wraps the sentinel and the cause.
            Error::PinCorrupt(Some(cause)) => cause.any(matches),
            _ => false,
        }
    }

    /// Tells if this error or a member of it is the crypt error that
    /// `matches` accepts.
    pub fn any_crypt(&self, matches: &dyn Fn(&envelope_crypt::Error) -> bool) -> bool {
        self.any(&|error| matches!(error, Error::Crypt(inner) if matches(inner)))
    }
}

impl Error {
    /// Gives a new error with the same variant, the same members and the same
    /// text, at each depth. Go `pinMACKey` gives its kept error value to each
    /// later call, and this error has no `Clone`.
    ///
    /// An [`io::Error`] keeps its kind and its text. An OS error keeps its
    /// errno. An inner error of the types that the workspace finds again,
    /// [`envelope_crypt::Canceled`], [`envelope_age::PayloadError`] and
    /// [`OsError`], stays an error of that type. Each other inner error
    /// becomes its text.
    pub(crate) fn replay(&self) -> Error {
        match self {
            Error::IdentityExists => Error::IdentityExists,
            Error::NotSingleIdentity => Error::NotSingleIdentity,
            Error::NotX25519 => Error::NotX25519,
            Error::InvalidIdentity => Error::InvalidIdentity,
            Error::IdentityTooLarge => Error::IdentityTooLarge,
            Error::File(error) => Error::File(replay_txn(error)),
            Error::Random(error) => Error::Random(*error),
            Error::LineTooLong => Error::LineTooLong,
            Error::NoScalar => Error::NoScalar,
            Error::MacSourceUnsupported => Error::MacSourceUnsupported,
            Error::NoPin => Error::NoPin,
            Error::AmbiguousPin => Error::AmbiguousPin,
            Error::NoNativeRecipient => Error::NoNativeRecipient,
            Error::NoLocalRecipient => Error::NoLocalRecipient,
            Error::NoPluginSupport => Error::NoPluginSupport,
            Error::PluginNotInstalled { name } => Error::PluginNotInstalled { name: name.clone() },
            Error::PluginProtocol { name } => Error::PluginProtocol { name: name.clone() },
            Error::PluginFailed { name, source, line } => Error::PluginFailed {
                name: name.clone(),
                source: source.clone(),
                line: line.clone(),
            },
            Error::PluginNoMatch { name } => Error::PluginNoMatch { name: name.clone() },
            Error::NoTerminal => Error::NoTerminal,
            Error::InsertRounds { name } => Error::InsertRounds { name: name.clone() },
            Error::BadRecipient(error) => Error::BadRecipient(error.clone()),
            Error::IncompatibleRecipients => Error::IncompatibleRecipients,
            Error::BundleVersion => Error::BundleVersion,
            Error::BundleField => Error::BundleField,
            Error::BundleTooLarge => Error::BundleTooLarge,
            Error::BundleNoRecipient { listing } => Error::BundleNoRecipient { listing: *listing },
            Error::PinCorrupt(cause) => {
                Error::PinCorrupt(cause.as_ref().map(|cause| Box::new(cause.replay())))
            }
            Error::Crypt(error) => Error::Crypt(replay_crypt(error)),
            Error::Io(error) => Error::Io(replay_io(error)),
            Error::Joined(errors) => Error::Joined(errors.iter().map(Error::replay).collect()),
        }
    }
}

/// Gives a new error of `envelope-crypt` with the same variant and text. See
/// [`Error::replay`].
fn replay_crypt(error: &envelope_crypt::Error) -> envelope_crypt::Error {
    use envelope_crypt::Error as Crypt;
    match error {
        Crypt::Encrypt(error) => Crypt::Encrypt(error.clone()),
        Crypt::Close(error) => Crypt::Close(replay_io(error)),
        Crypt::WrongIdentity => Crypt::WrongIdentity,
        Crypt::MalformedAge => Crypt::MalformedAge,
        Crypt::BlobTooLarge => Crypt::BlobTooLarge,
        Crypt::Canceled => Crypt::Canceled,
        Crypt::Io(error) => Crypt::Io(replay_io(error)),
    }
}

/// Gives a new error of a transaction with the same variant and text. See
/// [`Error::replay`].
fn replay_txn(error: &envelope_filetxn::Error) -> envelope_filetxn::Error {
    use envelope_filetxn::{Error as Txn, RemoveFailure};
    match error {
        Txn::Os(error) => Txn::Os(replay_os(error)),
        Txn::NotOwned => Txn::NotOwned,
        Txn::Canceled => Txn::Canceled,
        Txn::Remove(failures) => Txn::Remove(
            failures
                .iter()
                .map(|failure| RemoveFailure {
                    path: failure.path.clone(),
                    error: replay_txn(&failure.error),
                })
                .collect(),
        ),
    }
}

/// Gives a new OS error with the same call, paths and cause. See
/// [`Error::replay`].
fn replay_os(error: &OsError) -> OsError {
    let cause = std::error::Error::source(error)
        .and_then(|cause| cause.downcast_ref::<io::Error>())
        .map_or_else(|| io::Error::from(error.kind()), replay_io);
    match error.new_path() {
        Some(new) => OsError::link(error.op(), error.path(), new, cause),
        None => OsError::new(error.op(), error.path(), cause),
    }
}

/// Gives a new [`io::Error`] with the same kind and text. See
/// [`Error::replay`].
fn replay_io(error: &io::Error) -> io::Error {
    if let Some(errno) = error.raw_os_error() {
        return io::Error::from_raw_os_error(errno);
    }
    let kind = error.kind();
    let Some(inner) = error.get_ref() else {
        // A kind alone, or a constant message of the standard library.
        let bare = io::Error::from(kind);
        return if bare.to_string() == error.to_string() {
            bare
        } else {
            io::Error::new(kind, error.to_string())
        };
    };
    if let Some(canceled) = inner.downcast_ref::<envelope_crypt::Canceled>() {
        io::Error::new(kind, *canceled)
    } else if let Some(payload) = inner.downcast_ref::<envelope_age::PayloadError>() {
        io::Error::new(kind, *payload)
    } else if let Some(os) = inner.downcast_ref::<OsError>() {
        io::Error::new(kind, replay_os(os))
    } else {
        io::Error::new(kind, inner.to_string())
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
            Error::File(error) => Some(error),
            Error::Random(error) => Some(error),
            Error::Crypt(error) => Some(error),
            Error::Io(error) => Some(error),
            Error::PinCorrupt(Some(cause)) => Some(cause.as_ref()),
            _ => None,
        }
    }
}

impl From<OsError> for Error {
    fn from(error: OsError) -> Error {
        Error::File(envelope_filetxn::Error::Os(error))
    }
}

impl From<envelope_crypt::Error> for Error {
    fn from(error: envelope_crypt::Error) -> Error {
        Error::Crypt(error)
    }
}

impl From<envelope_filetxn::Error> for Error {
    fn from(error: envelope_filetxn::Error) -> Error {
        Error::File(error)
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn test_error_texts_are_the_go_texts() {
        let cases = [
            (Error::IdentityExists, "identity file already exists"),
            (
                Error::NotSingleIdentity,
                "identity file must contain exactly one identity",
            ),
            (Error::InvalidIdentity, "identity file is invalid"),
            (Error::IdentityTooLarge, "identity file exceeds size limit"),
            (Error::LineTooLong, "bufio.Scanner: token too long"),
            (Error::NoScalar, "identity has no X25519 scalar"),
            (
                Error::MacSourceUnsupported,
                "manifest MAC source is not supported",
            ),
            (
                Error::NoPin,
                "no identity bundle in this run; create one with envelope bind",
            ),
            (
                Error::NoNativeRecipient,
                "native identity has no local recipient string",
            ),
            (
                Error::AmbiguousPin,
                "two bundles in one run record different MAC keys; pass one",
            ),
            (
                Error::NoLocalRecipient,
                "plugin identity has no local recipient string",
            ),
            (
                Error::NoPluginSupport,
                "plugin identity cannot decrypt: this build has no plugin support \
                 (use envelope-legacy)",
            ),
            (
                Error::IncompatibleRecipients,
                "incompatible recipients: can't mix post-quantum and classic recipients, or the \
                 file would be vulnerable to quantum computers",
            ),
            (Error::NotX25519, "identity is not an X25519 identity"),
            (
                Error::NoTerminal,
                "this identity needs a terminal to prompt on",
            ),
            (
                Error::BadRecipient(BadRecipient::Malformed(b"identity.txt".to_vec())),
                r#"not an age recipient: "identity.txt""#,
            ),
            (
                Error::BadRecipient(BadRecipient::IdentityLine),
                "not an age recipient: the value is an identity line, which is secret",
            ),
        ];
        for (error, want) in cases {
            assert_eq!(error.to_string(), want, "{error:?}");
            assert!(std::error::Error::source(&error).is_none());
        }
    }

    // Go `%q`: the text quotes the bytes of the string with the escapes of
    // `strconv.Quote`.
    #[test]
    fn test_bad_recipient_quotes_the_bytes_as_go_does() {
        let error = Error::BadRecipient(BadRecipient::Malformed(b"a\"b\xff\t".to_vec()));
        assert_eq!(error.render(), br#"not an age recipient: "a\"b\xff\t""#);
        assert_eq!(
            Error::BadRecipient(BadRecipient::Malformed(Vec::new())).to_string(),
            r#"not an age recipient: """#
        );
    }

    #[test]
    fn test_joined_error_prints_one_line_for_each_member() {
        let joined = Error::Joined(vec![
            Error::Crypt(envelope_crypt::Error::MalformedAge),
            Error::Joined(vec![Error::Crypt(envelope_crypt::Error::WrongIdentity)]),
            Error::Io(io::Error::other("disk")),
        ]);
        assert_eq!(
            joined.to_string(),
            "malformed age file\nno identity matched the file\ndisk"
        );
        assert_eq!(Error::Joined(Vec::new()).to_string(), "");
        assert_eq!(
            Error::Joined(vec![Error::NoScalar]).to_string(),
            "identity has no X25519 scalar"
        );
    }

    #[test]
    fn test_any_finds_a_member_at_each_depth() {
        use envelope_crypt::Error as Crypt;
        let joined = Error::Joined(vec![
            Error::Crypt(Crypt::MalformedAge),
            Error::Joined(vec![Error::Crypt(Crypt::WrongIdentity)]),
        ]);
        let wrong = |e: &Crypt| matches!(e, Crypt::WrongIdentity);
        let malformed = |e: &Crypt| matches!(e, Crypt::MalformedAge);
        let canceled = |e: &Crypt| matches!(e, Crypt::Canceled);
        assert!(joined.any_crypt(&wrong));
        assert!(joined.any_crypt(&malformed));
        assert!(!joined.any_crypt(&canceled));
        assert!(Error::Crypt(Crypt::WrongIdentity).any_crypt(&wrong));
        assert!(!Error::NoScalar.any_crypt(&wrong));
        assert!(joined.any(&|e| matches!(e, Error::Joined(_))));
    }

    #[test]
    fn test_crypt_and_io_errors_keep_their_text_and_source() {
        let error = Error::from(envelope_crypt::Error::BlobTooLarge);
        assert_eq!(error.to_string(), "age blob exceeds size limit");
        assert!(std::error::Error::source(&error).is_some());
        let error = Error::Io(io::Error::other("disk"));
        assert_eq!(error.to_string(), "disk");
        assert!(std::error::Error::source(&error).is_some());
    }

    // Go pinMACKey gives its kept error value to each later call. The
    // replay of each variant has the same Debug text, the same Go text and
    // the same members at each depth. An inner error of the types that the
    // workspace finds again keeps its type.
    #[test]
    fn test_replay_gives_the_same_error_at_each_depth() {
        use envelope_age::PayloadError;
        use envelope_crypt::{Canceled, Error as Crypt};
        use envelope_filetxn::{Error as Txn, RemoveFailure};
        let os = |errno| io::Error::from_raw_os_error(errno);
        let path_error = || OsError::new("open", PathBuf::from("a\u{0}b"), os(2));
        let ios = || {
            vec![
                os(13),
                io::Error::from(io::ErrorKind::NotFound),
                io::Error::other("disk"),
                Canceled.into_io(),
                io::Error::new(io::ErrorKind::InvalidData, PayloadError::Chunk),
                io::Error::other(path_error()),
                io::Error::other(Box::<dyn std::error::Error + Send + Sync>::from("boxed")),
            ]
        };
        let mut errors = vec![
            Error::IdentityExists,
            Error::NotSingleIdentity,
            Error::NotX25519,
            Error::InvalidIdentity,
            Error::IdentityTooLarge,
            Error::File(Txn::Os(path_error())),
            Error::File(Txn::Os(OsError::link("rename", "a", "b", os(18)))),
            Error::File(Txn::NotOwned),
            Error::File(Txn::Canceled),
            Error::File(Txn::Remove(vec![RemoveFailure {
                path: PathBuf::from("x.partial"),
                error: Txn::Os(OsError::new("remove", "x.partial", os(1))),
            }])),
            Error::Random(KeyError::Random(getrandom::Error::UNSUPPORTED)),
            Error::LineTooLong,
            Error::NoScalar,
            Error::MacSourceUnsupported,
            Error::NoPin,
            Error::AmbiguousPin,
            Error::NoNativeRecipient,
            Error::NoLocalRecipient,
            Error::NoPluginSupport,
            Error::PluginNotInstalled {
                name: "envtest".to_owned(),
            },
            Error::PluginProtocol {
                name: "envtest".to_owned(),
            },
            Error::PluginFailed {
                name: "envtest".to_owned(),
                source: Some(PathBuf::from("stub.txt")),
                line: "envtest plugin: no card".to_owned(),
            },
            Error::PluginFailed {
                name: "envtest".to_owned(),
                source: None,
                line: "envtest plugin: no card".to_owned(),
            },
            Error::PluginNoMatch {
                name: "envtest".to_owned(),
            },
            Error::NoTerminal,
            Error::InsertRounds {
                name: "envtest".to_owned(),
            },
            Error::BadRecipient(BadRecipient::Malformed(b"x".to_vec())),
            Error::BadRecipient(BadRecipient::IdentityLine),
            Error::IncompatibleRecipients,
            Error::BundleVersion,
            Error::BundleField,
            Error::BundleTooLarge,
            Error::BundleNoRecipient { listing: true },
            Error::BundleNoRecipient { listing: false },
            Error::PinCorrupt(None),
            Error::PinCorrupt(Some(Box::new(Error::Crypt(Crypt::MalformedAge)))),
            Error::Crypt(Crypt::Encrypt(envelope_age::EncryptError::NoRecipients)),
            Error::Crypt(Crypt::WrongIdentity),
            Error::Crypt(Crypt::MalformedAge),
            Error::Crypt(Crypt::BlobTooLarge),
            Error::Crypt(Crypt::Canceled),
            Error::Joined(vec![
                Error::Crypt(Crypt::WrongIdentity),
                Error::Joined(vec![Error::NoTerminal]),
            ]),
            Error::Joined(Vec::new()),
        ];
        errors.extend(ios().into_iter().map(Error::Io));
        errors.extend(ios().into_iter().map(|e| Error::Crypt(Crypt::Io(e))));
        errors.extend(ios().into_iter().map(|e| Error::Crypt(Crypt::Close(e))));
        for error in &errors {
            let replay = error.replay();
            assert_eq!(replay.render(), error.render(), "{error:?}");
            assert_eq!(format!("{replay:?}"), format!("{error:?}"));
            assert_eq!(
                std::error::Error::source(&replay).map(ToString::to_string),
                std::error::Error::source(error).map(ToString::to_string),
                "{error:?}"
            );
            for crypt in [Crypt::WrongIdentity, Crypt::Canceled, Crypt::MalformedAge] {
                let same = |e: &Crypt| std::mem::discriminant(e) == std::mem::discriminant(&crypt);
                assert_eq!(replay.any_crypt(&same), error.any_crypt(&same), "{error:?}");
            }
        }
        // The inner error keeps its type, so a later check finds it.
        let replay_of = |error: io::Error| match Error::Io(error).replay() {
            Error::Io(error) => error,
            other => panic!("not an I/O error: {other:?}"),
        };
        assert!(Canceled::is(&replay_of(Canceled.into_io())));
        let payload = io::Error::new(io::ErrorKind::InvalidData, PayloadError::Chunk);
        assert_eq!(
            PayloadError::of(&replay_of(payload)),
            Some(PayloadError::Chunk)
        );
        let inner = replay_of(io::Error::other(path_error()));
        assert!(inner.get_ref().is_some_and(|e| e.is::<OsError>()));
        assert_eq!(replay_of(os(2)).raw_os_error(), Some(2));
        // A constant message of the standard library keeps its kind and its
        // text. Only the standard library can make such an error, so the
        // Debug text is that of a message.
        let constant = io::Read::read_exact(&mut &b""[..], &mut [0]).expect_err("an early end");
        let text = constant.to_string();
        let replay = replay_of(constant);
        assert_eq!(replay.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(replay.to_string(), text);
    }

    // Go errInsertRounds: the text names the plugin binary and the cap. It
    // names no device, as in Go.
    #[test]
    fn test_insert_rounds_names_the_plugin_binary_only() {
        let error = Error::InsertRounds {
            name: "envtest".to_owned(),
        };
        let text = error.to_string();
        assert_eq!(
            text,
            "gave up waiting for age-plugin-envtest after 3 attempts"
        );
        let device = ["yubi", "key"].concat();
        for word in [device.as_str(), "serial", "device"] {
            assert!(!text.to_lowercase().contains(word), "{text}");
        }
        assert!(std::error::Error::source(&error).is_none());
    }

    #[test]
    fn test_error_is_send_and_sync() {
        // envelope_manifest::Error::Other holds the error of a key source.
        fn send_sync<T: Send + Sync + 'static>() {}
        send_sync::<Error>();
    }

    #[test]
    fn test_file_error_keeps_the_go_text_and_the_bytes() {
        let path = PathBuf::from(OsStr::from_bytes(b"id\xff.txt"));
        let error = Error::from(OsError::new("open", path, io::Error::from_raw_os_error(2)));
        assert_eq!(
            error.render(),
            b"open id\xff.txt: no such file or directory"
        );
        assert_eq!(
            error.to_string(),
            "open id\u{fffd}.txt: no such file or directory"
        );
        assert!(std::error::Error::source(&error).is_some());
        let txn = Error::from(envelope_filetxn::Error::NotOwned);
        assert_eq!(
            txn.to_string(),
            "commit source was not created by this transaction"
        );
    }
}
