//! The errors of the key strings, of key generation and of decryption.
//!
//! No error holds a part of the input: not a key string, not a header line
//! and not a byte of the payload (I-17). The Go texts quote the input. These
//! texts omit the quotes.

use core::fmt;
use std::io;

/// An error from a parser or a generator of keys.
///
/// The text is the Go text of `filippo.io/age` v1.3.1 with no part of the
/// input. The Go text quotes a recipient string, the type of a refused
/// string, and a refused character. An identity string is a secret, so this
/// text omits each of them (I-17).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    /// The string is not an X25519 or a hybrid recipient.
    MalformedRecipient(Malformed),
    /// The string is not an X25519 or a hybrid identity.
    MalformedSecretKey(Malformed),
    /// The random source of the system failed.
    Random(getrandom::Error),
}

/// The reason that a parser refused a key string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Malformed {
    /// The string has lowercase and uppercase letters.
    MixedCase,
    /// The string has no separator `1`, the separator is the first
    /// character, or fewer than 6 characters follow it.
    Separator,
    /// The human-readable part has a character outside the range 33 to 126.
    HrpCharacter,
    /// The data part has a character that is not in the bech32 charset.
    DataCharacter,
    /// The bech32 checksum is not correct.
    Checksum,
    /// The data part has more than 4 padding bits.
    ExcessPadding,
    /// A padding bit of the data part is not zero.
    NonZeroPadding,
    /// The human-readable part is not the one of the key type.
    Type,
    /// The X25519 key does not have 32 bytes.
    KeyLength,
    /// The hybrid key is not valid. A recipient does not have 1216 bytes, or
    /// its ML-KEM key is not valid. An identity does not have 32 bytes.
    HybridKey,
}

impl Malformed {
    /// Gives the Go text of a bech32 reason. A type or a length reason has a
    /// text for each key kind, so this function gives `None` for them.
    fn bech32_text(self) -> Option<&'static str> {
        Some(match self {
            Malformed::MixedCase => "mixed case",
            Malformed::Separator => "separator '1' at invalid position",
            Malformed::HrpCharacter => "invalid character human-readable part",
            Malformed::DataCharacter => "invalid character data part",
            Malformed::Checksum => "invalid checksum",
            Malformed::ExcessPadding => "illegal zero padding",
            Malformed::NonZeroPadding => "non-zero padding",
            Malformed::Type | Malformed::KeyLength | Malformed::HybridKey => return None,
        })
    }
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            KeyError::MalformedRecipient(reason) => {
                let text = reason.bech32_text().unwrap_or(match reason {
                    Malformed::Type => "invalid type",
                    Malformed::HybridKey => "invalid MLKEM768-X25519 public key",
                    _ => "invalid X25519 public key",
                });
                write!(f, "malformed recipient: {text}")
            }
            KeyError::MalformedSecretKey(reason) => {
                let text = reason.bech32_text().unwrap_or(match reason {
                    Malformed::Type => "unknown type",
                    Malformed::HybridKey => "invalid MLKEM768-X25519 secret key",
                    _ => "invalid X25519 secret key",
                });
                write!(f, "malformed secret key: {text}")
            }
            KeyError::Random(error) => write!(f, "internal error: {error}"),
        }
    }
}

impl std::error::Error for KeyError {}

/// An error of [`decrypt`](crate::decrypt).
///
/// The errors make three groups. `envelope-crypt` maps each group to a Go
/// sentinel error:
///
/// - [`DecryptError::NoMatch`]: the identity matches no stanza.
/// - A header failure: each other variant. The header is not valid, the
///   identity found a stanza for it that is not valid, or the header MAC is
///   not correct.
/// - A payload failure: an [`io::Error`] from the
///   [`StreamReader`](crate::StreamReader), not this type.
#[derive(Debug)]
pub enum DecryptError {
    /// The identity matches no stanza of the header.
    NoMatch,
    /// The header is not a valid age v1 header.
    Header(HeaderError),
    /// The identity found a stanza of its type that is not valid.
    InvalidStanza(InvalidStanza),
    /// The header MAC is not correct for the file key.
    Mac,
    /// The source gave an I/O error before the payload started.
    Read(io::Error),
}

impl DecryptError {
    /// Tells if the error is [`DecryptError::NoMatch`]. The caller then tries
    /// the next identity (AD-3).
    pub fn is_no_match(&self) -> bool {
        matches!(self, DecryptError::NoMatch)
    }
}

impl fmt::Display for DecryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecryptError::NoMatch => write!(
                f,
                "identity did not match any of the recipients: {}",
                UnwrapError::NoMatch
            ),
            DecryptError::Header(reason) => reason.fmt(f),
            DecryptError::InvalidStanza(reason) => reason.fmt(f),
            DecryptError::Mac => f.write_str("bad header MAC"),
            DecryptError::Read(error) => write!(f, "failed to read header: {error}"),
        }
    }
}

impl std::error::Error for DecryptError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            DecryptError::Read(error) => Some(error),
            _ => None,
        }
    }
}

impl From<HeaderError> for DecryptError {
    fn from(reason: HeaderError) -> DecryptError {
        DecryptError::Header(reason)
    }
}

/// The reason that the parser refused a header.
///
/// The text is the Go text of `filippo.io/age` v1.3.1 with no quoted line.
/// Go gives a different text for each place where the header stops. This
/// type has one reason for each of them, [`HeaderError::Truncated`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    /// The source ends before the first line feed.
    Empty,
    /// The first line is not the version line `age-encryption.org/v1`.
    Intro,
    /// The source ends inside the header.
    Truncated,
    /// A stanza line does not start with `->`.
    StanzaOpening,
    /// A stanza line has no type, an empty argument, or a byte outside the
    /// range 33 to 126.
    Stanza,
    /// A body line is not canonical base64 with no padding.
    BodyLine,
    /// The body has no short last line before the next stanza or the MAC.
    NoShortLine,
    /// A body line has more than 64 columns.
    LongLine,
    /// The MAC line is not `---`, one space and the base64 of 32 bytes.
    ClosingLine,
    /// The header has no stanza.
    NoStanza,
    /// The header has an scrypt stanza. Envelope has no passphrase.
    Scrypt,
    /// The source ends before the 16 bytes of the payload nonce.
    Nonce,
}

impl fmt::Display for HeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            HeaderError::Empty => "failed to read header: parsing age header: file is empty",
            HeaderError::Intro => "failed to read header: parsing age header: unexpected intro",
            HeaderError::Truncated => "failed to read header: unexpected EOF",
            HeaderError::StanzaOpening => {
                "failed to read header: failed to parse header: malformed stanza opening line"
            }
            HeaderError::Stanza => {
                "failed to read header: failed to parse header: malformed stanza"
            }
            HeaderError::BodyLine => {
                "failed to read header: failed to parse header: parsing age header: \
                 malformed body line"
            }
            HeaderError::NoShortLine => {
                "failed to read header: failed to parse header: malformed body line: \
                 stanza ended without a short line"
            }
            HeaderError::LongLine => {
                "failed to read header: failed to parse header: parsing age header: \
                 malformed body line: too long"
            }
            HeaderError::ClosingLine => {
                "failed to read header: parsing age header: malformed closing line"
            }
            HeaderError::NoStanza => "failed to read header: parsing age header: no stanza",
            HeaderError::Scrypt => "failed to read header: scrypt stanzas are not supported",
            HeaderError::Nonce => "failed to read nonce: unexpected EOF",
        };
        f.write_str(text)
    }
}

impl std::error::Error for HeaderError {}

/// An error of [`Identity::unwrap`](crate::Identity::unwrap).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnwrapError {
    /// The identity matches no stanza. The caller can try the next identity.
    NoMatch,
    /// A stanza of the type of the identity is not valid. The caller stops.
    Invalid(InvalidStanza),
}

impl fmt::Display for UnwrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UnwrapError::NoMatch => f.write_str("incorrect identity for recipient block"),
            UnwrapError::Invalid(reason) => reason.fmt(f),
        }
    }
}

impl std::error::Error for UnwrapError {}

/// The reason that an identity refused a stanza of its type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidStanza {
    /// An X25519 stanza does not have exactly one argument.
    ArgumentCount,
    /// The share of an X25519 stanza is not canonical base64.
    ShareEncoding,
    /// The share of an X25519 stanza does not have 32 bytes.
    ShareLength,
    /// The share of an X25519 stanza gives the all-zero shared secret.
    LowOrderShare,
    /// The body of an X25519 stanza does not have 32 bytes.
    BodyLength,
    /// An `mlkem768x25519` stanza does not have exactly one argument.
    HybridArgumentCount,
    /// The `enc` of an `mlkem768x25519` stanza is not canonical base64.
    EncEncoding,
    /// The body of an `mlkem768x25519` stanza does not have 32 bytes.
    HybridBodyLength,
    /// The `enc` of an `mlkem768x25519` stanza does not have 1120 bytes.
    EncLength,
    /// The X25519 share in the `enc` of an `mlkem768x25519` stanza gives the
    /// all-zero shared secret.
    HybridLowOrderShare,
}

impl fmt::Display for InvalidStanza {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            InvalidStanza::ArgumentCount | InvalidStanza::ShareLength => {
                "invalid X25519 recipient block"
            }
            InvalidStanza::ShareEncoding => "failed to parse X25519 recipient",
            InvalidStanza::LowOrderShare => {
                "invalid X25519 recipient: crypto/ecdh: bad X25519 remote ECDH input: \
                 low order point"
            }
            InvalidStanza::BodyLength => "invalid X25519 recipient block: incorrect file key size",
            InvalidStanza::HybridArgumentCount => "invalid mlkem768x25519 recipient block",
            InvalidStanza::EncEncoding => "failed to parse mlkem768x25519 recipient",
            // Go gives errIncorrectCiphertextSize with no prefix.
            InvalidStanza::HybridBodyLength => "encrypted value has unexpected length",
            InvalidStanza::EncLength => {
                "invalid mlkem768x25519 recipient: invalid encapsulated key size"
            }
            InvalidStanza::HybridLowOrderShare => {
                "invalid mlkem768x25519 recipient: crypto/ecdh: bad X25519 remote ECDH input: \
                 low order point"
            }
        };
        f.write_str(text)
    }
}

impl std::error::Error for InvalidStanza {}

/// An error of [`seal_header`](crate::seal_header) or of
/// [`Recipient::wrap`](crate::Recipient::wrap).
///
/// The text is the Go text of `filippo.io/age` v1.3.1. The texts hold no
/// key byte. A label is not a secret, so the text of
/// [`EncryptError::IncompatibleLabels`] quotes the labels, as Go does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncryptError {
    /// The list of recipients is empty.
    NoRecipients,
    /// The recipient at `index` of the list did not wrap the file key.
    Wrap {
        /// The position of the recipient in the list, from 0.
        index: usize,
        /// The error of the recipient.
        reason: Box<EncryptError>,
    },
    /// The sorted label set of a recipient is not equal to the label set of
    /// the first recipient.
    IncompatibleLabels {
        /// The sorted labels of the first recipient.
        first: Vec<String>,
        /// The sorted labels of the recipient that is different.
        other: Vec<String>,
    },
    /// The recipients gave no stanza in total, so the header cannot be
    /// read. Go has no such check.
    NoStanza,
    /// A recipient gave a stanza with a type or an argument that is empty or
    /// has a byte outside the range 33 to 126. The reader refuses such a
    /// header. Go has no such check.
    MalformedStanza,
    /// The X25519 recipient is a low-order point, so the shared secret is
    /// all zero.
    LowOrderPoint,
    /// The X25519 key of the hybrid recipient is a low-order point, so the
    /// X25519 secret of the KEM is all zero.
    HybridLowOrderPoint,
    /// The random source of the system failed.
    Random(getrandom::Error),
}

/// The label of a post-quantum recipient.
pub(crate) const POSTQUANTUM_LABEL: &str = "postquantum";

impl fmt::Display for EncryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EncryptError::NoRecipients => f.write_str("no recipients specified"),
            EncryptError::Wrap { index, reason } => {
                write!(f, "failed to wrap key for recipient #{index}: {reason}")
            }
            EncryptError::IncompatibleLabels { first, other } => {
                let pq = |labels: &[String]| labels.iter().any(|l| l == POSTQUANTUM_LABEL);
                if pq(first) != pq(other) {
                    return f.write_str(
                        "incompatible recipients: can't mix post-quantum and classic \
                         recipients, or the file would be vulnerable to quantum computers",
                    );
                }
                f.write_str("incompatible recipients: ")?;
                write_go_quoted_list(f, first)?;
                f.write_str(" and ")?;
                write_go_quoted_list(f, other)?;
                f.write_str(" can't be mixed")
            }
            EncryptError::NoStanza => {
                f.write_str("no stanza: the recipients gave no stanza for the header")
            }
            EncryptError::MalformedStanza => f.write_str(
                "malformed stanza: a type or an argument is empty or has a byte outside 33 to 126",
            ),
            // Go 1.26 with golang.org/x/crypto v0.45.0: curve25519.X25519
            // goes through crypto/ecdh.
            EncryptError::LowOrderPoint => {
                f.write_str("crypto/ecdh: bad X25519 remote ECDH input: low order point")
            }
            EncryptError::HybridLowOrderPoint => f.write_str(
                "failed to set up HPKE sender: crypto/ecdh: bad X25519 remote ECDH input: \
                 low order point",
            ),
            EncryptError::Random(error) => write!(f, "internal error: {error}"),
        }
    }
}

impl std::error::Error for EncryptError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            EncryptError::Wrap { reason, .. } => Some(reason.as_ref()),
            _ => None,
        }
    }
}

/// Writes a list of strings as the Go verb `%q` writes a `[]string`: the
/// quoted strings between brackets, with one space between them.
///
/// Each ASCII byte gets the escape of `strconv.Quote`. A character that is
/// not ASCII is written as it is. Go escapes a character that is not
/// printable, but no label of this crate has one.
fn write_go_quoted_list(f: &mut fmt::Formatter<'_>, items: &[String]) -> fmt::Result {
    f.write_str("[")?;
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            f.write_str(" ")?;
        }
        f.write_str("\"")?;
        for c in item.chars() {
            match c {
                '"' => f.write_str("\\\"")?,
                '\\' => f.write_str("\\\\")?,
                '\x07' => f.write_str("\\a")?,
                '\x08' => f.write_str("\\b")?,
                '\x0c' => f.write_str("\\f")?,
                '\n' => f.write_str("\\n")?,
                '\r' => f.write_str("\\r")?,
                '\t' => f.write_str("\\t")?,
                '\x0b' => f.write_str("\\v")?,
                c if c.is_ascii_control() => write!(f, "\\x{:02x}", u32::from(c))?,
                c => write!(f, "{c}")?,
            }
        }
        f.write_str("\"")?;
    }
    f.write_str("]")
}

/// The reason that the [`StreamReader`](crate::StreamReader) refused the
/// payload. The reader gives it inside an [`io::Error`]. Use
/// [`PayloadError::of`] to get it back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadError {
    /// The payload ends with no last chunk. The kind of the [`io::Error`] is
    /// [`io::ErrorKind::UnexpectedEof`].
    Truncated,
    /// The last chunk is empty, and it is not the first chunk.
    EmptyLastChunk,
    /// The tag of a chunk is not correct.
    Chunk,
    /// Bytes follow the last chunk.
    TrailingData,
    /// The chunk counter has no more values.
    Counter,
}

impl PayloadError {
    /// Gives the reason in an error of the [`StreamReader`](crate::StreamReader),
    /// or `None` for an I/O error of the source.
    pub fn of(error: &io::Error) -> Option<PayloadError> {
        error.get_ref()?.downcast_ref::<PayloadError>().copied()
    }

    /// Gives the reason as an [`io::Error`].
    pub(crate) fn into_io(self) -> io::Error {
        let kind = match self {
            PayloadError::Truncated => io::ErrorKind::UnexpectedEof,
            _ => io::ErrorKind::InvalidData,
        };
        io::Error::new(kind, self)
    }
}

impl fmt::Display for PayloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            PayloadError::Truncated => "unexpected EOF",
            PayloadError::EmptyLastChunk => {
                "last chunk is empty, try age v1.0.0, and please consider reporting this"
            }
            PayloadError::Chunk => {
                "failed to decrypt and authenticate payload chunk, \
                 file may be corrupted or tampered with"
            }
            PayloadError::TrailingData => "trailing data after end of encrypted file",
            PayloadError::Counter => "chunk counter wrapped around",
        };
        f.write_str(text)
    }
}

impl std::error::Error for PayloadError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_error_display_gives_go_text() {
        let cases = [
            (
                KeyError::MalformedRecipient(Malformed::MixedCase),
                "malformed recipient: mixed case",
            ),
            (
                KeyError::MalformedRecipient(Malformed::Separator),
                "malformed recipient: separator '1' at invalid position",
            ),
            (
                KeyError::MalformedRecipient(Malformed::HrpCharacter),
                "malformed recipient: invalid character human-readable part",
            ),
            (
                KeyError::MalformedRecipient(Malformed::DataCharacter),
                "malformed recipient: invalid character data part",
            ),
            (
                KeyError::MalformedRecipient(Malformed::Checksum),
                "malformed recipient: invalid checksum",
            ),
            (
                KeyError::MalformedRecipient(Malformed::ExcessPadding),
                "malformed recipient: illegal zero padding",
            ),
            (
                KeyError::MalformedRecipient(Malformed::NonZeroPadding),
                "malformed recipient: non-zero padding",
            ),
            (
                KeyError::MalformedRecipient(Malformed::Type),
                "malformed recipient: invalid type",
            ),
            (
                KeyError::MalformedRecipient(Malformed::KeyLength),
                "malformed recipient: invalid X25519 public key",
            ),
            (
                KeyError::MalformedSecretKey(Malformed::Checksum),
                "malformed secret key: invalid checksum",
            ),
            (
                KeyError::MalformedSecretKey(Malformed::Type),
                "malformed secret key: unknown type",
            ),
            (
                KeyError::MalformedSecretKey(Malformed::KeyLength),
                "malformed secret key: invalid X25519 secret key",
            ),
            (
                KeyError::MalformedRecipient(Malformed::HybridKey),
                "malformed recipient: invalid MLKEM768-X25519 public key",
            ),
            (
                KeyError::MalformedSecretKey(Malformed::HybridKey),
                "malformed secret key: invalid MLKEM768-X25519 secret key",
            ),
        ];
        for (error, want) in cases {
            assert_eq!(error.to_string(), want, "{error:?}");
        }
    }

    #[test]
    fn test_decrypt_error_display_gives_go_text() {
        let cases = [
            (
                DecryptError::NoMatch,
                "identity did not match any of the recipients: \
                 incorrect identity for recipient block",
            ),
            (DecryptError::Mac, "bad header MAC"),
            (
                DecryptError::Header(HeaderError::Intro),
                "failed to read header: parsing age header: unexpected intro",
            ),
            (
                DecryptError::InvalidStanza(InvalidStanza::BodyLength),
                "invalid X25519 recipient block: incorrect file key size",
            ),
            (
                DecryptError::Read(io::Error::other("disk")),
                "failed to read header: disk",
            ),
        ];
        for (error, want) in cases {
            assert_eq!(error.to_string(), want, "{error:?}");
        }
    }

    #[test]
    fn test_decrypt_error_is_no_match_only_for_no_match() {
        assert!(DecryptError::NoMatch.is_no_match());
        assert!(!DecryptError::Mac.is_no_match());
        assert!(!DecryptError::InvalidStanza(InvalidStanza::ArgumentCount).is_no_match());
    }

    #[test]
    fn test_decrypt_error_source_is_the_read_error() {
        use std::error::Error as _;
        let error = DecryptError::Read(io::Error::other("disk"));
        assert_eq!(
            error.source().map(ToString::to_string).as_deref(),
            Some("disk")
        );
        assert!(DecryptError::Mac.source().is_none());
    }

    #[test]
    fn test_unwrap_error_display_gives_go_text() {
        assert_eq!(
            UnwrapError::NoMatch.to_string(),
            "incorrect identity for recipient block"
        );
        assert_eq!(
            UnwrapError::Invalid(InvalidStanza::LowOrderShare).to_string(),
            "invalid X25519 recipient: crypto/ecdh: bad X25519 remote ECDH input: low order point"
        );
    }

    #[test]
    fn test_invalid_stanza_display_gives_go_text() {
        let cases = [
            (
                InvalidStanza::HybridArgumentCount,
                "invalid mlkem768x25519 recipient block",
            ),
            (
                InvalidStanza::EncEncoding,
                "failed to parse mlkem768x25519 recipient",
            ),
            (
                InvalidStanza::HybridBodyLength,
                "encrypted value has unexpected length",
            ),
            (
                InvalidStanza::EncLength,
                "invalid mlkem768x25519 recipient: invalid encapsulated key size",
            ),
            (
                InvalidStanza::HybridLowOrderShare,
                "invalid mlkem768x25519 recipient: crypto/ecdh: bad X25519 remote ECDH input: \
                 low order point",
            ),
        ];
        for (reason, want) in cases {
            assert_eq!(reason.to_string(), want, "{reason:?}");
        }
    }

    #[test]
    fn test_payload_error_round_trips_through_io_error() {
        for reason in [
            PayloadError::Truncated,
            PayloadError::EmptyLastChunk,
            PayloadError::Chunk,
            PayloadError::TrailingData,
            PayloadError::Counter,
        ] {
            let error = reason.into_io();
            assert_eq!(PayloadError::of(&error), Some(reason));
            assert_eq!(error.to_string(), reason.to_string());
            let want = if reason == PayloadError::Truncated {
                io::ErrorKind::UnexpectedEof
            } else {
                io::ErrorKind::InvalidData
            };
            assert_eq!(error.kind(), want, "{reason:?}");
        }
        assert_eq!(PayloadError::of(&io::Error::other("disk")), None);
        assert_eq!(PayloadError::of(&io::ErrorKind::Other.into()), None);
    }

    #[test]
    fn test_encrypt_error_display_gives_go_text() {
        let labels = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let cases = [
            (EncryptError::NoRecipients, "no recipients specified".to_owned()),
            (
                EncryptError::LowOrderPoint,
                "crypto/ecdh: bad X25519 remote ECDH input: low order point".to_owned(),
            ),
            (
                EncryptError::Wrap {
                    index: 2,
                    reason: Box::new(EncryptError::LowOrderPoint),
                },
                "failed to wrap key for recipient #2: crypto/ecdh: bad X25519 remote ECDH input: low order point".to_owned(),
            ),
            (
                EncryptError::IncompatibleLabels {
                    first: labels(&["postquantum"]),
                    other: Vec::new(),
                },
                "incompatible recipients: can't mix post-quantum and classic recipients, \
                 or the file would be vulnerable to quantum computers"
                    .to_owned(),
            ),
            (
                EncryptError::IncompatibleLabels {
                    first: Vec::new(),
                    other: labels(&["foo", "postquantum"]),
                },
                "incompatible recipients: can't mix post-quantum and classic recipients, \
                 or the file would be vulnerable to quantum computers"
                    .to_owned(),
            ),
            (
                EncryptError::IncompatibleLabels {
                    first: labels(&["foo", "postquantum"]),
                    other: labels(&["postquantum"]),
                },
                r#"incompatible recipients: ["foo" "postquantum"] and ["postquantum"] can't be mixed"#
                    .to_owned(),
            ),
            (
                EncryptError::IncompatibleLabels {
                    first: Vec::new(),
                    other: labels(&["a\"b\\c\n\t\u{7f}\u{1}é"]),
                },
                r#"incompatible recipients: [] and ["a\"b\\c\n\t\x7f\x01é"] can't be mixed"#
                    .to_owned(),
            ),
            (
                EncryptError::HybridLowOrderPoint,
                "failed to set up HPKE sender: crypto/ecdh: bad X25519 remote ECDH input: \
                 low order point"
                    .to_owned(),
            ),
            (
                EncryptError::Random(getrandom::Error::UNSUPPORTED),
                format!("internal error: {}", getrandom::Error::UNSUPPORTED),
            ),
        ];
        for (error, want) in cases {
            assert_eq!(error.to_string(), want, "{error:?}");
        }
    }

    #[test]
    fn test_encrypt_error_source_is_the_wrap_reason() {
        use std::error::Error as _;
        let error = EncryptError::Wrap {
            index: 0,
            reason: Box::new(EncryptError::LowOrderPoint),
        };
        assert_eq!(
            error.source().map(ToString::to_string).as_deref(),
            Some("crypto/ecdh: bad X25519 remote ECDH input: low order point")
        );
        assert!(EncryptError::NoRecipients.source().is_none());
    }

    #[test]
    fn test_key_error_random_gives_go_text() {
        let error = KeyError::Random(getrandom::Error::UNSUPPORTED);
        assert_eq!(
            error.to_string(),
            format!("internal error: {}", getrandom::Error::UNSUPPORTED)
        );
    }
}
