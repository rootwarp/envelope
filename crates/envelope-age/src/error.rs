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
    /// The string is not an X25519 recipient.
    MalformedRecipient(Malformed),
    /// The string is not an X25519 identity.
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
    /// The key does not have 32 bytes.
    KeyLength,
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
            Malformed::Type | Malformed::KeyLength => return None,
        })
    }
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            KeyError::MalformedRecipient(reason) => {
                let text = reason.bech32_text().unwrap_or(match reason {
                    Malformed::Type => "invalid type",
                    _ => "invalid X25519 public key",
                });
                write!(f, "malformed recipient: {text}")
            }
            KeyError::MalformedSecretKey(reason) => {
                let text = reason.bech32_text().unwrap_or(match reason {
                    Malformed::Type => "unknown type",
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
}

impl fmt::Display for InvalidStanza {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            InvalidStanza::ArgumentCount | InvalidStanza::ShareLength => {
                "invalid X25519 recipient block"
            }
            InvalidStanza::ShareEncoding => "failed to parse X25519 recipient",
            InvalidStanza::LowOrderShare => {
                "invalid X25519 recipient: bad input point: low order point"
            }
            InvalidStanza::BodyLength => "invalid X25519 recipient block: incorrect file key size",
        };
        f.write_str(text)
    }
}

impl std::error::Error for InvalidStanza {}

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
            "invalid X25519 recipient: bad input point: low order point"
        );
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
    fn test_key_error_random_gives_go_text() {
        let error = KeyError::Random(getrandom::Error::UNSUPPORTED);
        assert_eq!(
            error.to_string(),
            format!("internal error: {}", getrandom::Error::UNSUPPORTED)
        );
    }
}
