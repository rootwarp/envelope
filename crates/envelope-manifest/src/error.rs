//! The error of the crate. Each text is the Go text.

use std::error::Error as StdError;
use std::fmt;

/// An error of [`seal`](crate::seal) or [`open`](crate::open).
///
/// The first six variants are the sentinel errors of the Go package. The
/// syntax and base64 variants are the errors of `encoding/json` and
/// `encoding/base64` that the Go function `Open` gives unchanged.
pub enum Error {
    /// The version is not a version that this build opens. Go
    /// `ErrUnsupportedVersion`.
    UnsupportedVersion,
    /// The fields do not have the shape of a manifest, or a JSON value has
    /// the wrong type or is out of range. Go `ErrMalformed`.
    Malformed,
    /// The MAC source is not a known source for the version. Go
    /// `ErrUnknownMACSource`.
    UnknownMacSource,
    /// The MAC key id of the manifest is not the id that the key source
    /// expects. Go `ErrMACKeyIDMismatch`.
    MacKeyIdMismatch,
    /// The MAC is not correct for the fields. Go `ErrMACMismatch`.
    MacMismatch,
    /// The MAC is correct, but the stripe length does not agree with the
    /// ciphertext length and `k`. Go `ErrInconsistent`.
    Inconsistent,
    /// The manifest body is not valid JSON. The text is the text of the Go
    /// `json.SyntaxError`.
    Syntax(SyntaxError),
    /// A byte field is not standard base64 with padding. The value is the
    /// offset of the bad byte in the string. The text is the text of the Go
    /// `base64.CorruptInputError`.
    Base64(usize),
    /// An error of an [`Opener`](crate::Opener), a [`Sealer`](crate::Sealer)
    /// or a [`MacKeySource`](crate::MacKeySource). The text is the text of
    /// that error, as the Go function gives it unchanged.
    Other(Box<dyn StdError + Send + Sync>),
}

impl Error {
    /// Makes an [`Error::Other`] from the error of a caller.
    pub fn other(error: impl Into<Box<dyn StdError + Send + Sync>>) -> Error {
        Error::Other(error.into())
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::UnsupportedVersion => f.write_str("UnsupportedVersion"),
            Error::Malformed => f.write_str("Malformed"),
            Error::UnknownMacSource => f.write_str("UnknownMacSource"),
            Error::MacKeyIdMismatch => f.write_str("MacKeyIdMismatch"),
            Error::MacMismatch => f.write_str("MacMismatch"),
            Error::Inconsistent => f.write_str("Inconsistent"),
            Error::Syntax(error) => f.debug_tuple("Syntax").field(error).finish(),
            Error::Base64(offset) => f.debug_tuple("Base64").field(offset).finish(),
            Error::Other(error) => f.debug_tuple("Other").field(error).finish(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::UnsupportedVersion => f.write_str("unsupported manifest version"),
            Error::Malformed => f.write_str("manifest failed shape validation"),
            Error::UnknownMacSource => f.write_str("unknown manifest MAC source"),
            Error::MacKeyIdMismatch => f.write_str("manifest MAC key id mismatch"),
            Error::MacMismatch => f.write_str("manifest MAC mismatch"),
            Error::Inconsistent => f.write_str("authentic manifest is internally inconsistent"),
            Error::Syntax(error) => error.fmt(f),
            Error::Base64(offset) => write!(f, "illegal base64 data at input byte {offset}"),
            Error::Other(error) => error.fmt(f),
        }
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Error::Syntax(error) => Some(error),
            Error::Other(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

/// A JSON syntax error, with the text of the Go `json.SyntaxError`.
///
/// The Go scanner names the first byte that cannot continue the JSON text,
/// and the state of the scanner at that byte. The manifest body is not a
/// secret, so the text can show the byte.
pub struct SyntaxError {
    reason: SyntaxReason,
}

/// The reason of a [`SyntaxError`].
enum SyntaxReason {
    /// The byte cannot continue the text. The context is the Go text of the
    /// scanner state, for example `in literal true (expecting 'r')`.
    InvalidCharacter { byte: u8, context: &'static str },
    /// The text stops before the end of the top-level value.
    UnexpectedEnd,
}

impl SyntaxError {
    /// Makes the error for a byte that cannot continue the text.
    pub(crate) fn invalid_character(byte: u8, context: &'static str) -> SyntaxError {
        SyntaxError {
            reason: SyntaxReason::InvalidCharacter { byte, context },
        }
    }

    /// Makes the error for a text that stops too early.
    pub(crate) fn unexpected_end() -> SyntaxError {
        SyntaxError {
            reason: SyntaxReason::UnexpectedEnd,
        }
    }
}

impl fmt::Debug for SyntaxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SyntaxError")
            .field(&self.to_string())
            .finish()
    }
}

impl fmt::Display for SyntaxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.reason {
            SyntaxReason::InvalidCharacter { byte, context } => {
                f.write_str("invalid character ")?;
                write_quoted_byte(f, byte)?;
                write!(f, " {context}")
            }
            SyntaxReason::UnexpectedEnd => f.write_str("unexpected end of JSON input"),
        }
    }
}

impl StdError for SyntaxError {}

/// Writes one byte as the Go function `quoteChar` of `encoding/json` does.
///
/// Go converts the byte to the rune with the same value and quotes it with
/// `strconv.Quote`. Thus a byte from 0x80 is a Latin-1 character: Go shows
/// a printable character as it is, and other characters as `\u00XX`.
fn write_quoted_byte(f: &mut fmt::Formatter<'_>, byte: u8) -> fmt::Result {
    f.write_str("'")?;
    match byte {
        b'\'' => f.write_str("\\'")?,
        b'\\' => f.write_str("\\\\")?,
        0x07 => f.write_str("\\a")?,
        0x08 => f.write_str("\\b")?,
        b'\t' => f.write_str("\\t")?,
        b'\n' => f.write_str("\\n")?,
        0x0b => f.write_str("\\v")?,
        0x0c => f.write_str("\\f")?,
        b'\r' => f.write_str("\\r")?,
        0x00..=0x1f | 0x7f => write!(f, "\\x{byte:02x}")?,
        0x20..=0x7e => write!(f, "{}", char::from(byte))?,
        // C1 controls, no-break space and soft hyphen are not printable
        // for strconv.IsPrint.
        0x80..=0xa0 | 0xad => write!(f, "\\u{byte:04x}")?,
        0xa1..=0xff => write!(f, "{}", char::from(byte))?,
    }
    f.write_str("'")
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Cause;

    impl fmt::Debug for Cause {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("Cause")
        }
    }

    impl fmt::Display for Cause {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("the cause")
        }
    }

    impl StdError for Cause {}

    #[test]
    fn test_error_debug_names_each_variant() {
        let cases: &[(Error, &str)] = &[
            (Error::UnsupportedVersion, "UnsupportedVersion"),
            (Error::Malformed, "Malformed"),
            (Error::UnknownMacSource, "UnknownMacSource"),
            (Error::MacKeyIdMismatch, "MacKeyIdMismatch"),
            (Error::MacMismatch, "MacMismatch"),
            (Error::Inconsistent, "Inconsistent"),
            (Error::Base64(3), "Base64(3)"),
            (
                Error::Syntax(SyntaxError::unexpected_end()),
                "Syntax(SyntaxError(\"unexpected end of JSON input\"))",
            ),
            (Error::other(Cause), "Other(Cause)"),
        ];
        for (error, want) in cases {
            assert_eq!(format!("{error:?}"), *want);
        }
    }

    #[test]
    fn test_error_source_gives_the_inner_error() {
        let error = Error::other(Cause);
        assert_eq!(error.to_string(), "the cause");
        let source = error.source().expect("source");
        assert!(source.downcast_ref::<Cause>().is_some());

        let error = Error::Syntax(SyntaxError::invalid_character(b'x', "after array element"));
        assert_eq!(
            error.source().map(ToString::to_string).as_deref(),
            Some("invalid character 'x' after array element")
        );
        assert!(Error::Malformed.source().is_none());
        assert!(Error::Base64(0).source().is_none());
    }
}
