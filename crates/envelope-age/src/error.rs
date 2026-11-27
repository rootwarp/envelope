//! The errors of the key strings and of key generation.

use core::fmt;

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
    fn test_key_error_random_gives_go_text() {
        let error = KeyError::Random(getrandom::Error::UNSUPPORTED);
        assert_eq!(
            error.to_string(),
            format!("internal error: {}", getrandom::Error::UNSUPPORTED)
        );
    }
}
