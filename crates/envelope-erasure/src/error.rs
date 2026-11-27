//! The error of the crate. Each text is the Go text.

use std::error::Error as StdError;
use std::fmt;

/// An error of [`validate`](crate::validate).
///
/// Each variant is a sentinel error of the Go package `internal/erasure`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Error {
    /// `k` is less than 1. Go `ErrInvalidK`.
    InvalidK,
    /// `n` is not greater than `k`. Go `ErrInvalidN`.
    InvalidN,
    /// `n` is more than 256. Go `ErrTooManyShards`.
    TooManyShards,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidK => f.write_str("k must be at least 1"),
            Error::InvalidN => f.write_str("n must be greater than k"),
            Error::TooManyShards => f.write_str("n must not exceed 256"),
        }
    }
}

impl StdError for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_text_is_the_go_text() {
        assert_eq!(Error::InvalidK.to_string(), "k must be at least 1");
        assert_eq!(Error::InvalidN.to_string(), "n must be greater than k");
        assert_eq!(Error::TooManyShards.to_string(), "n must not exceed 256");
    }

    #[test]
    fn test_error_debug_names_each_variant_and_has_no_source() {
        let cases = [
            (Error::InvalidK, "InvalidK"),
            (Error::InvalidN, "InvalidN"),
            (Error::TooManyShards, "TooManyShards"),
        ];
        for (error, want) in cases {
            assert_eq!(format!("{error:?}"), want);
            assert!(error.source().is_none());
        }
    }
}
