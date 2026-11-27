//! The error of the crate. Each text is the Go text.

use std::error::Error as StdError;
use std::fmt;

/// An error of [`validate`](crate::validate) or of the
/// [`Coder`](crate::Coder).
///
/// Each variant is an error of the Go package `internal/erasure`, with its
/// text.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Error {
    /// `k` is less than 1. Go `ErrInvalidK`.
    InvalidK,
    /// `n` is not greater than `k`. Go `ErrInvalidN`.
    InvalidN,
    /// `n` is more than 256. Go `ErrTooManyShards`.
    TooManyShards,
    /// The shard slots are not `n` slots. Go `ErrWrongSliceLength`.
    WrongSliceLength,
    /// Fewer than `need` (`k`) slots hold a shard. `have` is the number of
    /// slots that hold a shard. Go `TooFewShardsError`. The pipeline gives
    /// a different diagnosis if `have` is 0.
    TooFewShards {
        /// The number of shards that the reconstruction needs: `k`.
        need: usize,
        /// The number of slots that hold a shard.
        have: usize,
    },
    /// The shards that are present do not all have the same length. The Go
    /// wrapper gives the library error `ErrShardSize` with the prefix
    /// `reedsolomon: `.
    ShardSize,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidK => f.write_str("k must be at least 1"),
            Error::InvalidN => f.write_str("n must be greater than k"),
            Error::TooManyShards => f.write_str("n must not exceed 256"),
            Error::WrongSliceLength => f.write_str("reconstruct slice length must equal n"),
            Error::TooFewShards { need, have } => {
                write!(f, "need at least {need} usable shards, have {have}")
            }
            Error::ShardSize => f.write_str("reedsolomon: shard sizes do not match"),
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
        assert_eq!(
            Error::WrongSliceLength.to_string(),
            "reconstruct slice length must equal n"
        );
        assert_eq!(
            Error::ShardSize.to_string(),
            "reedsolomon: shard sizes do not match"
        );
    }

    #[test]
    fn test_error_too_few_shards_names_the_two_counts() {
        // The text of the Go TooFewShardsError, from TestTooFewShardsMessage.
        let error = Error::TooFewShards { need: 3, have: 2 };
        assert_eq!(error.to_string(), "need at least 3 usable shards, have 2");
        let error = Error::TooFewShards { need: 255, have: 0 };
        assert_eq!(error.to_string(), "need at least 255 usable shards, have 0");
    }

    #[test]
    fn test_error_debug_names_each_variant_and_has_no_source() {
        let cases = [
            (Error::InvalidK, "InvalidK"),
            (Error::InvalidN, "InvalidN"),
            (Error::TooManyShards, "TooManyShards"),
            (Error::WrongSliceLength, "WrongSliceLength"),
            (Error::ShardSize, "ShardSize"),
            (
                Error::TooFewShards { need: 3, have: 2 },
                "TooFewShards { need: 3, have: 2 }",
            ),
        ];
        for (error, want) in cases {
            assert_eq!(format!("{error:?}"), want);
            assert!(error.source().is_none());
        }
    }
}
