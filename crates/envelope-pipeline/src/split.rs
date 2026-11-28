//! `split`: the options, the check of `(k, n)` and the stub of the command.
//! The Go source is `SplitOptions`, `ValidateKN` and `Split` of
//! `internal/pipeline/split.go`.
//!
//! The command is a stub at this phase. It gives [`Feature::Split`] and
//! touches no file. A later issue of the phase writes the steps of
//! architecture section 9.2 here.

use std::io::Write;
use std::path::PathBuf;

use crate::error::{Error, Feature};

/// The options of [`Session::split`](crate::Session::split). The Go source
/// is `SplitOptions` in `internal/pipeline/split.go`, with no `Recipients`
/// and no `Terminal`: the flag `-recipient` comes with the bundles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitOptions {
    /// The identity file of `-identity`.
    pub identity_path: PathBuf,
    /// The input file of `-in`.
    pub in_path: PathBuf,
    /// The output directory of `-out`.
    pub out_dir: PathBuf,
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

/// The stub of the command. It gives [`Feature::Split`], writes no status
/// line and touches no file.
pub(crate) fn split(_options: &SplitOptions, _status: &mut dyn Write) -> Result<(), Error> {
    Err(Error::NotBuilt(Feature::Split))
}

#[cfg(test)]
mod tests;
