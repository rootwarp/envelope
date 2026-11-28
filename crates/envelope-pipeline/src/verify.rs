//! `verify`: the check of a v1 shard set from one or more directories. The
//! Go source is `Verify` of `internal/pipeline/verify.go`.
//!
//! `verify` is `restore` with a full scan and a sink that counts
//! (architecture section 9.4):
//!
//! 1. Open the shard set ([`crate::inset`]). The pass reads and checks each
//!    copy in each directory, and reports each copy that is not usable.
//!    It selects the copy that `restore` selects (ADR 0011).
//! 2. Build one status for each slot: `ok`, `missing` or `corrupt`.
//! 3. If fewer than `k` slots have a usable copy, the result is
//!    `unrestorable` and the payload is skipped.
//! 4. Fill the missing data shards and decrypt the payload to a
//!    [`CountingSink`]. The sink keeps no byte.
//! 5. Set the result with the Go rules: a failed payload is `unrestorable`,
//!    a shard that failed its check is `damaged`, a missing shard is
//!    `degraded`, and each other set is `healthy`.
//!
//! `verify` writes no file. A cancel gives no report.

use std::fmt;
use std::io::{self, Write};
use std::path::PathBuf;

use crate::Session;
use crate::error::{Error, Feature};
use crate::inset::{ShardSet, open_shard_set, shard_name};
use crate::restore::{decrypt_payload, payload_error, reconstruct, usable};

/// The options of [`Session::verify`]. The Go source is `VerifyOptions` in
/// `internal/pipeline/verify.go`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyOptions {
    /// The identity files, in the order of `-identity`.
    pub identity_paths: Vec<PathBuf>,
    /// The shard directories, in the order of `-in`.
    pub in_dirs: Vec<PathBuf>,
}

/// The state of one shard slot in the report. Go `ShardState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShardState {
    /// The slot has a copy with the digest of the manifest.
    Ok,
    /// The slot has no shard file.
    Missing,
    /// The slot has a shard file, and no copy is usable: a short or a long
    /// file, a read error, or a digest that is not the digest of the
    /// manifest.
    Corrupt,
}

impl fmt::Display for ShardState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ShardState::Ok => "ok",
            ShardState::Missing => "missing",
            ShardState::Corrupt => "corrupt",
        })
    }
}

/// The result of a verify. Go `VerifyResult`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyResult {
    /// Each shard is usable and the payload decrypts.
    Healthy,
    /// At least one shard file is missing, no shard file failed its check,
    /// and the payload decrypts.
    Degraded,
    /// At least one shard file failed its check, and the payload decrypts.
    Damaged,
    /// The set does not restore: too few usable shards, or the payload does
    /// not decrypt.
    Unrestorable,
}

impl fmt::Display for VerifyResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            VerifyResult::Healthy => "healthy",
            VerifyResult::Degraded => "degraded",
            VerifyResult::Damaged => "damaged",
            VerifyResult::Unrestorable => "unrestorable",
        })
    }
}

/// The name and the state of one shard slot. Go `ShardStatus`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardStatus {
    /// The file name of the slot: `shard-00` to `shard-255`.
    pub name: String,
    /// The state of the slot.
    pub state: ShardState,
}

/// The check of the payload. Go `PayloadChecked`, `PayloadOK` and
/// `PlaintextLen` in one value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadCheck {
    /// Fewer than `k` shards are usable, so no decrypt was tried.
    Skipped,
    /// The decrypt failed.
    Failed,
    /// The payload decrypted and authenticated.
    Ok {
        /// The number of plaintext bytes.
        plaintext_len: u64,
    },
}

/// The report of a verify. Go `VerifyReport`.
///
/// The report holds counts, names and states only. No field holds a byte of
/// the payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    /// The number of data shards.
    pub k: usize,
    /// The number of shards.
    pub n: usize,
    /// One status for each slot, in index order.
    pub shards: Vec<ShardStatus>,
    /// The number of slots with a usable copy.
    pub usable: usize,
    /// The check of the payload.
    pub payload: PayloadCheck,
    /// The result.
    pub result: VerifyResult,
}

/// A verify that has a report. Go returns the report and the error together.
#[derive(Debug)]
pub struct VerifyOutcome {
    /// The report. The binary prints it also when `error` is set.
    pub report: VerifyReport,
    /// `None` for `healthy` and `degraded`. [`Error::Damaged`] for
    /// `damaged`. For `unrestorable`, the error of the count, of the
    /// reconstruction or of the payload.
    pub error: Option<Error>,
}

/// The plaintext destination of verify: it counts each byte and keeps none.
/// Go `countingSink`.
#[derive(Debug, Default)]
pub(crate) struct CountingSink {
    written: u64,
}

impl CountingSink {
    /// The number of bytes that the sink got.
    pub(crate) fn written(&self) -> u64 {
        self.written
    }
}

impl Write for CountingSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.written += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The statuses of the slots of `shards`. Go `shardStatuses`: a slot with
/// no shard file is missing, and a slot with a file but no usable copy is
/// corrupt.
fn statuses(shards: &ShardSet) -> Vec<ShardStatus> {
    let mut states = vec![ShardState::Ok; shards.n];
    for &index in &shards.missing {
        states[index] = ShardState::Missing;
    }
    for &index in &shards.failed {
        states[index] = ShardState::Corrupt;
    }
    states
        .into_iter()
        .enumerate()
        .map(|(index, state)| ShardStatus {
            name: shard_name(index),
            state,
        })
        .collect()
}

/// Verifies the shard set in `options.in_dirs`.
///
/// # Errors
///
/// An error with no report: the errors of the manifest, of the identities
/// and of the selection, and a cancel.
pub(crate) fn verify(
    session: &Session,
    options: &VerifyOptions,
    status: &mut dyn Write,
) -> Result<VerifyOutcome, Error> {
    // verify reads each copy of each slot (ADR 0011).
    let (shards, set) = open_shard_set(
        session,
        &options.identity_paths,
        &options.in_dirs,
        true,
        Feature::VerifyBundle,
        status,
    )?;
    let mut report = VerifyReport {
        k: shards.k,
        n: shards.n,
        shards: statuses(&shards),
        usable: shards.have,
        payload: PayloadCheck::Skipped,
        result: VerifyResult::Unrestorable,
    };
    let unrestorable = |report, error| {
        Ok(VerifyOutcome {
            report,
            error: Some(error),
        })
    };
    if let Err(error) = usable(&shards) {
        return unrestorable(report, error);
    }
    let damaged = !shards.failed.is_empty();
    let degraded = !shards.missing.is_empty();
    let data = match reconstruct(session, shards) {
        Ok(data) => data,
        Err(error) => return unrestorable(report, error),
    };

    let mut sink = CountingSink::default();
    if let Err(error) = decrypt_payload(session, &data, &set, &mut sink) {
        // Go gives no report for a canceled context.
        if session.cancel().is_set() {
            return Err(payload_error(error));
        }
        report.payload = PayloadCheck::Failed;
        return unrestorable(report, payload_error(error));
    }
    report.payload = PayloadCheck::Ok {
        plaintext_len: sink.written(),
    };
    let (result, error) = if damaged {
        (VerifyResult::Damaged, Some(Error::Damaged))
    } else if degraded {
        (VerifyResult::Degraded, None)
    } else {
        (VerifyResult::Healthy, None)
    };
    report.result = result;
    Ok(VerifyOutcome { report, error })
}

#[cfg(test)]
mod tests;
