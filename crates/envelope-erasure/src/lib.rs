//! The Reed-Solomon coder of Envelope: GF(2^8), the matrices and the shard
//! digest.
//!
//! The Go source is `internal/erasure`, a wrapper of `klauspost/reedsolomon`
//! v1.14.2 with default options. A shard is opaque bytes (ciphertext). The
//! crate never sees plaintext and does not know what a shard means.
//!
//! Reed-Solomon finds absence, not corruption. The coder cannot see that a
//! shard that is present has wrong bytes. It uses those bytes and gives
//! wrong data with no error. The SHA-256 digest of each shard turns
//! corruption into absence: a shard that fails its digest is an absent
//! shard, and the coder fills it from the other shards.
//!
//! The field is GF(2^8) with the polynomial `0x11d` and the generator 2. The
//! encoding matrix is the matrix of the Go coder for each geometry
//! `1 <= k < n <= 256`: the `n × k` Vandermonde matrix times the inverse of
//! its top `k × k` part. The coder is scalar and has no `unsafe` code.
//!
//! # This build
//!
//! This build has [`validate`], the field and the encoding matrix. The
//! coder that uses them is not built yet.
#![forbid(unsafe_code)]

mod coder;
mod error;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "only the tests use the field before the coder exists"
    )
)]
mod gf;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "only the tests use the matrix before the coder exists"
    )
)]
mod matrix;

pub use coder::validate;
pub use error::Error;
