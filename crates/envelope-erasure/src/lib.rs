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
//! # Positional slots
//!
//! [`Coder::reconstruct_data`] takes `n` slots. Slot `i` holds shard `i`, or
//! `None` if the shard is absent or failed its digest. No code of the crate
//! compacts the slots or moves a shard to a different slot. The row of the
//! encoding matrix that a shard uses is the index of its slot, so a
//! compacted slot list gives wrong data.
//!
//! The crate has no `Split` and no `Join`. The caller owns the ciphertext
//! buffer and gives views of it to the coder. The data region is
//! `k · stripe_len` bytes, and the bytes after the ciphertext are zero.
//!
//! # Parity rows
//!
//! [`Coder::encode_row`] computes one parity shard `j`, `k <= j < n`, from
//! the `k` data views into a buffer of the caller. The caller uses one
//! buffer for each parity row in turn, so the split needs one stripe of
//! memory for the parity. The function allocates nothing.
#![forbid(unsafe_code)]

mod coder;
mod digest;
mod error;
mod gf;
mod matrix;

pub use coder::{Coder, validate};
pub use digest::{DIGEST_LEN, ShardHasher, digest};
pub use error::Error;
