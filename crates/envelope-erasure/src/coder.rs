//! The limits of a geometry `(k, n)`, the encoding matrix of the Go coder
//! and the coder.

use crate::error::Error;
use crate::gf;
use crate::matrix::Matrix;

/// The largest shard count. Above this count, the Go coder selects a
/// different codec (Leopard), so Envelope refuses it.
const MAX_SHARDS: usize = 256;

/// Checks the shard counts: `k` data shards and `n` shards in total. The
/// limits are `1 <= k < n <= 256`. The function allocates nothing, so the
/// CLI can refuse a bad geometry before it touches the file system.
///
/// # Errors
///
/// The first rule that fails, in this order: [`Error::InvalidK`] if `k` is
/// 0, [`Error::InvalidN`] if `n <= k`, [`Error::TooManyShards`] if `n > 256`.
pub fn validate(k: usize, n: usize) -> Result<(), Error> {
    if k < 1 {
        return Err(Error::InvalidK);
    }
    if n <= k {
        return Err(Error::InvalidN);
    }
    if n > MAX_SHARDS {
        return Err(Error::TooManyShards);
    }
    Ok(())
}

/// The Reed-Solomon coder of one geometry: `k` data shards and `n - k`
/// parity shards.
///
/// The coder holds the parity rows of the encoding matrix. It holds no
/// shard. The caller owns the shards and gives them to each call.
#[derive(Clone, Debug)]
pub struct Coder {
    k: usize,
    n: usize,
    /// The rows `k..n` of the encoding matrix: `n - k` rows of `k` entries.
    parity: Matrix,
}

impl Coder {
    /// Makes the coder of `k` data shards and `n` shards in total.
    ///
    /// # Errors
    ///
    /// The error of [`validate`] if `(k, n)` is not a valid geometry.
    pub fn new(k: usize, n: usize) -> Result<Coder, Error> {
        let matrix = encoding_matrix(k, n)?;
        Ok(Coder {
            k,
            n,
            parity: matrix.sub_matrix(k, 0, n, k),
        })
    }

    /// The number of data shards.
    #[must_use]
    pub fn k(&self) -> usize {
        self.k
    }

    /// The number of shards in total.
    #[must_use]
    pub fn n(&self) -> usize {
        self.n
    }

    /// Gives the length of each shard for a ciphertext of `ciphertext_len`
    /// bytes: `ceil(ciphertext_len / k)`.
    ///
    /// The data region is `k · stripe_len` bytes. The bytes after the
    /// ciphertext are zero.
    #[must_use]
    pub fn stripe_len(&self, ciphertext_len: u64) -> u64 {
        // validate keeps k <= 255, so the cast keeps all bits.
        ciphertext_len.div_ceil(self.k as u64)
    }

    /// Computes parity shard `j` from the `k` data shards, into `out`.
    ///
    /// `j` is the index of the parity shard in the shard set:
    /// `k <= j < n`. `data` holds the `k` data shards in index order, as
    /// views of the padded ciphertext buffer. `out` gets the parity shard.
    /// The old bytes of `out` do not go into the result, so the caller can
    /// use one buffer for each parity row (architecture section 11).
    ///
    /// All shards and `out` have the same length. A length of zero gives
    /// an empty parity shard. The function allocates nothing.
    ///
    /// # Errors
    ///
    /// These errors, in this order. On an error, `out` does not change.
    ///
    /// - [`Error::ParityRow`] if `j` is less than `k` or is not less than
    ///   `n`.
    /// - [`Error::DataShardCount`] if `data` does not hold `k` shards.
    /// - [`Error::ShardSize`] if a data shard and `out` have different
    ///   lengths.
    pub fn encode_row(&self, j: usize, data: &[&[u8]], out: &mut [u8]) -> Result<(), Error> {
        if j < self.k || j >= self.n {
            return Err(Error::ParityRow {
                row: j,
                k: self.k,
                n: self.n,
            });
        }
        if data.len() != self.k {
            return Err(Error::DataShardCount {
                need: self.k,
                have: data.len(),
            });
        }
        if data.iter().any(|shard| shard.len() != out.len()) {
            return Err(Error::ShardSize);
        }
        out.fill(0);
        for (&coefficient, shard) in self.parity.row(j - self.k).iter().zip(data) {
            gf::mul_add(coefficient, shard, out);
        }
        Ok(())
    }

    /// Fills each missing data shard from `k` shards that are present.
    ///
    /// `shards` has `n` positional slots: slot `i` holds shard `i` or is
    /// `None`. The function never moves a shard to a different slot. A
    /// shard with no bytes is an absent shard, as in Go. The function
    /// takes the first `k` present shards in index order. It inverts the
    /// `k × k` matrix of their rows, and computes only the missing data
    /// rows. A missing parity slot stays `None`.
    ///
    /// The coder cannot find a shard that is present but corrupt. It uses
    /// the bytes of that shard. The caller removes each shard that fails
    /// its digest before the call.
    ///
    /// # Errors
    ///
    /// These errors, in this order. On an error, no slot changes.
    ///
    /// - [`Error::WrongSliceLength`] if `shards` does not have `n` slots.
    /// - [`Error::TooFewShards`] if fewer than `k` slots hold a shard.
    /// - [`Error::ShardSize`] if the present shards do not all have the
    ///   same length.
    pub fn reconstruct_data(&self, shards: &mut [Option<Vec<u8>>]) -> Result<(), Error> {
        if shards.len() != self.n {
            return Err(Error::WrongSliceLength);
        }
        let present: Vec<usize> = (0..self.n).filter(|&i| is_present(&shards[i])).collect();
        if present.len() < self.k {
            return Err(Error::TooFewShards {
                need: self.k,
                have: present.len(),
            });
        }
        let common_len = shard_len(&shards[present[0]]);
        if present.iter().any(|&i| shard_len(&shards[i]) != common_len) {
            return Err(Error::ShardSize);
        }
        let missing: Vec<usize> = (0..self.k).filter(|&i| !is_present(&shards[i])).collect();
        if missing.is_empty() {
            return Ok(());
        }

        let used = &present[..self.k];
        let mut rows = Matrix::zero(self.k, self.k);
        for (r, &i) in used.iter().enumerate() {
            if i < self.k {
                rows.set(r, i, 1);
            } else {
                for (c, &value) in self.parity.row(i - self.k).iter().enumerate() {
                    rows.set(r, c, value);
                }
            }
        }
        // Each k rows of the encoding matrix are independent: the matrix is
        // a Vandermonde matrix of distinct points times an invertible matrix.
        let decode = rows
            .invert()
            .expect("each k rows of the encoding matrix have an inverse");

        // Row i of the inverse gives data shard i from the used shards.
        let mut filled = Vec::with_capacity(missing.len());
        for &i in &missing {
            let out = shards[i].take().unwrap_or_default();
            let mut out = donated_or_new(out, common_len);
            for (&coefficient, &j) in decode.row(i).iter().zip(used) {
                gf::mul_add(coefficient, shard_bytes(&shards[j]), &mut out);
            }
            filled.push((i, out));
        }
        for (i, out) in filled {
            shards[i] = Some(out);
        }
        Ok(())
    }
}

/// Gives a buffer of `len` zero bytes for a reconstructed shard.
///
/// If the donated buffer of an empty slot has enough capacity, the function
/// uses it. If not, it allocates exactly `len` bytes, as Go does. A resize
/// of a small buffer can double its capacity, and then one shard can use
/// almost two stripes of memory (architecture section 11).
fn donated_or_new(mut donated: Vec<u8>, len: usize) -> Vec<u8> {
    if donated.capacity() < len {
        return vec![0; len];
    }
    donated.clear();
    donated.resize(len, 0);
    donated
}

/// A slot holds a shard if it is `Some` and the shard has bytes. Go counts
/// an empty shard as an absent shard.
fn is_present(slot: &Option<Vec<u8>>) -> bool {
    slot.as_ref().is_some_and(|shard| !shard.is_empty())
}

fn shard_bytes(slot: &Option<Vec<u8>>) -> &[u8] {
    slot.as_deref().unwrap_or_default()
}

fn shard_len(slot: &Option<Vec<u8>>) -> usize {
    shard_bytes(slot).len()
}

/// Gives the `n × k` encoding matrix of the Go coder `klauspost/reedsolomon`
/// with default options.
///
/// The Go function `buildMatrix` multiplies the `n × k` Vandermonde matrix
/// `V` by the inverse of its top `k × k` part `T`. Thus the top of the
/// result is the identity, and the rows `k..n` are the parity rows.
///
/// This function computes the same matrix `V · T⁻¹` entry by entry. Row `r`
/// of `V` is `1, r, r², …`, and `T` holds the rows of the points
/// `0, 1, …, k - 1`. Thus row `r` of `V · T⁻¹` holds the values at `r` of
/// the Lagrange basis polynomials of these points:
///
/// `E[r][j] = ∏_{m ≠ j} (r - m) / (j - m)`, with `m` in `0..k`.
///
/// `T⁻¹` is unique, so the result is the result of the Go construction.
/// The Go construction needs about `k³` steps. This form needs about
/// `k² + n · k` steps, so a test can build all 32,640 geometries.
///
/// # Errors
///
/// The error of [`validate`] if `(k, n)` is not a valid geometry.
pub(crate) fn encoding_matrix(k: usize, n: usize) -> Result<Matrix, Error> {
    validate(k, n)?;
    // validate keeps n <= 256, so each index is a field element.
    let points: Vec<u8> = (0..=u8::MAX).take(n).collect();
    let mut m = Matrix::zero(n, k);
    for j in 0..k {
        m.set(j, j, 1);
    }
    // The denominator of basis polynomial j: the product of (j - m), m != j.
    let denominators: Vec<u8> = points[..k]
        .iter()
        .map(|&j| {
            points[..k]
                .iter()
                .filter(|&&m| m != j)
                .fold(1, |acc, &m| gf::mul(acc, j ^ m))
        })
        .collect();
    for (r, &x) in points.iter().enumerate().skip(k) {
        // The product of (x - m) for each m: the numerator of each basis
        // polynomial times (x - j). x is not one of the first k points
        // (r >= k), so no factor is zero.
        let product = points[..k].iter().fold(1, |acc, &m| gf::mul(acc, x ^ m));
        for (j, (&point, &denominator)) in points.iter().zip(&denominators).enumerate() {
            m.set(r, j, gf::div(product, gf::mul(x ^ point, denominator)));
        }
    }
    Ok(m)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod reconstruct_tests;

#[cfg(test)]
mod encode_tests;
