//! The limits of a geometry `(k, n)` and the encoding matrix of the Go coder.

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
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "only the tests use the matrix before the coder exists"
    )
)]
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
