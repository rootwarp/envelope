//! A small dense matrix over GF(2^8).
//!
//! The operations are the operations of `matrix.go` in
//! `klauspost/reedsolomon`. A wrong shape is a bug of the caller, so it
//! panics. A singular matrix depends on the data, so it is an error.

use std::error::Error as StdError;
use std::fmt;

use crate::gf;

/// The largest row count of a Vandermonde matrix: each row index is a field
/// element.
#[cfg(test)]
const MAX_VANDERMONDE_ROWS: usize = 256;

/// A matrix with at least one row and one column, in row-major order.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Matrix {
    rows: usize,
    cols: usize,
    data: Vec<u8>,
}

/// The matrix has no inverse. The text is the text of the Go `errSingular`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct SingularMatrix;

impl fmt::Display for SingularMatrix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("matrix is singular")
    }
}

impl StdError for SingularMatrix {}

impl Matrix {
    /// Makes a matrix of zeros.
    ///
    /// # Panics
    ///
    /// Panics if `rows` or `cols` is zero.
    pub(crate) fn zero(rows: usize, cols: usize) -> Matrix {
        assert!(
            rows > 0 && cols > 0,
            "a matrix has at least one row and one column"
        );
        Matrix {
            rows,
            cols,
            data: vec![0; rows * cols],
        }
    }

    /// Makes the identity matrix of the size.
    ///
    /// # Panics
    ///
    /// Panics if `size` is zero.
    pub(crate) fn identity(size: usize) -> Matrix {
        let mut m = Matrix::zero(size, size);
        for i in 0..size {
            m.set(i, i, 1);
        }
        m
    }

    /// Makes the Vandermonde matrix: the entry `(r, c)` is `r^c`, with the
    /// row index `r` as a field element. Each square matrix of its rows has
    /// an inverse.
    ///
    /// # Panics
    ///
    /// Panics if `rows` is more than 256, or if `rows` or `cols` is zero.
    // Only the tests use the Go construction. The coder uses the Lagrange
    // form of `encoding_matrix`.
    #[cfg(test)]
    pub(crate) fn vandermonde(rows: usize, cols: usize) -> Matrix {
        assert!(
            rows <= MAX_VANDERMONDE_ROWS,
            "a Vandermonde matrix has at most 256 rows"
        );
        let mut m = Matrix::zero(rows, cols);
        for (r, x) in (0..rows).zip(0..=u8::MAX) {
            for c in 0..cols {
                m.set(r, c, gf::exp(x, c));
            }
        }
        m
    }

    /// The number of rows.
    #[cfg(test)]
    pub(crate) fn rows(&self) -> usize {
        self.rows
    }

    /// The number of columns.
    #[cfg(test)]
    pub(crate) fn cols(&self) -> usize {
        self.cols
    }

    /// The entry in row `r` and column `c`.
    pub(crate) fn get(&self, r: usize, c: usize) -> u8 {
        self.row(r)[c]
    }

    /// Sets the entry in row `r` and column `c`.
    pub(crate) fn set(&mut self, r: usize, c: usize, value: u8) {
        self.row_mut(r)[c] = value;
    }

    /// The entries of row `r`.
    pub(crate) fn row(&self, r: usize) -> &[u8] {
        &self.data[r * self.cols..(r + 1) * self.cols]
    }

    fn row_mut(&mut self, r: usize) -> &mut [u8] {
        &mut self.data[r * self.cols..(r + 1) * self.cols]
    }

    /// Multiplies this matrix (on the left) by `right`.
    ///
    /// # Panics
    ///
    /// Panics if the columns of this matrix are not the rows of `right`.
    #[cfg(test)]
    pub(crate) fn mul(&self, right: &Matrix) -> Matrix {
        assert_eq!(
            self.cols, right.rows,
            "the left columns are not the right rows"
        );
        let mut result = Matrix::zero(self.rows, right.cols);
        for r in 0..self.rows {
            for c in 0..right.cols {
                let value = self
                    .row(r)
                    .iter()
                    .enumerate()
                    .fold(0, |acc, (i, &a)| acc ^ gf::mul(a, right.get(i, c)));
                result.set(r, c, value);
            }
        }
        result
    }

    /// Copies the rows `rmin..rmax` and the columns `cmin..cmax`.
    ///
    /// # Panics
    ///
    /// Panics if the range is empty or is not inside the matrix.
    pub(crate) fn sub_matrix(&self, rmin: usize, cmin: usize, rmax: usize, cmax: usize) -> Matrix {
        assert!(
            rmax <= self.rows && cmax <= self.cols,
            "the range is not inside the matrix"
        );
        let mut result = Matrix::zero(rmax - rmin, cmax - cmin);
        for r in rmin..rmax {
            result
                .row_mut(r - rmin)
                .copy_from_slice(&self.row(r)[cmin..cmax]);
        }
        result
    }

    /// Gives the inverse, with Gauss-Jordan elimination on the matrix and the
    /// identity side by side. This is the Go function `Invert`.
    ///
    /// # Errors
    ///
    /// [`SingularMatrix`] if the matrix has no inverse.
    ///
    /// # Panics
    ///
    /// Panics if the matrix is not square.
    pub(crate) fn invert(&self) -> Result<Matrix, SingularMatrix> {
        assert_eq!(self.rows, self.cols, "only a square matrix has an inverse");
        let size = self.rows;
        let mut work = self.augment(&Matrix::identity(size));
        work.gaussian_elimination()?;
        Ok(work.sub_matrix(0, size, size, 2 * size))
    }

    /// Puts the columns of `right` after the columns of this matrix.
    fn augment(&self, right: &Matrix) -> Matrix {
        debug_assert_eq!(self.rows, right.rows);
        let mut result = Matrix::zero(self.rows, self.cols + right.cols);
        for r in 0..self.rows {
            let (left_part, right_part) = result.row_mut(r).split_at_mut(self.cols);
            left_part.copy_from_slice(self.row(r));
            right_part.copy_from_slice(right.row(r));
        }
        result
    }

    /// Changes the left square of the matrix to the identity with row
    /// operations. This is the Go function `gaussianElimination`.
    fn gaussian_elimination(&mut self) -> Result<(), SingularMatrix> {
        let rows = self.rows;
        // Clear the part below the main diagonal and scale the main
        // diagonal to 1.
        for r in 0..rows {
            // A zero on the diagonal: swap with the first row below that has
            // a non-zero value in this column.
            if self.get(r, r) == 0
                && let Some(below) = (r + 1..rows).find(|&below| self.get(below, r) != 0)
            {
                self.swap_rows(r, below);
            }
            let pivot = self.get(r, r);
            if pivot == 0 {
                return Err(SingularMatrix);
            }
            if pivot != 1 {
                let scale = gf::inv(pivot);
                for value in self.row_mut(r) {
                    *value = gf::mul(*value, scale);
                }
            }
            for below in r + 1..rows {
                self.eliminate(below, r);
            }
        }
        // Clear the part above the main diagonal.
        for d in 0..rows {
            for above in 0..d {
                self.eliminate(above, d);
            }
        }
        Ok(())
    }

    /// Subtracts row `pivot` times the entry `(target, pivot)` from row
    /// `target`. Then that entry is zero. Subtraction is XOR in the field.
    fn eliminate(&mut self, target: usize, pivot: usize) {
        let scale = self.get(target, pivot);
        if scale == 0 {
            return;
        }
        let cols = self.cols;
        let (pivot_row, target_row) = if pivot < target {
            let (head, tail) = self.data.split_at_mut(target * cols);
            (&head[pivot * cols..(pivot + 1) * cols], &mut tail[..cols])
        } else {
            let (head, tail) = self.data.split_at_mut(pivot * cols);
            (&tail[..cols], &mut head[target * cols..(target + 1) * cols])
        };
        for (value, &p) in target_row.iter_mut().zip(pivot_row) {
            *value ^= gf::mul(scale, p);
        }
    }

    fn swap_rows(&mut self, r1: usize, r2: usize) {
        for c in 0..self.cols {
            self.data.swap(r1 * self.cols + c, r2 * self.cols + c);
        }
    }
}

#[cfg(test)]
mod tests;
