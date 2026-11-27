use super::*;

/// A small deterministic generator (SplitMix64). The tests need repeatable
/// input, not secret input.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_byte(&mut self) -> u8 {
        self.next_u64().to_le_bytes()[0]
    }

    fn matrix(&mut self, rows: usize, cols: usize) -> Matrix {
        let mut m = Matrix::zero(rows, cols);
        for r in 0..rows {
            for c in 0..cols {
                m.set(r, c, self.next_byte());
            }
        }
        m
    }
}

fn from_rows(rows: &[&[u8]]) -> Matrix {
    let mut m = Matrix::zero(rows.len(), rows[0].len());
    for (r, row) in rows.iter().enumerate() {
        assert_eq!(row.len(), m.cols(), "row {r} length");
        for (c, &value) in row.iter().enumerate() {
            m.set(r, c, value);
        }
    }
    m
}

#[test]
fn test_zero_gives_a_matrix_of_zeros_with_the_shape() {
    let m = Matrix::zero(2, 3);
    assert_eq!((m.rows(), m.cols()), (2, 3));
    assert_eq!(m.row(0), [0, 0, 0]);
    assert_eq!(m.row(1), [0, 0, 0]);
}

#[test]
#[should_panic(expected = "a matrix has at least one row and one column")]
fn test_zero_with_no_rows_panics() {
    let _ = Matrix::zero(0, 3);
}

#[test]
#[should_panic(expected = "a matrix has at least one row and one column")]
fn test_zero_with_no_columns_panics() {
    let _ = Matrix::zero(3, 0);
}

#[test]
fn test_identity_has_ones_on_the_diagonal_only() {
    let m = Matrix::identity(3);
    assert_eq!(m, from_rows(&[&[1, 0, 0], &[0, 1, 0], &[0, 0, 1]]));
}

#[test]
fn test_get_and_set_address_one_entry() {
    let mut m = Matrix::zero(2, 3);
    m.set(1, 2, 7);
    assert_eq!(m.get(1, 2), 7);
    assert_eq!(m.row(1), [0, 0, 7]);
    assert_eq!(m.row(0), [0, 0, 0]);
}

#[test]
fn test_vandermonde_entry_is_the_row_index_to_the_column_power() {
    let m = Matrix::vandermonde(256, 4);
    assert_eq!((m.rows(), m.cols()), (256, 4));
    // Row 0 is 0^0, 0^1, ...: the Go function galExp gives 0^0 = 1.
    assert_eq!(m.row(0), [1, 0, 0, 0]);
    assert_eq!(m.row(1), [1, 1, 1, 1]);
    assert_eq!(m.row(2), [1, 2, 4, 8]);
    for r in 0..256 {
        let x = u8::try_from(r).expect("row index below 256");
        for c in 0..4 {
            assert_eq!(m.get(r, c), gf::exp(x, c), "row {r} column {c}");
        }
    }
}

#[test]
#[should_panic(expected = "a Vandermonde matrix has at most 256 rows")]
fn test_vandermonde_with_more_than_256_rows_panics() {
    let _ = Matrix::vandermonde(257, 1);
}

#[test]
fn test_mul_gives_the_sums_of_the_products() {
    let left = from_rows(&[&[1, 2, 3], &[4, 5, 6]]);
    let right = from_rows(&[&[7, 8], &[9, 10], &[11, 12]]);
    let got = left.mul(&right);
    assert_eq!((got.rows(), got.cols()), (2, 2));
    for r in 0..2 {
        for c in 0..2 {
            let want = (0..3).fold(0, |acc, i| acc ^ gf::mul(left.get(r, i), right.get(i, c)));
            assert_eq!(got.get(r, c), want, "entry ({r}, {c})");
        }
    }
    // One entry by hand: 1*7 + 2*9 + 3*11 = 7 ^ 18 ^ 29 = 8.
    assert_eq!(got.get(0, 0), 8);
}

#[test]
fn test_mul_by_the_identity_gives_the_same_matrix() {
    let m = SplitMix64(1).matrix(5, 3);
    assert_eq!(Matrix::identity(5).mul(&m), m);
    assert_eq!(m.mul(&Matrix::identity(3)), m);
}

#[test]
#[should_panic(expected = "the left columns are not the right rows")]
fn test_mul_with_mismatched_shapes_panics() {
    let _ = Matrix::zero(2, 3).mul(&Matrix::zero(2, 3));
}

#[test]
fn test_sub_matrix_copies_the_rows_and_columns_of_the_range() {
    let m = from_rows(&[&[1, 2, 3, 4], &[5, 6, 7, 8], &[9, 10, 11, 12]]);
    assert_eq!(m.sub_matrix(1, 1, 3, 3), from_rows(&[&[6, 7], &[10, 11]]));
    assert_eq!(m.sub_matrix(0, 0, 3, 4), m);
    assert_eq!(m.sub_matrix(2, 3, 3, 4), from_rows(&[&[12]]));
}

#[test]
#[should_panic(expected = "the range is not inside the matrix")]
fn test_sub_matrix_outside_the_matrix_panics() {
    let _ = Matrix::zero(2, 2).sub_matrix(0, 0, 3, 2);
}

#[test]
fn test_invert_random_matrices_of_size_1_to_32_gives_the_inverse() {
    let mut rng = SplitMix64(0x5eed);
    for size in 1..=32 {
        let identity = Matrix::identity(size);
        let mut inverted = 0;
        for _ in 0..20 {
            let m = rng.matrix(size, size);
            let Ok(inverse) = m.invert() else {
                continue;
            };
            inverted += 1;
            assert_eq!(m.mul(&inverse), identity, "m * inv(m), size {size}");
            assert_eq!(inverse.mul(&m), identity, "inv(m) * m, size {size}");
        }
        // A random matrix over GF(2^8) is singular with a probability of
        // about 1/255.
        assert!(inverted >= 15, "size {size}: {inverted} of 20 inverted");
    }
}

#[test]
fn test_invert_does_not_change_the_matrix() {
    let m = SplitMix64(7).matrix(4, 4);
    let copy = m.clone();
    let _ = m.invert();
    assert_eq!(m, copy);
}

#[test]
fn test_invert_with_a_zero_pivot_swaps_rows() {
    let m = from_rows(&[&[0, 1], &[1, 0]]);
    assert_eq!(m.invert(), Ok(m.clone()));

    let m = from_rows(&[&[0, 0, 3], &[0, 5, 0], &[7, 0, 0]]);
    let inverse = m.invert().expect("invertible");
    assert_eq!(m.mul(&inverse), Matrix::identity(3));
}

#[test]
fn test_invert_singular_matrix_gives_the_error() {
    let singular = [
        from_rows(&[&[0]]),
        from_rows(&[&[0, 0], &[0, 0]]),
        from_rows(&[&[1, 2], &[1, 2]]),
        from_rows(&[&[1, 2, 3], &[0, 0, 0], &[4, 5, 6]]),
        // Column 0 is zero below a non-zero pivot, but column 1 is not.
        from_rows(&[&[1, 2, 3], &[0, 0, 5], &[0, 0, 7]]),
    ];
    for m in &singular {
        assert_eq!(m.invert(), Err(SingularMatrix), "{m:?}");
    }

    // Row 3 is a linear combination of rows 0 and 1.
    let mut rng = SplitMix64(11);
    for size in 3..=32 {
        let mut m = rng.matrix(size, size);
        let (a, b) = (rng.next_byte(), rng.next_byte());
        for c in 0..size {
            let value = gf::mul(a, m.get(0, c)) ^ gf::mul(b, m.get(1, c));
            m.set(2, c, value);
        }
        assert_eq!(m.invert(), Err(SingularMatrix), "size {size}");
    }
}

#[test]
#[should_panic(expected = "only a square matrix has an inverse")]
fn test_invert_not_square_panics() {
    let _ = Matrix::zero(2, 3).invert();
}

#[test]
fn test_singular_matrix_text_is_the_go_text() {
    assert_eq!(SingularMatrix.to_string(), "matrix is singular");
    assert_eq!(format!("{SingularMatrix:?}"), "SingularMatrix");
}
