use std::fs;
use std::num::NonZero;
use std::panic;
use std::path::{Path, PathBuf};
use std::thread;

use reed_solomon_erasure::galois_8::ReedSolomon;

use super::*;

/// The number of geometries `1 <= k < n <= 256`: 255 * 256 / 2.
const GEOMETRIES: usize = 32_640;

#[test]
fn test_validate_go_cases_give_the_go_errors() {
    // The cases of the Go test TestValidate. The Go case k = -1 has no
    // usize form.
    let cases: &[(usize, usize, Result<(), Error>, &str)] = &[
        (0, 5, Err(Error::InvalidK), "k"),
        (3, 2, Err(Error::InvalidN), "n"),
        (3, 3, Err(Error::InvalidN), "n"),
        (3, 257, Err(Error::TooManyShards), "n"),
        (3, 4, Ok(()), ""),
    ];
    for (k, n, want, param) in cases {
        let got = validate(*k, *n);
        assert_eq!(got, *want, "validate({k}, {n})");
        if let Err(error) = got {
            assert!(
                error.to_string().contains(param),
                "{error} does not name {param}"
            );
        }
    }
}

#[test]
fn test_validate_checks_k_then_n_then_the_limit() {
    // The Go function checks in this order, so the first rule that fails
    // gives the error.
    assert_eq!(validate(0, 0), Err(Error::InvalidK));
    assert_eq!(validate(0, 300), Err(Error::InvalidK));
    assert_eq!(validate(300, 200), Err(Error::InvalidN));
    assert_eq!(validate(257, 257), Err(Error::InvalidN));
    assert_eq!(validate(256, 257), Err(Error::TooManyShards));
}

#[test]
fn test_validate_accepts_the_limits() {
    for (k, n) in [(1, 2), (1, 256), (128, 256), (255, 256)] {
        assert_eq!(validate(k, n), Ok(()), "validate({k}, {n})");
    }
    assert_eq!(validate(255, 257), Err(Error::TooManyShards));
}

#[test]
fn test_encoding_matrix_invalid_geometry_gives_the_validate_error() {
    for (k, n) in [(3, 3), (3, 2), (0, 5), (3, 257)] {
        assert_eq!(
            encoding_matrix(k, n),
            Err(validate(k, n).expect_err("invalid")),
            "encoding_matrix({k}, {n})"
        );
    }
}

/// Runs `check` for each data shard count `k` in `1..256`, on all threads.
/// Each call gives the number of geometries that it checked. The result is
/// the sum. A panic in `check` continues in the caller, with its message.
fn for_each_data_count(check: impl Fn(usize) -> usize + Sync) -> usize {
    let threads = thread::available_parallelism().map_or(1, NonZero::get);
    thread::scope(|scope| {
        let check = &check;
        let workers: Vec<_> = (0..threads)
            .map(|first| {
                scope.spawn(move || {
                    (1..MAX_SHARDS)
                        .skip(first)
                        .step_by(threads)
                        .map(check)
                        .sum::<usize>()
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|worker| worker.join().unwrap_or_else(|p| panic::resume_unwind(p)))
            .sum()
    })
}

/// Gives the `n` rows of the encoding matrix of the oracle for `(k, n)`.
///
/// The oracle keeps its matrix private. Data shard `j` is the unit vector
/// `e_j` of length `k`, so parity shard `r` is row `r` of the matrix. The
/// first `k` rows are the input, the identity.
fn oracle_rows(k: usize, n: usize) -> Vec<Vec<u8>> {
    let coder = ReedSolomon::new(k, n - k).expect("the oracle takes the geometry");
    let mut shards: Vec<Vec<u8>> = (0..n)
        .map(|j| (0..k).map(|i| u8::from(i == j)).collect())
        .collect();
    coder.encode(&mut shards).expect("the oracle encodes");
    shards
}

#[test]
fn test_encoding_matrix_each_geometry_equals_the_oracle() {
    // The parity rows of (k, n) do not depend on n in the oracle (the test
    // below checks this). Thus one oracle matrix for each k gives the rows
    // of each geometry. The matrix under test is built for each geometry.
    let checked = for_each_data_count(|k| {
        let oracle = oracle_rows(k, MAX_SHARDS);
        let mut checked = 0;
        for n in k + 1..=MAX_SHARDS {
            let m = encoding_matrix(k, n).expect("valid geometry");
            assert_eq!((m.rows(), m.cols()), (n, k), "shape of ({k}, {n})");
            for (r, want) in oracle.iter().enumerate().take(n).skip(k) {
                assert_eq!(m.row(r), want.as_slice(), "({k}, {n}) parity row {r}");
            }
            checked += 1;
        }
        checked
    });
    assert_eq!(checked, GEOMETRIES);
}

#[test]
fn test_encoding_matrix_top_is_the_identity_for_each_geometry() {
    let checked = for_each_data_count(|k| {
        let identity = Matrix::identity(k);
        let mut checked = 0;
        for n in k + 1..=MAX_SHARDS {
            let m = encoding_matrix(k, n).expect("valid geometry");
            assert_eq!(m.sub_matrix(0, 0, k, k), identity, "top of ({k}, {n})");
            checked += 1;
        }
        checked
    });
    assert_eq!(checked, GEOMETRIES);
}

#[test]
fn test_oracle_rows_do_not_depend_on_the_shard_count() {
    // For each k: n = k + 1, the n in the middle of k + 1..=256, and each
    // n <= 24. The reference is the oracle matrix for n = 256.
    let checked = for_each_data_count(|k| {
        let full = oracle_rows(k, MAX_SHARDS);
        let mut counts = vec![k + 1, k + (MAX_SHARDS - k).div_ceil(2)];
        if k < 24 {
            counts.extend(k + 2..=24);
        }
        counts.sort_unstable();
        counts.dedup();
        for &n in &counts {
            assert_eq!(oracle_rows(k, n), full[..n], "oracle ({k}, {n})");
        }
        counts.len()
    });
    assert!(checked > 2 * 255, "{checked} oracle geometries");
}

#[test]
fn test_encoding_matrix_equals_vandermonde_times_the_inverse_of_its_top() {
    // The construction of the Go function buildMatrix, with the matrix
    // operations of this crate, for each k.
    for_each_data_count(|k| {
        let inverse = Matrix::vandermonde(k, k)
            .invert()
            .expect("the top of a Vandermonde matrix is invertible");
        for n in [k + 1, MAX_SHARDS] {
            let vandermonde = Matrix::vandermonde(n, k);
            assert_eq!(
                vandermonde.sub_matrix(0, 0, k, k).invert(),
                Ok(inverse.clone())
            );
            assert_eq!(
                encoding_matrix(k, n).expect("valid geometry"),
                vandermonde.mul(&inverse),
                "({k}, {n})"
            );
        }
        2
    });
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

/// Reads the `n` shards of a Go-written shard set.
pub(super) fn read_shards(dir: &Path, n: usize) -> Vec<Vec<u8>> {
    (0..n)
        .map(|i| {
            let path = dir.join(format!("shard-{i:02}"));
            fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
        })
        .collect()
}

/// The Go-written shard sets of v1 and their geometries.
pub(super) fn go_shard_sets() -> Vec<(PathBuf, usize, usize)> {
    let geometry = fixtures().join("geometry");
    let mut sets: Vec<(PathBuf, usize, usize)> = fs::read_dir(&geometry)
        .expect("read fixtures/geometry")
        .map(|entry| entry.expect("directory entry").path())
        .filter(|path| path.is_dir())
        .map(|path| {
            let name = path
                .file_name()
                .expect("name")
                .to_string_lossy()
                .into_owned();
            let (k, n) = name.split_once('-').expect("the name is <k>-<n>");
            let k = k.parse().expect("k");
            let n = n.parse().expect("n");
            (path, k, n)
        })
        .collect();
    sets.sort_by_key(|(_, k, n)| (*k, *n));
    // The manifest of this set gives k = 3 and n = 5.
    sets.push((fixtures().join("v1-shardset"), 3, 5));
    sets
}

#[test]
fn test_encoding_matrix_parity_rows_give_the_go_parity_shards() {
    let sets = go_shard_sets();
    let geometries: Vec<(usize, usize)> = sets.iter().map(|(_, k, n)| (*k, *n)).collect();
    assert_eq!(
        geometries,
        [
            (1, 2),
            (1, 256),
            (2, 3),
            (3, 5),
            (4, 5),
            (10, 14),
            (17, 20),
            (100, 101),
            (128, 256),
            (255, 256),
            (3, 5),
        ]
    );
    for (dir, k, n) in &sets {
        let (k, n) = (*k, *n);
        let shards = read_shards(dir, n);
        let stripe_len = shards[0].len();
        assert!(stripe_len > 0, "{}: empty shard", dir.display());
        let m = encoding_matrix(k, n).expect("valid geometry");
        for (r, shard) in shards.iter().enumerate() {
            assert_eq!(
                shard.len(),
                stripe_len,
                "{}: shard {r} length",
                dir.display()
            );
            let mut parity = vec![0; stripe_len];
            for (j, data) in shards[..k].iter().enumerate() {
                let coefficient = m.get(r, j);
                for (out, &byte) in parity.iter_mut().zip(data) {
                    *out ^= gf::mul(coefficient, byte);
                }
            }
            // No shard byte goes into the message.
            assert!(parity == *shard, "{}: row {r} differs", dir.display());
        }
    }
}
