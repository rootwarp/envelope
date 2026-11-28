//! The `(k, n)` rules of `ValidateKN` (Go `erasure.Validate`, with the
//! cases of `TestValidate` and of the split rows of
//! `cmd/envelope/matrix_test.go`), and the stub of `split`.

use std::fs;

use super::*;
use crate::tests::kit::TempDir;
use crate::{Cancel, Feature, Session};

/// Gives the erasure error of `validate_kn(k, n)`.
fn refusal(k: i64, n: i64) -> envelope_erasure::Error {
    match validate_kn(k, n) {
        Err(Error::Erasure(error)) => error,
        other => panic!("({k}, {n}): {other:?}"),
    }
}

#[test]
fn test_validate_kn_accepts_each_valid_geometry() {
    for (k, n) in [
        (1, 2),
        (3, 5),
        (4, 6),
        (2, 4),
        (1, 256),
        (128, 256),
        (255, 256),
    ] {
        let got = validate_kn(k, n).unwrap_or_else(|error| panic!("({k}, {n}): {error}"));
        assert_eq!(
            got,
            (
                usize::try_from(k).expect("k fits"),
                usize::try_from(n).expect("n fits")
            ),
            "({k}, {n})"
        );
    }
}

// The rules apply in the Go order: k first, then n against k, then the
// upper limit of n. The Go binary of this tree gave each text.
#[test]
fn test_validate_kn_refuses_in_the_go_order() {
    use envelope_erasure::Error::{InvalidK, InvalidN, TooManyShards};
    let cases = [
        (0, 5, InvalidK),
        (-1, 5, InvalidK),
        (0, 0, InvalidK),
        (0, 300, InvalidK),
        (i64::MIN, 5, InvalidK),
        (5, 3, InvalidN),
        (3, 3, InvalidN),
        (3, 2, InvalidN),
        (300, 257, InvalidN),
        (i64::MAX, 5, InvalidN),
        (3, i64::MIN, InvalidN),
        (3, -5, InvalidN),
        (3, 257, TooManyShards),
        (10, 300, TooManyShards),
        (1, i64::MAX, TooManyShards),
    ];
    for (k, n, want) in cases {
        assert_eq!(refusal(k, n), want, "({k}, {n})");
    }
}

#[test]
fn test_validate_kn_texts_are_the_go_texts() {
    for (k, n, want) in [
        (0, 5, "k must be at least 1"),
        (5, 3, "n must be greater than k"),
        (3, 257, "n must not exceed 256"),
    ] {
        let error = validate_kn(k, n).expect_err("an invalid geometry");
        assert_eq!(error.to_string(), want, "({k}, {n})");
        assert_eq!(error.render(), want.as_bytes(), "({k}, {n})");
    }
}

// The stub gives the text of a command that is not built yet, writes no
// status line and makes no file: not -out, not -in and not the identity.
#[test]
fn test_split_is_not_built_yet() {
    let dir = TempDir::new();
    let options = SplitOptions {
        identity_path: dir.join("identity.txt"),
        in_path: dir.join("secret.bin"),
        out_dir: dir.join("shards"),
        k: 3,
        n: 5,
    };
    let mut status = Vec::new();
    let error = Session::new(Cancel::default())
        .split(&options, &mut status)
        .expect_err("split is a stub");
    assert!(
        matches!(error, Error::NotBuilt(Feature::Split)),
        "{error:?}"
    );
    assert_eq!(error.to_string(), "split is not built yet");
    assert!(status.is_empty(), "split wrote a status line");
    let entries = fs::read_dir(dir.path())
        .expect("read the directory")
        .count();
    assert_eq!(entries, 0, "split made a file");
}
