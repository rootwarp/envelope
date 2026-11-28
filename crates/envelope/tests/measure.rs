//! Tests of the modes check and build-go of `scripts/measure.sh`. The mode
//! check holds the limits of architecture section 11 and the comparison
//! with the Go binary. The mode build-go builds the Go binary from
//! `legacy/` with the build step of the measurement. The measurement itself
//! runs in `make measure`, because it needs the release binary.

#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod common;

use std::path::Path;
use std::process::Output;

use common::ScratchDir;

/// The ciphertext length of the rows: about 36 MiB.
const C: u64 = 37_749_000;

/// The constant part of each limit.
const OVERHEAD: u64 = 16 << 20;

/// The limit of the run `run` at `(k, n)`, as the script computes it.
fn limit(k: u64, n: u64, run: &str) -> u64 {
    let lost = if run == "split" { 1 } else { (n - k).min(k) };
    C * (9 * k + 6 * lost) / (6 * k) + OVERHEAD
}

/// A row of a measurement.
fn row(k: u64, n: u64, run: &str, rust: u64, go: u64) -> String {
    format!("{k} {n} {run} {C} {rust} {go} 0.100 0.200\n")
}

/// The geometries of the measurement.
const GEOMETRIES: [(u64, u64); 2] = [(3, 5), (2, 8)];

/// The runs of each geometry.
const RUNS: [&str; 5] = ["split", "restore", "verify", "restore-lost", "verify-lost"];

/// Rows that pass: each Rust maximum is one byte below its limit, and the
/// Go maximum is one byte above it.
fn passing_rows() -> String {
    rows_with(0, 0, "", 0, 0)
}

/// The passing rows, with the row of `run` at `(k, n)` replaced by the
/// maxima `rust` and `go`.
fn rows_with(k: u64, n: u64, run: &str, rust: u64, go: u64) -> String {
    let mut rows = String::new();
    for (row_k, row_n) in GEOMETRIES {
        for row_run in RUNS {
            if (row_k, row_n, row_run) == (k, n, run) {
                rows.push_str(&row(k, n, run, rust, go));
            } else {
                let bound = limit(row_k, row_n, row_run);
                rows.push_str(&row(row_k, row_n, row_run, bound - 1, bound + 1));
            }
        }
    }
    rows
}

/// Runs `scripts/measure.sh check` on `rows`.
#[expect(
    clippy::disallowed_types,
    reason = "the test runs the measurement script"
)]
fn check(rows: &str) -> Output {
    let dir = ScratchDir::new("envelope-measure-check");
    dir.write("rows", rows);
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/measure.sh");
    std::process::Command::new("bash")
        .arg(script)
        .arg("check")
        .arg(dir.root().join("rows"))
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run bash")
}

fn assert_fails(out: &Output, text: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr {stderr}");
    assert!(stderr.contains(text), "no {text:?} in {stderr:?}");
}

#[test]
fn test_measure_check_passes_and_prints_the_table() {
    let out = check(&passing_rows());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        stdout.lines().count(),
        12,
        "the header, ten rows, the summary"
    );
    assert!(
        stdout.contains("(2,8)    restore-lost       36.0"),
        "{stdout}"
    );
    // The column factor gives the test factor of each run.
    for (run, factor) in [("split", "2.000"), ("restore-lost", "2.500")] {
        let line = stdout
            .lines()
            .find(|line| line.starts_with("(2,8)") && line.contains(&format!(" {run} ")))
            .unwrap_or_else(|| panic!("no row (2,8) {run}"));
        assert!(line.contains(factor), "{run}: {line}");
    }
}

#[test]
fn test_measure_check_accepts_a_maximum_equal_to_the_limit() {
    let bound = limit(3, 5, "split");
    let out = check(&rows_with(3, 5, "split", bound, bound + 1));
    assert_eq!(out.status.code(), Some(0), "{out:?}");
}

#[test]
fn test_measure_check_refuses_a_split_above_its_limit() {
    let bound = limit(3, 5, "split");
    let rows = rows_with(3, 5, "split", bound + 1, bound + 2);
    assert_fails(&check(&rows), "(3,5) split: the Rust maximum");
}

// At (2, 8) only k = 2 data shards can be lost, so the test factor of
// restore is 1 + 2/2 + 0.5, not 1 + 6/2 + 0.5.
#[test]
fn test_measure_check_limit_of_restore_uses_min_of_k_and_n_minus_k() {
    let over = limit(2, 8, "restore-lost") + 1;
    let out = check(&rows_with(2, 8, "restore-lost", over, 2 * over));
    assert_fails(&out, "(2,8) restore-lost: the Rust maximum");
    assert_fails(&out, "is above the limit");
}

#[test]
fn test_measure_check_refuses_a_rust_maximum_that_is_not_below_go() {
    let rust = limit(3, 5, "verify") - 10;
    for go in [rust, rust - 1] {
        let rows = rows_with(3, 5, "verify", rust, go);
        assert_fails(&check(&rows), "(3,5) verify: the Rust maximum");
        assert_fails(&check(&rows), "is not below the Go maximum");
    }
}

#[test]
fn test_measure_check_fails_closed_on_bad_rows() {
    assert_fails(&check(""), "no row in");
    assert_fails(&check("3 5 split 100 1 2 0.1\n"), "want 8 fields");
    assert_fails(&check("3 5 split 100 1 2 0.1 0.2 9\n"), "want 8 fields");
    assert_fails(&check("3 5 split 100 x 2 0.1 0.2\n"), "x is not a number");
    assert_fails(
        &check("3 5 split 0 1 2 0.1 0.2\n"),
        "the ciphertext length is 0",
    );
    assert_fails(&check("3 5 join 100 1 2 0.1 0.2\n"), "unknown run join");
}

// Each pair of a geometry and a run needs exactly one row. A measurement
// that lost a run or a geometry fails, and a second row of one run fails.
#[test]
fn test_measure_check_refuses_a_missing_row() {
    let rows = passing_rows();
    for (index, line) in rows.lines().enumerate() {
        let fields: Vec<&str> = line.split(' ').collect();
        let without: String = rows
            .lines()
            .enumerate()
            .filter(|(other, _)| *other != index)
            .map(|(_, kept)| format!("{kept}\n"))
            .collect();
        let want = format!("no row of ({},{}) {}", fields[0], fields[1], fields[2]);
        assert_fails(&check(&without), &want);
    }
}

#[test]
fn test_measure_check_refuses_a_duplicate_row() {
    let bound = limit(2, 8, "verify-lost");
    let rows = passing_rows() + &row(2, 8, "verify-lost", bound - 1, bound + 1);
    assert_fails(
        &check(&rows),
        "row 11: (2,8) verify-lost is a second row of the same run",
    );
}

#[test]
fn test_measure_check_refuses_a_row_of_another_geometry() {
    let bound = limit(4, 6, "split");
    let rows = passing_rows() + &row(4, 6, "split", bound - 1, bound + 1);
    assert_fails(
        &check(&rows),
        "row 11: (4,6) split is not a run of the measurement",
    );
}

/// Runs `scripts/measure.sh build-go` with `args`.
#[expect(
    clippy::disallowed_types,
    reason = "the test runs the measurement script"
)]
fn build_go(args: &[&Path]) -> Output {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/measure.sh");
    std::process::Command::new("bash")
        .arg(script)
        .arg("build-go")
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run bash")
}

// The mode build-go runs the build step of the measurement: the Go binary
// of legacy/ is built at the path of the argument, and it prints the Go
// version lines.
#[test]
#[expect(
    clippy::disallowed_types,
    reason = "the test runs the Go binary that the script built"
)]
fn test_measure_build_go_builds_the_go_binary_of_legacy() {
    let dir = ScratchDir::new("envelope-measure-build-go");
    let binary = dir.root().join("envelope-go");
    let out = build_go(&[&binary]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let version = std::process::Command::new(&binary)
        .arg("-version")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run the Go binary");
    let text = String::from_utf8_lossy(&version.stdout);
    assert!(text.starts_with("envelope "), "{text}");
    assert!(text.contains("\nfilippo.io/age v"), "{text}");
}

#[test]
fn test_measure_build_go_needs_one_path() {
    let out = build_go(&[]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("build-go needs one path"), "{stderr}");
}
