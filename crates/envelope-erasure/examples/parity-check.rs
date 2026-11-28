//! Checks the parity shards of a shard set with the coder of
//! `envelope-erasure`, for the geometry sweep of `scripts/interop.sh matrix`.
//!
//! Usage: `parity-check <directory> <k> <n>`
//!
//! The program reads the files `shard-00` to `shard-<n-1>` of the
//! directory. It computes each parity shard `j`, `k <= j < n`, from the `k`
//! data shards, and compares the bytes with the file `shard-<j>`. The Go
//! binary writes the set, so the check finds each parity byte of the Rust
//! coder that differs from the Go coder. A shard file holds only the bytes
//! of its stripe, so the program does not read `manifest.age` and needs no
//! identity.
//!
//! On success, the program prints one line with the geometry, the number of
//! parity shards and the length of a shard. The exit code is 0 if each
//! parity shard is equal, 1 for a parity shard that differs or a read
//! error, and 2 for a usage error. The program starts no process (I-13).

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use envelope_erasure::Coder;

const USAGE: &str = "usage: parity-check <directory> <k> <n>";

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let (dir, k, n) = match parse_args(&args) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("parity-check: {message}");
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match read_set(&dir, n).and_then(|shards| check(k, n, &shards)) {
        Ok(checked) => {
            println!(
                "parity-check: ({k}, {n}): {} parity shards of {} bytes are equal",
                checked.parity_shards, checked.shard_len
            );
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("parity-check: {}: {message}", dir.display());
            ExitCode::FAILURE
        }
    }
}

/// The result of a check with no difference.
#[derive(Debug, PartialEq, Eq)]
struct Checked {
    /// The number of parity shards that the check compared: `n - k`.
    parity_shards: usize,
    /// The length of each shard in bytes.
    shard_len: usize,
}

/// Parses the directory, `k` and `n`. The geometry must be valid for the
/// coder.
fn parse_args(args: &[OsString]) -> Result<(PathBuf, usize, usize), String> {
    let [dir, k, n] = args else {
        return Err("3 arguments are necessary".to_owned());
    };
    let k = parse_count("k", k)?;
    let n = parse_count("n", n)?;
    envelope_erasure::validate(k, n).map_err(|e| e.to_string())?;
    Ok((PathBuf::from(dir), k, n))
}

/// Parses the shard count `name` from `value`.
fn parse_count(name: &str, value: &OsString) -> Result<usize, String> {
    let text = value.to_string_lossy();
    text.parse()
        .map_err(|_| format!("{name} is not a number: {text}"))
}

/// The file name of the shard of index `i`, as the Go binary writes it.
fn shard_name(i: usize) -> String {
    format!("shard-{i:02}")
}

/// Reads the `n` shard files of the directory `dir`, in index order.
fn read_set(dir: &Path, n: usize) -> Result<Vec<Vec<u8>>, String> {
    (0..n)
        .map(|i| {
            let name = shard_name(i);
            fs::read(dir.join(&name)).map_err(|e| format!("read {name}: {e}"))
        })
        .collect()
}

/// Computes each parity shard from the `k` data shards of `shards` and
/// compares it with the parity shard of `shards`. The error names the
/// first parity shard that differs and the first byte that differs.
fn check(k: usize, n: usize, shards: &[Vec<u8>]) -> Result<Checked, String> {
    if shards.len() != n {
        return Err(format!("{} shards for n = {n}", shards.len()));
    }
    let coder = Coder::new(k, n).map_err(|e| e.to_string())?;
    let shard_len = shards[0].len();
    if let Some(i) = shards.iter().position(|shard| shard.len() != shard_len) {
        return Err(format!("{} has a different length", shard_name(i)));
    }
    let data: Vec<&[u8]> = shards[..k].iter().map(Vec::as_slice).collect();
    let mut parity = vec![0; shard_len];
    for (j, written) in shards.iter().enumerate().skip(k) {
        coder
            .encode_row(j, &data, &mut parity)
            .map_err(|e| e.to_string())?;
        if let Some(offset) = parity.iter().zip(written).position(|(a, b)| a != b) {
            return Err(format!("{} differs at byte {offset}", shard_name(j)));
        }
    }
    Ok(Checked {
        parity_shards: n - k,
        shard_len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The directory of the Go-written v1 set of the geometry `name`.
    fn geometry(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/geometry")
            .join(name)
    }

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn test_check_go_written_sets_are_equal() {
        for (name, k, n) in [("3-5", 3, 5), ("1-256", 1, 256), ("255-256", 255, 256)] {
            let shards = read_set(&geometry(name), n).expect("read the fixture");
            let checked = check(k, n, &shards).expect("the Go parity is equal");
            assert_eq!(checked.parity_shards, n - k, "{name}");
            assert_eq!(checked.shard_len, shards[0].len(), "{name}");
            assert!(checked.shard_len > 0, "{name}");
        }
    }

    #[test]
    fn test_check_changed_parity_byte_names_shard_and_offset() {
        let mut shards = read_set(&geometry("3-5"), 5).expect("read the fixture");
        let last = shards[4].len() - 1;
        shards[4][last] ^= 0x01;
        let error = check(3, 5, &shards).expect_err("a changed parity byte");
        assert_eq!(error, format!("shard-04 differs at byte {last}"));
    }

    #[test]
    fn test_check_changed_first_parity_shard_is_found() {
        let mut shards = read_set(&geometry("3-5"), 5).expect("read the fixture");
        shards[3][0] ^= 0x80;
        let error = check(3, 5, &shards).expect_err("a changed parity byte");
        assert_eq!(error, "shard-03 differs at byte 0");
    }

    #[test]
    fn test_check_changed_data_byte_gives_a_parity_difference() {
        let mut shards = read_set(&geometry("3-5"), 5).expect("read the fixture");
        shards[1][7] ^= 0x10;
        let error = check(3, 5, &shards).expect_err("a changed data byte");
        assert_eq!(error, "shard-03 differs at byte 7");
    }

    #[test]
    fn test_check_shards_of_different_lengths_fail() {
        let mut shards = read_set(&geometry("3-5"), 5).expect("read the fixture");
        shards[2].pop();
        let error = check(3, 5, &shards).expect_err("a short shard");
        assert_eq!(error, "shard-02 has a different length");
    }

    #[test]
    fn test_check_wrong_number_of_shards_fails() {
        let shards = read_set(&geometry("3-5"), 5).expect("read the fixture");
        let error = check(3, 4, &shards).expect_err("five shards for n = 4");
        assert_eq!(error, "5 shards for n = 4");
    }

    #[test]
    fn test_read_set_missing_shard_names_the_file() {
        let error = read_set(&geometry("3-5"), 6).expect_err("no shard-05");
        assert!(error.starts_with("read shard-05: "), "{error}");
    }

    #[test]
    fn test_parse_args_valid_geometry_gives_the_values() {
        let parsed = parse_args(&args(&["dir", "3", "5"])).expect("valid arguments");
        assert_eq!(parsed, (PathBuf::from("dir"), 3, 5));
    }

    #[test]
    fn test_parse_args_bad_input_is_refused() {
        for (values, want) in [
            (&["dir", "3"][..], "3 arguments are necessary"),
            (&["dir", "3", "5", "x"][..], "3 arguments are necessary"),
            (&["dir", "three", "5"][..], "k is not a number: three"),
            (&["dir", "3", "-5"][..], "n is not a number: -5"),
            (&["dir", "5", "5"][..], "n must be greater than k"),
            (&["dir", "0", "5"][..], "k must be at least 1"),
            (&["dir", "1", "257"][..], "n must not exceed 256"),
        ] {
            let error = parse_args(&args(values)).expect_err("bad arguments");
            assert_eq!(error, want, "{values:?}");
        }
    }
}
