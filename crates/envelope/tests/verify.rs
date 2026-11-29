//! The command surface of `verify` in the production table: the usage
//! errors, the help pages, the report on stdout, the exit codes and the
//! errors on stderr.
//!
//! The tests call `run` in the process. Each expected text is the text of the
//! Go binary of this tree, except the layout changes of the help pages that
//! `known-differences.md` lists. `tests/acceptance.rs` has the acceptance
//! tests of the command against the built binary.

#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod common;

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use common::ScratchDir;

const EXIT_OK: i32 = 0;
const EXIT_FAILURE: i32 = 1;
const EXIT_USAGE: i32 = 2;

/// A synthetic argument: never a path and never a usage substring, so an echo
/// is obvious. The Go tests use the same marker.
const USAGE_MARK: &str = "MARKERxyzzy";

const USAGE_VERIFY: &str = "envelope verify -identity identity.txt -in shards/";

/// The usage text of the production table: the Go constant `usageAll`.
const PRODUCTION_USAGE: &str = "\
envelope keygen  -out identity.txt
envelope bind    -identity stub.txt -recipient age1... -out bundle.txt
envelope bind    -bundle bundle.txt -add-recipient age1...
envelope bind    -bundle bundle.txt -replace-identity stub.txt
envelope split   -identity identity.txt -in secret.bin -out shards/ [-k 3] [-n 5]
envelope restore -identity identity.txt -in shards/ -out secret.bin
envelope verify -identity identity.txt -in shards/
envelope recipient -identity identity.txt
envelope help [command]
envelope completion bash|zsh|fish
envelope -version
";

/// The page of `help verify`.
const VERIFY_PAGE: &str = "\
NAME:
   envelope verify - check whether a shard set would restore

USAGE:
   envelope verify -identity identity.txt -in shards/

DESCRIPTION:
   Checks whether a shard set would restore, without writing a file.
   healthy and degraded exit 0; damaged and unrestorable exit 1 with the report still on stdout.
   The identity is required because the manifest is encrypted. -in is not modified.
   -identity may be repeated. Identities are tried in the order given.
   -in may be repeated. Directories are searched in the order given; the first usable copy of each shard wins. A manifest is needed in at least one of them.
   restore stops at the first usable copy of each shard, so checking every stored copy is what verify is for.

   Examples:
     envelope verify -identity identity.txt -in shards/
     envelope verify -identity identity.txt -in /mnt/a -in /mnt/b -in /mnt/c

OPTIONS:
   -identity FILE [ -identity FILE ]  identity FILE from keygen
   -in DIR [ -in DIR ]                shard DIR
   -help, -h                          show help
";

/// The report of a healthy geometry fixture of `(3, 5)`. The Go binary of
/// this tree printed it for `fixtures/geometry/3-5`.
const HEALTHY_3_5: &str = "\
manifest ok: k=3 n=5
shard-00 ok
shard-01 ok
shard-02 ok
shard-03 ok
shard-04 ok
usable 5 of 5, need 3
payload ok: 1237 bytes
result: healthy
";

const DEGRADED_3_5: &str = "\
manifest ok: k=3 n=5
shard-00 ok
shard-01 ok
shard-02 ok
shard-03 missing
shard-04 missing
usable 3 of 5, need 3
payload ok: 1237 bytes
result: degraded
";

const DAMAGED_3_5: &str = "\
manifest ok: k=3 n=5
shard-00 ok
shard-01 missing
shard-02 corrupt
shard-03 ok
shard-04 ok
usable 3 of 5, need 3
payload ok: 1237 bytes
result: damaged
";

const TOO_FEW_3_5: &str = "\
manifest ok: k=3 n=5
shard-00 missing
shard-01 missing
shard-02 missing
shard-03 ok
shard-04 ok
usable 2 of 5, need 3
payload skipped
result: unrestorable
";

const STALE_3_5: &str = "\
manifest ok: k=3 n=5
shard-00 corrupt
shard-01 corrupt
shard-02 corrupt
shard-03 corrupt
shard-04 corrupt
usable 0 of 5, need 3
payload skipped
result: unrestorable
";

/// The text of Go `ErrDamaged`.
const DAMAGED: &str = "shard set is damaged: at least one shard failed its digest";

/// The streams and the exit code of one run.
#[derive(Debug)]
struct Outcome {
    code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl Outcome {
    fn out_text(&self) -> String {
        String::from_utf8(self.stdout.clone()).expect("stdout is UTF-8")
    }

    fn err_text(&self) -> String {
        String::from_utf8(self.stderr.clone()).expect("stderr is UTF-8")
    }

    /// Asserts a usage error: exit code 2, nothing on stdout, exactly the
    /// reason line and the contract on stderr, and no echo of the marker.
    fn assert_usage(&self, name: &str, reason: &str) {
        assert_eq!(self.code, EXIT_USAGE, "{name}: {self:?}");
        assert!(
            self.stdout.is_empty(),
            "{name}: stdout {:?}",
            self.out_text()
        );
        assert_eq!(
            self.err_text(),
            format!("{reason}\n{USAGE_VERIFY}\n"),
            "{name}"
        );
        assert!(
            !self.err_text().contains(USAGE_MARK),
            "{name}: marker echoed"
        );
    }

    /// Asserts a failure with exit code 1, nothing on stdout and exactly
    /// `line` on stderr.
    fn assert_failure(&self, name: &str, line: &str) {
        assert_eq!(self.code, EXIT_FAILURE, "{name}: {self:?}");
        assert!(
            self.stdout.is_empty(),
            "{name}: stdout {:?}",
            self.out_text()
        );
        assert_eq!(self.err_text(), format!("{line}\n"), "{name}");
    }

    /// Asserts a help page: exit code 0, a page on stdout and an empty
    /// stderr. Gives the page.
    fn help_page(&self, name: &str) -> String {
        assert_eq!(self.code, EXIT_OK, "{name}: {self:?}");
        assert!(
            self.stderr.is_empty(),
            "{name}: stderr {:?}",
            self.err_text()
        );
        let page = self.out_text();
        assert!(page.starts_with("NAME:\n"), "{name}: not a page: {page:?}");
        page
    }
}

/// Runs the production table with the token `cancel`.
fn run_with(list: &[&str], stdout: &mut dyn Write, cancel: bool) -> (i32, Vec<u8>) {
    let args: Vec<OsString> = list.iter().map(OsString::from).collect();
    let mut stderr = Vec::new();
    let code = envelope::run(
        &args,
        stdout,
        &mut stderr,
        envelope::Signals::new(Arc::new(AtomicBool::new(cancel))),
    );
    (code, stderr)
}

/// Runs the production table.
fn run(list: &[&str]) -> Outcome {
    let mut stdout = Vec::new();
    let (code, stderr) = run_with(list, &mut stdout, false);
    let out = Outcome {
        code,
        stdout,
        stderr,
    };
    for stream in [&out.stdout, &out.stderr] {
        let upper = String::from_utf8_lossy(stream).to_ascii_uppercase();
        assert!(
            !upper.contains("AGE-SECRET-KEY-"),
            "a stream holds the identity prefix"
        );
    }
    out
}

/// A path in a directory under the temporary directory that no test makes.
/// The directory stays absent, because the tests that use it make no file.
fn absent_path(name: &str) -> PathBuf {
    std::env::temp_dir()
        .join(format!("envelope-verify-surface-{}", std::process::id()))
        .join(name)
}

// The first acceptance criterion of the command surface: verify with no
// flag gives the Go usage error and exit code 2.
#[test]
fn test_verify_with_no_flag_gives_the_go_usage_error() {
    run(&["verify"]).assert_usage("verify", r#"Required flags "identity, in" not set"#);
}

// Each row is a command line and the reason of the Go binary. The Go binary
// of this tree gave each stderr. The rows of matrix_test.go, indir_test.go
// (TestEmptyInFlag) and identity_test.go (TestEmptyIdentityFlag) are here.
#[test]
fn test_verify_usage_errors() {
    let empty =
        |flag: &str| format!(r#"invalid value "" for flag -{flag}: -{flag} must not be empty"#);
    let positional = "unexpected positional argument".to_owned();
    let rows: Vec<(&[&str], String)> = vec![
        (
            &["verify"],
            r#"Required flags "identity, in" not set"#.into(),
        ),
        (
            &["verify", "extra"],
            r#"Required flags "identity, in" not set"#.into(),
        ),
        (
            &["verify", "-identity", "id"],
            r#"Required flag "in" not set"#.into(),
        ),
        (
            &["verify", "-in", "shards"],
            r#"Required flag "identity" not set"#.into(),
        ),
        (&["verify", "-identity", "id", "-in", ""], empty("in")),
        (&["verify", "-identity", "id", "-in="], empty("in")),
        (
            &["verify", "-identity", "", "-in", "shards"],
            empty("identity"),
        ),
        (
            &["verify", "-identity", "id", "-in", "d", "-in", ""],
            empty("in"),
        ),
        (
            &["verify", "-identity", "id", "-in"],
            "flag needs an argument: -in".into(),
        ),
        (
            &["verify", "-identity", "id", "-in", "d", USAGE_MARK],
            positional.clone(),
        ),
        (
            &["verify", "-identity", "id", "-in", "d", "--", "x"],
            positional.clone(),
        ),
        (
            &[
                "verify",
                "-identity",
                "id",
                "-in",
                "a",
                "-in",
                "b",
                USAGE_MARK,
            ],
            positional,
        ),
        (
            &["verify", "-identity", "id", "-in", "d", "-k", "3"],
            "flag provided but not defined: -k".into(),
        ),
        (
            &["verify", "-identity", "id", "-in", "d", "-out", "o"],
            "flag provided but not defined: -out".into(),
        ),
    ];
    for (list, reason) in rows {
        run(list).assert_usage(&format!("{list:?}"), &reason);
    }
}

// The pipeline reads the manifest first: a valid command line with absent
// paths gives the Go text with the joined manifest path, exit code 1 and no
// report, and no file is made.
#[test]
fn test_verify_of_absent_paths_gives_no_manifest() {
    let path = |name: &str| absent_path(name).to_str().expect("UTF-8").to_owned();
    let (identity, shards) = (path("id.txt"), path("shards"));
    let manifest = format!("{shards}/manifest.age");
    for (list, manifest) in [
        (
            vec!["verify", "-identity", &identity, "-in", &shards],
            manifest.as_str(),
        ),
        (
            vec!["verify", "-identity", &identity, "-in", "a,b"],
            "a,b/manifest.age",
        ),
        (
            vec!["verify", "-identity=x", "-in=y/", "--"],
            "y/manifest.age",
        ),
    ] {
        run(&list).assert_failure(
            &format!("{list:?}"),
            &format!("no manifest.age in the shard directory: {manifest}"),
        );
    }
    assert!(!absent_path("").exists(), "verify made the directory");
}

// Each flag form of more than one -in reaches the pipeline of many
// directories. It checks each directory before any read.
#[test]
fn test_verify_from_many_directories_checks_each_directory() {
    let a = absent_path("a");
    let a = a.to_str().expect("UTF-8");
    let (in_a, in_b) = (format!("-in={a}"), format!("--in={a}"));
    for list in [
        &["verify", "-identity", "id", "-in", a, "-in", "b"][..],
        &["verify", "-identity", "id", &in_a, &in_b],
    ] {
        run(list).assert_failure(
            &format!("{list:?}"),
            &format!("-in {a}: stat {a}: no such file or directory"),
        );
    }
    assert!(!absent_path("").exists(), "verify made the directory");
}

#[test]
fn test_help_verify() {
    for list in [
        &["help", "verify"][..],
        &["h", "verify"],
        &["verify", "-h"],
        &["verify", "-help"],
        &["verify", "--help"],
        &["-h", "verify"],
        &["verify", "-h", "extra", "-bogus"],
        &["verify", "-identity", "id", "-h", "-bogus"],
    ] {
        assert_eq!(
            run(list).help_page(&format!("{list:?}")),
            VERIFY_PAGE,
            "{list:?}"
        );
    }
    run(&["verify", "-bogus", "-h"])
        .assert_usage("verify -bogus -h", "flag provided but not defined: -bogus");
}

#[test]
fn test_root_help_lists_verify() {
    let page = run(&["help"]).help_page("help");
    assert!(
        page.contains("   envelope verify -identity identity.txt -in shards/\n"),
        "{page}"
    );
    assert!(
        page.contains(
            "   restore     restore a file from k shards\n   \
             verify      check whether a shard set would restore\n   \
             recipient   print the public recipient of an identity file\n"
        ),
        "{page}"
    );
}

// The usage text of a run with no command has the verify line, and a typo
// of verify gives the suggestion of the Go binary.
#[test]
fn test_suggestion() {
    for (list, reason) in [
        (&[][..], None),
        (&["verfy"], Some(r#"did you mean "verify"?"#)),
        (&["verifyy"], Some(r#"did you mean "verify"?"#)),
    ] {
        let out = run(list);
        assert_eq!(out.code, EXIT_USAGE, "{list:?}");
        assert!(out.stdout.is_empty(), "{list:?}");
        let want = match reason {
            Some(reason) => format!("{reason}\n{PRODUCTION_USAGE}"),
            None => PRODUCTION_USAGE.to_owned(),
        };
        assert_eq!(out.err_text(), want, "{list:?}");
    }
}

// Ported from cmd/envelope/indir_test.go: the verify case of
// TestRestoreHelpDescribesRepeatableIn, and TestVerifyHelpDescribesScanDepth.
#[test]
fn test_verify_help_describes_scan_depth() {
    let page = run(&["verify", "-h"]).help_page("verify -h");
    for text in [
        "repeated",
        "first usable copy",
        "-in /mnt/a -in /mnt/b -in /mnt/c",
        "restore stops",
        "checking every stored copy is what verify is for",
    ] {
        assert!(page.contains(text), "verify -h missing {text:?}");
    }
    assert!(!page.to_uppercase().contains("AGE-SECRET-KEY-"));
    for home in ["/Users/", "/home/"] {
        assert!(!page.contains(home), "verify -h contains {home:?}");
    }
    assert!(!page.contains("COMMANDS:"));
}

// Ported from cmd/envelope/parity_test.go: help does not call the handler.
#[test]
fn test_help_does_not_act() {
    let shards = absent_path("shards");
    let shards = shards.to_str().expect("UTF-8");
    let out = run(&["verify", "-identity", "id", "-in", shards, "-h"]);
    assert_eq!(out.help_page("verify -h"), VERIFY_PAGE);
    assert!(!absent_path("").exists());
}

/// A copy of the Go-written shard set `fixtures/<name>` in a scratch
/// directory: `shards/` and `id.txt`. The identity line is assembled at run
/// time.
struct Copied {
    dir: ScratchDir,
}

impl Copied {
    fn new(name: &str) -> Copied {
        Copied::into(name, "shards")
    }

    /// Copies the set into the shard directory `shards` of a new scratch
    /// directory.
    fn into(name: &str, shards: &str) -> Copied {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures")
            .join(name);
        let dir = ScratchDir::new("envelope-verify-run");
        let target = dir.root().join(shards);
        fs::create_dir(&target).expect("mkdir");
        for entry in fs::read_dir(&fixture).expect("read the fixture") {
            let entry = entry.expect("read an entry");
            let file = entry.file_name();
            let file = file.to_str().expect("UTF-8");
            if file == "manifest.age" || file.starts_with("shard-") {
                fs::copy(entry.path(), target.join(file)).expect("copy");
            }
        }
        let data = fs::read_to_string(fixture.join("identity.bech32data")).expect("read");
        let prefix = format!("{}{}", "AGE-SECRET-KEY-", 1);
        fs::write(
            dir.root().join("id.txt"),
            format!("{prefix}{}\n", data.trim_end()),
        )
        .expect("write the identity");
        Copied { dir }
    }

    fn path(&self, name: &str) -> String {
        self.dir
            .root()
            .join(name)
            .to_str()
            .expect("UTF-8")
            .to_owned()
    }

    fn args(&self) -> Vec<String> {
        ["verify", "-identity"]
            .iter()
            .map(|arg| (*arg).to_owned())
            .chain([self.path("id.txt"), "-in".to_owned(), self.path("shards")])
            .collect()
    }

    fn run(&self) -> Outcome {
        let args = self.args();
        let list: Vec<&str> = args.iter().map(String::as_str).collect();
        run(&list)
    }

    fn shard(&self, index: usize) -> PathBuf {
        self.dir
            .root()
            .join("shards")
            .join(format!("shard-{index:02}"))
    }

    fn remove(&self, index: usize) {
        fs::remove_file(self.shard(index)).expect("remove");
    }

    fn corrupt(&self, index: usize) {
        let mut bytes = fs::read(self.shard(index)).expect("read");
        bytes[0] ^= 1;
        fs::write(self.shard(index), bytes).expect("write");
    }
}

/// Asserts that the error line is the last line of stderr and is printed
/// one time. Go `assertErrorPrintedOnce` and `lastLine`.
fn assert_error_once(name: &str, out: &Outcome) {
    let stderr = out.err_text();
    let line = stderr.lines().last().expect("stderr empty");
    assert!(!line.is_empty(), "{name}");
    assert_eq!(stderr.matches(line).count(), 1, "{name}: {stderr:?}");
}

// TestVerifyReportGolden and TestVerifyExitCodes, with the geometry fixture
// of (3, 5). Each stdout is the stdout of the Go binary for the same set.
#[test]
fn test_verify_exit_codes() {
    let healthy = Copied::new("geometry/3-5");
    let degraded = Copied::new("geometry/3-5");
    degraded.remove(3);
    degraded.remove(4);
    let damaged = Copied::new("geometry/3-5");
    damaged.remove(1);
    damaged.corrupt(2);
    let too_few = Copied::new("geometry/3-5");
    (0..3).for_each(|i| too_few.remove(i));
    let stale = Copied::new("geometry/3-5");
    (0..5).for_each(|i| stale.corrupt(i));

    let out = healthy.run();
    assert_eq!(out.code, EXIT_OK, "healthy: {out:?}");
    assert_eq!(out.out_text(), HEALTHY_3_5);
    assert!(
        out.stderr.is_empty(),
        "healthy: stderr {:?}",
        out.err_text()
    );

    let out = degraded.run();
    assert_eq!(out.code, EXIT_OK, "degraded: {out:?}");
    assert_eq!(out.out_text(), DEGRADED_3_5);
    assert!(
        out.stderr.is_empty(),
        "degraded: stderr {:?}",
        out.err_text()
    );

    for (name, set, stdout, stderr) in [
        (
            "damaged",
            &damaged,
            DAMAGED_3_5,
            format!("failed digest at index 2\n{DAMAGED}\n"),
        ),
        (
            "unrestorable by count",
            &too_few,
            TOO_FEW_3_5,
            "need at least 3 usable shards, have 2\n".to_owned(),
        ),
        (
            "stale",
            &stale,
            STALE_3_5,
            "failed digest at index 0\nfailed digest at index 1\nfailed digest at index 2\n\
             failed digest at index 3\nfailed digest at index 4\n0 of 5 shards matched the \
             manifest \u{2014} the manifest may not belong to this shard set.: need at least \
             3 usable shards, have 0: no shard matched the manifest\n"
                .to_owned(),
        ),
    ] {
        let out = set.run();
        assert_eq!(out.code, EXIT_FAILURE, "{name}: {out:?}");
        assert_eq!(out.out_text(), stdout, "{name}");
        assert_eq!(out.err_text(), stderr, "{name}");
        assert_error_once(name, &out);
    }

    let no_manifest = Copied::new("geometry/3-5");
    fs::remove_file(no_manifest.dir.root().join("shards/manifest.age")).expect("remove");
    no_manifest.run().assert_failure(
        "no manifest",
        &format!(
            "no manifest.age in the shard directory: {}/manifest.age",
            no_manifest.path("shards")
        ),
    );

    let other = Copied::new("geometry/2-3");
    let args = [
        "verify",
        "-identity",
        &other.path("id.txt"),
        "-in",
        &healthy.path("shards"),
    ];
    run(&args).assert_failure(
        "wrong identity",
        &format!("no identity matched the file: {}", other.path("id.txt")),
    );
}

// The case "verify" of TestMultiIdentity, TestCommaDirectoryIsOneDirectory
// and TestTrailingSpaceDirectory: a second identity that does not match,
// a comma and a trailing space give the healthy report.
#[test]
fn test_verify_with_two_identities_and_plain_characters() {
    let set = Copied::new("geometry/3-5");
    let other = Copied::new("geometry/2-3");
    let out = run(&[
        "verify",
        "-identity",
        &other.path("id.txt"),
        "-identity",
        &set.path("id.txt"),
        "-in",
        &set.path("shards"),
    ]);
    assert_eq!(out.code, EXIT_OK, "{out:?}");
    assert_eq!(out.out_text(), HEALTHY_3_5);
    assert!(out.stderr.is_empty());

    for shards in ["a,b", "shards "] {
        let set = Copied::into("geometry/3-5", shards);
        let out = run(&[
            "verify",
            "-identity",
            &set.path("id.txt"),
            "-in",
            &set.path(shards),
        ]);
        assert_eq!(out.code, EXIT_OK, "{shards:?}: {out:?}");
        assert_eq!(out.out_text(), HEALTHY_3_5, "{shards:?}");
    }
}

// TestVerifyCancelled: a token that is set before the run gives no report,
// exit code 1 and the error one time.
#[test]
fn test_verify_cancelled_prints_no_report() {
    let set = Copied::new("geometry/3-5");
    let args = set.args();
    let list: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut stdout = Vec::new();
    let (code, stderr) = run_with(&list, &mut stdout, true);
    assert_eq!(code, EXIT_FAILURE);
    assert!(stdout.is_empty(), "a report after a cancel");
    let out = Outcome {
        code,
        stdout,
        stderr,
    };
    assert!(
        out.err_text().starts_with("context canceled"),
        "{:?}",
        out.err_text()
    );
    assert_error_once("cancel", &out);
}

/// A writer that refuses each write with the text of Go `io.ErrClosedPipe`.
struct ClosedPipe;

impl Write for ClosedPipe {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "io: read/write on closed pipe",
        ))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// TestVerifyReportsStdoutFailure, TestStdoutFailureExitsFailure and
// TestVerifyReportsOperationAndOutputFailure: a write failure of the report
// gives exit code 1. For a damaged set, the diagnosis comes before the
// write failure, and no error holds a line of the report.
#[test]
fn test_verify_reports_a_stdout_failure() {
    let set = Copied::new("geometry/3-5");
    let args = set.args();
    let list: Vec<&str> = args.iter().map(String::as_str).collect();
    let (code, stderr) = run_with(&list, &mut ClosedPipe, false);
    assert_eq!(code, EXIT_FAILURE);
    assert_eq!(stderr, b"io: read/write on closed pipe\n");

    set.remove(1);
    set.corrupt(2);
    let (code, stderr) = run_with(&list, &mut ClosedPipe, false);
    assert_eq!(code, EXIT_FAILURE);
    let stderr = String::from_utf8(stderr).expect("UTF-8");
    assert_eq!(
        stderr,
        format!("failed digest at index 2\n{DAMAGED}\nio: read/write on closed pipe\n")
    );
    assert!(!stderr.contains("manifest ok") && !stderr.contains("result:"));
}
