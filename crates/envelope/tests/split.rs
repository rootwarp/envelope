//! The command surface of `split` in the production table: the usage
//! errors, the rules of `(k, n)`, the help pages and the stub.
//!
//! The tests call `run` in the process. Each expected text is the text of the
//! Go binary of this tree, except the layout changes of the help pages and
//! the flag `-recipient` that `known-differences.md` lists.
//! `tests/acceptance.rs` has the acceptance tests of the command against the
//! built binary.

#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod common;

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use common::ScratchDir;
use sha2::{Digest, Sha256};

const EXIT_OK: i32 = 0;
const EXIT_FAILURE: i32 = 1;
const EXIT_USAGE: i32 = 2;

/// A synthetic argument: never a path and never a usage substring, so an echo
/// is obvious. The Go tests use the same marker.
const USAGE_MARK: &str = "MARKERxyzzy";

const USAGE_SPLIT: &str =
    "envelope split   -identity identity.txt -in secret.bin -out shards/ [-k 3] [-n 5]";

/// The text of the stub.
const NOT_BUILT: &str = "split is not built yet";

/// The usage text of the production table at this phase.
const PRODUCTION_USAGE: &str = "\
envelope keygen  -out identity.txt
envelope split   -identity identity.txt -in secret.bin -out shards/ [-k 3] [-n 5]
envelope restore -identity identity.txt -in shards/ -out secret.bin
envelope verify -identity identity.txt -in shards/
envelope recipient -identity identity.txt
envelope help [command]
envelope -version
";

/// The page of `help split`. The Go page also has the row of `-recipient`
/// (`known-differences.md`).
const SPLIT_PAGE: &str = "\
NAME:
   envelope split - encrypt a file and write n shards

USAGE:
   envelope split   -identity identity.txt -in secret.bin -out shards/ [-k 3] [-n 5]

DESCRIPTION:
   Protects -in using the identity from keygen, or a bundle from bind.
   Optional -recipient replaces the recorded recipient set for this split only; it never rewrites the bundle.
   Constraint: 1 ≤ k < n ≤ 256. -out must be absent or empty; created 0700 if absent.
   manifest.age is written last. A directory without it is an incomplete split — delete it and run again.

   Examples:
     envelope split -identity identity.txt -in secret.bin -out shards/ -k 3 -n 5
     envelope split -identity bundle.txt -in secret.bin -out shards/

OPTIONS:
   -identity FILE  identity FILE from keygen
   -in FILE        input FILE
   -out DIR        output DIR
   -k int          shards needed to restore (default: 3)
   -n int          total shards (default: 5)
   -help, -h       show help
";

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
            format!("{reason}\n{USAGE_SPLIT}\n"),
            "{name}"
        );
        assert!(
            !self.err_text().contains(USAGE_MARK),
            "{name}: marker echoed"
        );
    }

    /// Asserts the stub: exit code 1, nothing on stdout and exactly the
    /// text of the stub on stderr.
    fn assert_not_built(&self, name: &str) {
        assert_eq!(self.code, EXIT_FAILURE, "{name}: {self:?}");
        assert!(
            self.stdout.is_empty(),
            "{name}: stdout {:?}",
            self.out_text()
        );
        assert_eq!(self.err_text(), format!("{NOT_BUILT}\n"), "{name}");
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

/// Runs the production table.
fn run(list: &[&str]) -> Outcome {
    let args: Vec<OsString> = list.iter().map(OsString::from).collect();
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let code = envelope::run(&args, &mut stdout, &mut stderr, Arc::default());
    Outcome {
        code,
        stdout,
        stderr,
    }
}

/// A path in a directory under the temporary directory that no test makes.
/// The directory stays absent, because the tests that use it make no file.
fn absent_path(name: &str) -> PathBuf {
    std::env::temp_dir()
        .join(format!("envelope-split-surface-{}", std::process::id()))
        .join(name)
}

/// The paths of `-identity`, `-in` and `-out` in the absent directory.
struct Paths {
    identity: String,
    input: String,
    out: String,
}

impl Paths {
    fn new() -> Paths {
        let path = |name: &str| absent_path(name).to_str().expect("UTF-8").to_owned();
        Paths {
            identity: path("id.txt"),
            input: path("secret.bin"),
            out: path("shards"),
        }
    }

    /// The command line `split` with the three paths and `extra`.
    fn split<'a>(&'a self, extra: &[&'a str]) -> Vec<&'a str> {
        let mut list = vec![
            "split",
            "-identity",
            &self.identity,
            "-in",
            &self.input,
            "-out",
            &self.out,
        ];
        list.extend_from_slice(extra);
        list
    }
}

/// Asserts that no run made the absent directory or a path in it.
fn assert_no_file() {
    assert!(!absent_path("").exists(), "split made a file");
}

// The first acceptance criterion of the command surface: split -k 5 -n 3
// gives the Go usage error and exit code 2, and makes no directory.
#[test]
fn test_split_k_above_n_gives_the_go_usage_error_and_makes_no_directory() {
    let paths = Paths::new();
    run(&paths.split(&["-k", "5", "-n", "3"]))
        .assert_usage("split -k 5 -n 3", "n must be greater than k");
    assert!(!PathBuf::from(&paths.out).exists(), "split made -out");
    assert_no_file();
}

// Each rule of (k, n), in the Go order: k first, then n against k, then the
// upper limit of n. The Go binary of this tree gave each stderr. The rows of
// matrix_test.go TestUsageMatrix, main_test.go TestExitCodes and
// help_test.go TestUsageErrorNames ("split -k 0") are here. The check comes
// before the read of a path, so absent paths give the usage error.
#[test]
fn test_split_geometry_rules_are_usage_errors() {
    const K: &str = "k must be at least 1";
    const N: &str = "n must be greater than k";
    const MAX: &str = "n must not exceed 256";
    let paths = Paths::new();
    let rows: &[(&[&str], &str)] = &[
        (&["-k", "0"], K),
        (&["-k", "-1"], K),
        (&["-k", "0", "-n", "0"], K),
        (&["-k", "0", "-n", "300"], K),
        (&["-k", "-9223372036854775808"], K),
        (&["-k", "5", "-n", "3"], N),
        (&["--k=5", "--n=3"], N),
        (&["-n", "2", "-k", "3"], N),
        (&["-n", "3", "-k", "3"], N),
        (&["-n", "2"], N),
        (&["-n", "-5"], N),
        (&["-n", "-9223372036854775808"], N),
        (&["-k", "6"], N),
        (&["-k", "9223372036854775807"], N),
        (&["-k", "300", "-n", "257"], N),
        // The last value wins: k is 4.
        (&["-k", "2", "-k", "4", "-n", "3"], N),
        (&["-n", "257"], MAX),
        (&["-k", "3", "-n", "257"], MAX),
        (&["-k=1_0", "-n", "300"], MAX),
        (&["-k", "1", "-n", "9223372036854775807"], MAX),
        (&["-n", "0x101"], MAX),
    ];
    for (extra, reason) in rows {
        let list = paths.split(extra);
        run(&list).assert_usage(&format!("{extra:?}"), reason);
    }
    assert_no_file();
}

// A missing flag, an unknown flag, a value that is not valid and a positional
// argument come before the check of (k, n), as in the Go binary.
#[test]
fn test_split_parse_errors_come_before_the_geometry() {
    let paths = Paths::new();
    let rows: Vec<(Vec<&str>, &str)> = vec![
        (
            vec!["split", "-k", "5", "-n", "3"],
            r#"Required flags "identity, in, out" not set"#,
        ),
        (
            paths.split(&["-k", "5", "-n", "3", "-bogus"]),
            "flag provided but not defined: -bogus",
        ),
        (
            paths.split(&["-k", "5", "-n", "abc"]),
            r#"invalid value "abc" for flag -n: strconv.ParseInt: parsing "abc": invalid syntax"#,
        ),
        (
            paths.split(&["-k", "5", "-n", "3", USAGE_MARK]),
            "unexpected positional argument",
        ),
    ];
    for (list, reason) in rows {
        run(&list).assert_usage(&format!("{list:?}"), reason);
    }
    assert_no_file();
}

// Each row is a command line and the reason of the Go binary. The Go binary
// of this tree gave each stderr.
#[test]
fn test_split_usage_errors() {
    let empty =
        |flag: &str| format!(r#"invalid value "" for flag -{flag}: -{flag} must not be empty"#);
    let integer = |flag: &str, value: &str, cause: &str| {
        format!(
            r#"invalid value "{value}" for flag -{flag}: strconv.ParseInt: parsing "{value}": {cause}"#
        )
    };
    let positional = "unexpected positional argument".to_owned();
    let paths = Paths::new();
    let rows: Vec<(Vec<&str>, String)> = vec![
        // The missing flags, in the order of the table.
        (
            vec!["split"],
            r#"Required flags "identity, in, out" not set"#.into(),
        ),
        (
            vec!["split", "extra"],
            r#"Required flags "identity, in, out" not set"#.into(),
        ),
        (
            vec!["split", "-identity", "id"],
            r#"Required flags "in, out" not set"#.into(),
        ),
        (
            vec!["split", "-identity", "id", "-in", "x"],
            r#"Required flag "out" not set"#.into(),
        ),
        (
            vec!["split", "-in", "x", "-out", "o"],
            r#"Required flag "identity" not set"#.into(),
        ),
        (
            vec!["split", "-identity", "id", "-out", "o", "-k", "3"],
            r#"Required flag "in" not set"#.into(),
        ),
        (
            vec!["split", "--", "-identity", "x"],
            r#"Required flags "identity, in, out" not set"#.into(),
        ),
        // An empty value.
        (
            vec!["split", "-identity", "", "-in", "x", "-out", "o"],
            empty("identity"),
        ),
        (
            vec!["split", "-identity", "id", "-in", "", "-out", "o"],
            empty("in"),
        ),
        (
            vec!["split", "-identity", "id", "-in", "x", "-out="],
            empty("out"),
        ),
        // A value that is not an integer.
        (
            paths.split(&["-k", "abc"]),
            integer("k", "abc", "invalid syntax"),
        ),
        (
            paths.split(&["-n", "abc"]),
            integer("n", "abc", "invalid syntax"),
        ),
        (
            paths.split(&["-k", "1.5"]),
            integer("k", "1.5", "invalid syntax"),
        ),
        (paths.split(&["-k="]), integer("k", "", "invalid syntax")),
        (paths.split(&["-n", ""]), integer("n", "", "invalid syntax")),
        (
            paths.split(&["-n", " 4"]),
            integer("n", " 4", "invalid syntax"),
        ),
        (
            paths.split(&["-n", "99999999999999999999"]),
            integer("n", "99999999999999999999", "value out of range"),
        ),
        // A flag with no value.
        (paths.split(&["-k"]), "flag needs an argument: -k".into()),
        (paths.split(&["-n"]), "flag needs an argument: -n".into()),
        // An unknown flag.
        (
            paths.split(&["-kn", "3"]),
            "flag provided but not defined: -kn".into(),
        ),
        (
            vec!["split", "-version"],
            "flag provided but not defined: -version".into(),
        ),
        (
            vec!["split", "-bogus", "-h"],
            "flag provided but not defined: -bogus".into(),
        ),
        // A positional argument.
        (paths.split(&[USAGE_MARK]), positional.clone()),
        (paths.split(&["--", USAGE_MARK]), positional.clone()),
        (paths.split(&["h"]), positional.clone()),
        (
            [&["split", USAGE_MARK][..], &paths.split(&[])[1..]].concat(),
            positional,
        ),
    ];
    for (list, reason) in rows {
        run(&list).assert_usage(&format!("{list:?}"), &reason);
    }
    assert_no_file();
}

// The flag -recipient comes with the bundles. Until then, the parser does
// not know the flag (known-differences.md). The Go binary accepts it.
#[test]
fn test_split_has_no_recipient_flag_yet() {
    let paths = Paths::new();
    for extra in [&["-recipient", "age1x"][..], &["--recipient=age1x"]] {
        run(&paths.split(extra)).assert_usage(
            &format!("{extra:?}"),
            "flag provided but not defined: -recipient",
        );
    }
    assert_no_file();
}

// A valid command line calls the stub of the pipeline: exit code 1, the text
// of the stub, and no file. The rows of the flag forms of TestUsageMatrix
// (exit code 0 in the Go binary) give the stub here.
#[test]
fn test_split_is_not_built_yet() {
    let paths = Paths::new();
    let rows: &[&[&str]] = &[
        &[],
        &["-k", "3", "-n", "5"],
        &["-k=4", "-n=6"],
        &["--k", "4", "--n", "6"],
        &["--k=4", "--n=6"],
        &["-k", "4", "-k", "2"],
        &["-k", "0x3", "-n", "0o5"],
        &["-k", "+3"],
        &["-k", "1_0", "-n", "11"],
        &["-k", "1", "-n", "256"],
        &["-k", "255", "-n", "256"],
        &["-n", "4"],
    ];
    for extra in rows {
        run(&paths.split(extra)).assert_not_built(&format!("{extra:?}"));
    }
    run(&["split", "-identity=i", "--in", "x", "-out=o", "--"]).assert_not_built("-- at the end");
    assert_no_file();
}

#[test]
fn test_help_split() {
    for list in [
        &["help", "split"][..],
        &["h", "split"],
        &["split", "-h"],
        &["split", "-help"],
        &["split", "--help"],
        &["-h", "split"],
        &["split", "-h", "-bogus"],
        &["split", "-identity", "id", "-in", "x", "-h", "-bogus"],
        &["split", "-k", "5", "-n", "3", "-h"],
    ] {
        assert_eq!(
            run(list).help_page(&format!("{list:?}")),
            SPLIT_PAGE,
            "{list:?}"
        );
    }
}

// Ported from cmd/envelope/matrix_test.go: "split -h unknown (marker)". The
// topic is not a command, so the run gives the usage text and exit code 2.
#[test]
fn test_split_help_with_an_unknown_topic_gives_the_usage_text() {
    let out = run(&["split", "-h", USAGE_MARK]);
    assert_eq!(out.code, EXIT_USAGE, "{out:?}");
    assert!(out.stdout.is_empty(), "stdout {:?}", out.out_text());
    assert_eq!(out.err_text(), PRODUCTION_USAGE);
}

#[test]
fn test_root_help_lists_split() {
    let want = "\
NAME:
   envelope - encrypt one file with age, then Reed-Solomon it into n shards

USAGE:
   envelope keygen  -out identity.txt
   envelope split   -identity identity.txt -in secret.bin -out shards/ [-k 3] [-n 5]
   envelope restore -identity identity.txt -in shards/ -out secret.bin
   envelope verify -identity identity.txt -in shards/
   envelope recipient -identity identity.txt
   envelope help [command]
   envelope -version

COMMANDS:
   help, h    show help for envelope or one command
   keygen     create an identity file
   split      encrypt a file and write n shards
   restore    restore a file from k shards
   verify     check whether a shard set would restore
   recipient  print the public recipient of an identity file

GLOBAL OPTIONS:
   -version   print version and dependency pins
   -help, -h  show help
";
    for list in [&["help"][..], &["-h"], &["--help"]] {
        assert_eq!(run(list).help_page(&format!("{list:?}")), want, "{list:?}");
    }
}

// Ported from cmd/envelope/help_test.go: the case "splt" of TestSuggestion,
// and more typos. The Go binary gives each suggestion.
#[test]
fn test_suggestion() {
    for (list, reason) in [
        (&[][..], None),
        (&["spl"], Some(r#"did you mean "split"?"#)),
        (&["splt"], Some(r#"did you mean "split"?"#)),
        (&["spilt"], Some(r#"did you mean "split"?"#)),
        (&["Split"], Some(r#"did you mean "split"?"#)),
        (&["splits"], Some(r#"did you mean "split"?"#)),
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

// Ported from cmd/envelope/main_test.go: the split case of
// TestHelpMatchesContract, and from help_test.go: the split case of
// TestHelpContent.
#[test]
fn test_help_content() {
    let page = run(&["split", "-h"]).help_page("split -h");
    assert!(
        page.lines().any(|line| line.trim() == USAGE_SPLIT),
        "split: help missing contract line {USAGE_SPLIT:?}"
    );
    for flag in ["-identity", "-in", "-out", "-k", "-n"] {
        assert!(page.contains(flag), "split: help missing flag {flag}");
    }
    for text in [
        "(default: 3)",
        "(default: 5)",
        "1 ≤ k < n ≤ 256",
        "absent or empty",
        "written last",
        "-recipient",
        "Examples:",
    ] {
        assert!(page.contains(text), "split -h missing {text:?}");
    }
    assert!(!page.contains("COMMANDS:"));
}

// Ported from cmd/envelope/parity_test.go: the split case of
// TestHelpDoesNotAct. Help does not call the handler, so no file is made.
#[test]
fn test_help_does_not_act() {
    let paths = Paths::new();
    let page = run(&paths.split(&["-h"])).help_page("split -h");
    assert_eq!(page, SPLIT_PAGE);
    assert_no_file();
}

/// One entry of a tree snapshot: the relative path, the mode, the size and
/// the SHA-256 of a file. The snapshot holds no byte of a file, so a failed
/// assertion cannot print an identity line.
#[derive(Debug, PartialEq, Eq)]
struct TreeEntry {
    path: PathBuf,
    mode: u32,
    size: u64,
    sha256: Option<Vec<u8>>,
}

/// Each entry under `root`, in path order.
fn snapshot(root: &Path) -> Vec<TreeEntry> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        let meta = fs::symlink_metadata(&path).expect("stat an entry");
        if meta.is_dir() {
            for entry in fs::read_dir(&path).expect("read a directory") {
                stack.push(entry.expect("read an entry").path());
            }
        }
        out.push(TreeEntry {
            path: path
                .strip_prefix(root)
                .expect("under the root")
                .to_path_buf(),
            mode: meta.mode(),
            size: meta.len(),
            sha256: meta
                .is_file()
                .then(|| Sha256::digest(fs::read(&path).expect("read a file")).to_vec()),
        });
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// Runs the built binary with `list`, with stdin from /dev/null.
#[expect(clippy::disallowed_types, reason = "the test runs the built binary")]
fn run_binary(list: &[&str]) -> Outcome {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_envelope"))
        .args(list)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run the envelope binary");
    Outcome {
        code: out.status.code().expect("an exit code"),
        stdout: out.stdout,
        stderr: out.stderr,
    }
}

// A usage error of (k, n) and the stub change no file, also when each path
// can be made or written: the identity and the input exist, and the parent
// of -out exists. Each run, in the process and as the built binary, leaves
// the names, the sizes, the modes and the bytes of the tree as they were.
// The pipeline of split replaces the stub, so the issue that builds it
// changes the stub case of this test.
#[test]
fn test_split_usage_error_and_stub_change_no_file() {
    let scratch = ScratchDir::new("envelope-split-snapshot");
    let path = |name: &str| {
        scratch
            .root()
            .join(name)
            .to_str()
            .expect("UTF-8")
            .to_owned()
    };
    let (identity, input, parent, out) = (
        path("id.txt"),
        path("secret.bin"),
        path("parent"),
        path("parent/shards"),
    );
    let keygen = run(&["keygen", "-out", &identity]);
    assert_eq!(keygen.code, EXIT_OK, "keygen: {keygen:?}");
    fs::write(&input, b"the input of split\n").expect("write the input");
    fs::create_dir(&parent).expect("create the parent of -out");
    let before = snapshot(scratch.root());
    assert_eq!(before.len(), 4, "the tree of the test");

    let split = |extra: &[&'static str]| -> Vec<String> {
        let mut list = ["split", "-identity", &identity, "-in", &input, "-out", &out]
            .map(str::to_owned)
            .to_vec();
        list.extend(extra.iter().map(|word| (*word).to_owned()));
        list
    };
    let geometry = split(&["-k", "5", "-n", "3"]);
    let stub = split(&[]);
    for (name, list) in [("geometry", &geometry), ("stub", &stub)] {
        let list: Vec<&str> = list.iter().map(String::as_str).collect();
        for (how, outcome) in [("run", run(&list)), ("binary", run_binary(&list))] {
            let name = format!("{name} ({how})");
            if list.contains(&"-k") {
                outcome.assert_usage(&name, "n must be greater than k");
            } else {
                outcome.assert_not_built(&name);
            }
            assert!(
                snapshot(scratch.root()) == before,
                "{name}: the tree changed"
            );
        }
    }
}
