//! The command surface of `restore` in the production table: the usage
//! errors, the help pages, the flag forms and the first error of the pipeline.
//!
//! The tests call `run` in the process. Each expected text is the text of the
//! Go binary, except the layout changes of the help pages that
//! `known-differences.md` lists. `tests/acceptance.rs` has the acceptance
//! tests of the command against the built binary.

#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod common;

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use common::ScratchDir;

const EXIT_OK: i32 = 0;
const EXIT_FAILURE: i32 = 1;
const EXIT_USAGE: i32 = 2;

/// A synthetic argument: never a path and never a usage substring, so an echo
/// is obvious. The Go tests use the same marker.
const USAGE_MARK: &str = "MARKERxyzzy";

const USAGE_RESTORE: &str = "envelope restore -identity identity.txt -in shards/ -out secret.bin";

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

/// The page of `help restore`.
const RESTORE_PAGE: &str = "\
NAME:
   envelope restore - restore a file from k shards

USAGE:
   envelope restore -identity identity.txt -in shards/ -out secret.bin

DESCRIPTION:
   Restores a file from at least k shards and a manifest.age in -in.
   -identity may be repeated. Identities are tried in the order given.
   -in may be repeated. Directories are searched in the order given; the first usable copy of each shard wins. A manifest is needed in at least one of them.
   The result is mode 0600. An existing -out is overwritten.
   Only a leftover .partial blocks restore; an existing destination file is replaced without asking.

   Examples:
     envelope restore -identity identity.txt -in shards/ -out secret.bin
     envelope restore -identity identity.txt -in /mnt/a -in /mnt/b -in /mnt/c -out secret.bin

OPTIONS:
   -identity FILE [ -identity FILE ]  identity FILE from keygen
   -in DIR [ -in DIR ]                shard DIR
   -out FILE                          output FILE
   -help, -h                          show help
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
            format!("{reason}\n{USAGE_RESTORE}\n"),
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

/// Runs the production table.
fn run(list: &[&str]) -> Outcome {
    let args: Vec<OsString> = list.iter().map(OsString::from).collect();
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let code = envelope::run(
        &args,
        &mut stdout,
        &mut stderr,
        envelope::Signals::default(),
    );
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
        .join(format!("envelope-restore-surface-{}", std::process::id()))
        .join(name)
}

// The first acceptance criterion: restore with no flag gives the Go usage
// error and exit code 2.
#[test]
fn test_restore_with_no_flag_gives_the_go_usage_error() {
    let out = run(&["restore"]);
    assert_eq!(out.code, EXIT_USAGE, "{out:?}");
    assert!(out.stdout.is_empty(), "stdout {:?}", out.out_text());
    assert_eq!(
        out.err_text(),
        "Required flags \"identity, in, out\" not set\n\
         envelope restore -identity identity.txt -in shards/ -out secret.bin\n"
    );
}

// Each row is a command line and the reason of the Go binary. The Go binary
// of this tree gave each stderr.
#[test]
fn test_restore_usage_errors() {
    let empty =
        |flag: &str| format!(r#"invalid value "" for flag -{flag}: -{flag} must not be empty"#);
    let positional = "unexpected positional argument".to_owned();
    let rows: Vec<(&[&str], String)> = vec![
        // The missing flags, in the order of the table.
        (
            &["restore"],
            r#"Required flags "identity, in, out" not set"#.into(),
        ),
        (
            &["restore", "extra"],
            r#"Required flags "identity, in, out" not set"#.into(),
        ),
        (
            &["restore", "-identity", "id"],
            r#"Required flags "in, out" not set"#.into(),
        ),
        (
            &["restore", "-identity", "id", "-in", "d"],
            r#"Required flag "out" not set"#.into(),
        ),
        (
            &["restore", "-identity", "id", "-out", "o"],
            r#"Required flag "in" not set"#.into(),
        ),
        (
            &["restore", "-in", "d", "-out", "o"],
            r#"Required flag "identity" not set"#.into(),
        ),
        // An empty value.
        (
            &["restore", "-identity", "id", "-in", "", "-out", "o"],
            empty("in"),
        ),
        (
            &["restore", "-identity", "id", "-in=", "-out", "o"],
            empty("in"),
        ),
        (
            &["restore", "-identity", "", "-in", "d", "-out", "o"],
            empty("identity"),
        ),
        (
            &["restore", "-identity=", "-in", "d", "-out", "o"],
            empty("identity"),
        ),
        (
            &["restore", "-identity", "id", "-in", "d", "-out", ""],
            empty("out"),
        ),
        (
            &["restore", "-identity", "id", "-in", "d", "-out="],
            empty("out"),
        ),
        // An empty value after a value: the list refuses it too.
        (
            &[
                "restore",
                "-identity",
                "id",
                "-in",
                "d",
                "-in",
                "",
                "-out",
                "o",
            ],
            empty("in"),
        ),
        // A flag with no value.
        (
            &["restore", "-identity", "id", "-out", "o", "-in"],
            "flag needs an argument: -in".into(),
        ),
        (
            &["restore", "--identity"],
            "flag needs an argument: --identity".into(),
        ),
        // A positional argument.
        (
            &[
                "restore",
                "-identity",
                "id",
                "-in",
                "d",
                "-out",
                "o",
                USAGE_MARK,
            ],
            positional.clone(),
        ),
        (
            &[
                "restore",
                "-identity",
                "id",
                "-in",
                "d",
                "-out",
                "o",
                "--",
                "x",
            ],
            positional.clone(),
        ),
        (
            &[
                "restore",
                "-identity",
                "id",
                "-in",
                "d",
                "-out",
                "o",
                "help",
            ],
            positional.clone(),
        ),
        // An unknown flag.
        (
            &["restore", "-bogus"],
            "flag provided but not defined: -bogus".into(),
        ),
        (
            &[
                "restore",
                "-identity",
                "id",
                "-in",
                "d",
                "-out",
                "o",
                "-k",
                "3",
            ],
            "flag provided but not defined: -k".into(),
        ),
    ];
    for (list, reason) in rows {
        run(list).assert_usage(&format!("{list:?}"), &reason);
    }
}

// Ported from cmd/envelope/indir_test.go: the restore rows of
// TestEmptyInFlag.
#[test]
fn test_empty_in_flag() {
    let empty = r#"invalid value "" for flag -in: -in must not be empty"#;
    for (name, list, reason) in [
        (
            "restore -in empty",
            &["restore", "-identity", "id", "-in", "", "-out", "out"][..],
            empty,
        ),
        (
            "restore -in=",
            &["restore", "-identity", "id", "-in=", "-out", "out"],
            empty,
        ),
        (
            "restore missing -in",
            &["restore", "-identity", "id", "-out", "out"],
            r#"Required flag "in" not set"#,
        ),
        (
            "restore -in no value",
            &["restore", "-identity", "id", "-out", "out", "-in"],
            "flag needs an argument: -in",
        ),
    ] {
        run(list).assert_usage(name, reason);
    }
}

// Ported from cmd/envelope/indir_test.go: TestRepeatableInRejectsPositional.
// The usage error comes before the pipeline, so the refusal of many
// directories does not answer.
#[test]
fn test_repeatable_in_rejects_positional() {
    run(&[
        "restore",
        "-identity",
        "id",
        "-in",
        "a",
        "-in",
        "b",
        "-out",
        "o",
        USAGE_MARK,
    ])
    .assert_usage(
        "two -in and a positional argument",
        "unexpected positional argument",
    );
}

// The pipeline reads the manifest first: a valid command line with absent
// paths gives the Go text with the joined manifest path and exit code 1,
// and no file is made.
#[test]
fn test_restore_of_absent_paths_gives_no_manifest() {
    let path = |name: &str| absent_path(name).to_str().expect("UTF-8").to_owned();
    let (identity, shards, out) = (path("id.txt"), path("shards"), path("out.bin"));
    let manifest = format!("{shards}/manifest.age");
    let cases = [
        (
            vec![
                "restore",
                "-identity",
                &identity,
                "-in",
                &shards,
                "-out",
                &out,
            ],
            manifest.as_str(),
        ),
        (
            vec![
                "restore",
                "--identity",
                &identity,
                "-identity",
                &identity,
                "--in",
                &shards,
                "--out",
                &out,
            ],
            &manifest,
        ),
        // A comma is a plain character, so a,b is one directory.
        (
            vec![
                "restore",
                "-identity",
                &identity,
                "-in",
                "a,b",
                "-out",
                &out,
            ],
            "a,b/manifest.age",
        ),
        (
            vec!["restore", "-identity=x", "-in=y/", "-out=z", "--"],
            "y/manifest.age",
        ),
    ];
    for (list, manifest) in cases {
        run(&list).assert_failure(
            &format!("{list:?}"),
            &format!("no manifest.age in the shard directory: {manifest}"),
        );
    }
    assert!(!absent_path("").exists(), "restore made the directory");
}

// Each flag form of more than one -in reaches the pipeline of many
// directories. It checks each directory before any read, and the first
// directory that does not exist gives the Go text of resolveInDirs.
#[test]
fn test_restore_from_many_directories_checks_each_directory() {
    let a = absent_path("a");
    let b = absent_path("b");
    let (a, b) = (a.to_str().expect("UTF-8"), b.to_str().expect("UTF-8"));
    let (in_a, in_b) = (format!("-in={a}"), format!("--in={a}"));
    for list in [
        &[
            "restore",
            "-identity",
            "id",
            "-in",
            a,
            "-in",
            b,
            "-out",
            "o",
        ][..],
        &["restore", "-identity", "id", &in_a, &in_b, "-out", "o"],
        &[
            "restore",
            "-identity",
            "id",
            "--in",
            a,
            "-in",
            b,
            "--in",
            "c",
            "-out",
            "o",
        ],
    ] {
        run(list).assert_failure(
            &format!("{list:?}"),
            &format!("-in {a}: stat {a}: no such file or directory"),
        );
    }
    assert!(!absent_path("").exists(), "restore made the directory");
}

#[test]
fn test_help_restore() {
    for list in [
        &["help", "restore"][..],
        &["h", "restore"],
        &["restore", "-h"],
        &["restore", "-help"],
        &["restore", "--help"],
        &["-h", "restore"],
        // Help before an argument or a parse error wins, as in the Go
        // binary.
        &["restore", "-h", "extra", "-bogus"],
        &["restore", "-h", ""],
        &["restore", "-identity", "id", "-h", "-bogus"],
    ] {
        assert_eq!(
            run(list).help_page(&format!("{list:?}")),
            RESTORE_PAGE,
            "{list:?}"
        );
    }
    // A parse error before the help flag gives the usage error.
    run(&["restore", "-bogus", "-h"])
        .assert_usage("restore -bogus -h", "flag provided but not defined: -bogus");
}

#[test]
fn test_root_help_lists_restore() {
    let want = "\
NAME:
   envelope - encrypt one file with age, then Reed-Solomon it into n shards

USAGE:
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

COMMANDS:
   help, h     show help for envelope or one command
   keygen      create an identity file
   bind        create or update an identity bundle
   split       encrypt a file and write n shards
   restore     restore a file from k shards
   verify      check whether a shard set would restore
   recipient   print the public recipient of an identity file
   completion  Output shell completion script for bash, zsh, or fish

GLOBAL OPTIONS:
   -version   print version and dependency pins
   -help, -h  show help
";
    for list in [&["help"][..], &["-h"], &["--help"]] {
        assert_eq!(run(list).help_page(&format!("{list:?}")), want, "{list:?}");
    }
}

// Ported from cmd/envelope/help_test.go: the case "restor" of
// TestSuggestion.
#[test]
fn test_suggestion() {
    for (list, reason) in [
        (&[][..], None),
        (&["restor"], Some(r#"did you mean "restore"?"#)),
        (&["restoer"], Some(r#"did you mean "restore"?"#)),
        (&["Restore"], Some(r#"did you mean "restore"?"#)),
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

// Ported from cmd/envelope/main_test.go: the restore case of
// TestHelpMatchesContract.
#[test]
fn test_help_matches_contract() {
    let page = run(&["restore", "-h"]).help_page("restore -h");
    assert!(
        page.lines().any(|line| line.trim() == USAGE_RESTORE),
        "restore: help missing contract line {USAGE_RESTORE:?}"
    );
    for flag in ["-identity", "-in", "-out"] {
        assert!(page.contains(flag), "restore: help missing flag {flag}");
    }
}

// Ported from cmd/envelope/help_test.go: the restore cases of
// TestHelpContent and TestRootHelpListsHelpOnce.
#[test]
fn test_help_content() {
    let page = run(&["restore", "--help"]).help_page("restore --help");
    for text in ["is overwritten", ".partial", "Examples:"] {
        assert!(
            page.contains(text),
            "restore --help missing {text:?}\n{page}"
        );
    }
    assert!(!page.contains("COMMANDS:"), "restore --help has COMMANDS:");
    assert!(
        !page.to_uppercase().contains("AGE-SECRET-KEY-"),
        "restore help contains identity material"
    );
}

// Ported from cmd/envelope/indir_test.go: the restore case of
// TestRestoreHelpDescribesRepeatableIn.
#[test]
fn test_restore_help_describes_repeatable_in() {
    let page = run(&["restore", "-h"]).help_page("restore -h");
    assert!(page.contains("repeated"), "restore -h missing repeated");
    assert!(
        page.contains("first usable copy"),
        "restore -h missing first-usable-wins sentence"
    );
    assert!(
        page.contains("-in /mnt/a -in /mnt/b -in /mnt/c"),
        "restore -h missing three-directory example"
    );
    assert!(
        !page.to_uppercase().contains("AGE-SECRET-KEY-"),
        "restore -h contains identity material"
    );
    for home in ["/Users/", "/home/"] {
        assert!(!page.contains(home), "restore -h contains {home:?}");
    }
}

// Ported from cmd/envelope/parity_test.go: the restore case of
// TestHelpDoesNotAct. Help does not call the handler, so no file is made.
#[test]
fn test_help_does_not_act() {
    let out = absent_path("o");
    let out = out.to_str().expect("the temporary path is UTF-8");
    let partial = format!("{out}.partial");
    run(&[
        "restore",
        "-identity",
        "id",
        "-in",
        "shards",
        "-out",
        out,
        "-h",
    ])
    .help_page("restore");
    assert!(!std::path::Path::new(out).exists(), "help made {out}");
    assert!(
        !std::path::Path::new(&partial).exists(),
        "help made {partial}"
    );
}

// Ported from cmd/envelope/matrix_test.go: the rows of restore.
#[test]
fn test_usage_matrix() {
    for list in [
        &["restore", "-h"][..],
        &["restore", "-help"],
        &["restore", "--help"],
    ] {
        let out = run(list);
        assert_eq!(out.code, EXIT_OK, "{list:?}: {out:?}");
        assert!(!out.stdout.is_empty(), "{list:?}: stdout empty");
        assert!(
            out.stderr.is_empty(),
            "{list:?}: stderr {:?}",
            out.err_text()
        );
    }
}

/// A copy of the Go-written shard set `fixtures/<name>` in a scratch
/// directory: `shards/`, `id.txt`, and the output path `out.bin`. The
/// identity line is assembled at run time.
struct Copied {
    dir: ScratchDir,
}

impl Copied {
    fn new(name: &str) -> Copied {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures")
            .join(name);
        let dir = ScratchDir::new("envelope-restore-run");
        let shards = dir.root().join("shards");
        fs::create_dir(&shards).expect("mkdir");
        for entry in fs::read_dir(&fixture).expect("read the fixture") {
            let entry = entry.expect("read an entry");
            let file = entry.file_name();
            let file = file.to_str().expect("UTF-8");
            if file == "manifest.age" || file.starts_with("shard-") {
                fs::copy(entry.path(), shards.join(file)).expect("copy");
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

    fn args(&self, identity: &str) -> Vec<String> {
        ["restore", "-identity", identity, "-in"]
            .iter()
            .map(|arg| (*arg).to_owned())
            .chain([self.path("shards"), "-out".to_owned(), self.path("out.bin")])
            .collect()
    }

    fn run(&self, identity: &str) -> Outcome {
        let args = self.args(identity);
        let list: Vec<&str> = args.iter().map(String::as_str).collect();
        run(&list)
    }

    fn shard(&self, index: usize) -> PathBuf {
        self.dir
            .root()
            .join("shards")
            .join(format!("shard-{index:02}"))
    }

    fn corrupt(&self, index: usize) {
        let mut bytes = fs::read(self.shard(index)).expect("read");
        bytes[0] ^= 1;
        fs::write(self.shard(index), bytes).expect("write");
    }
}

// The restore step of TestStatusLinesOnStderr: the status line is on
// stderr, and stdout is empty.
#[test]
fn test_status_line_on_stderr() {
    let set = Copied::new("geometry/3-5");
    let out = set.run(&set.path("id.txt"));
    assert_eq!(out.code, EXIT_OK, "{out:?}");
    assert!(out.stdout.is_empty(), "restore wrote on stdout");
    assert_eq!(
        out.err_text(),
        format!("restored 1237 bytes to {}\n", set.path("out.bin"))
    );
}

// The restore cases of TestErrorPrintedOnce and the case "wrong identity
// restore" of TestExitCodes: exit code 1, nothing on stdout, and the error
// line once on stderr.
#[test]
fn test_restore_error_printed_once() {
    let wrong = Copied::new("geometry/3-5");
    let other = Copied::new("geometry/2-3");
    let mac = Copied::new("malformed/manifest-mac-flipped");
    let no_manifest = Copied::new("geometry/3-5");
    fs::remove_file(no_manifest.dir.root().join("shards/manifest.age")).expect("remove");
    let stale = Copied::new("geometry/3-5");
    (0..5).for_each(|i| stale.corrupt(i));
    let too_few = Copied::new("geometry/3-5");
    (0..3).for_each(|i| fs::remove_file(too_few.shard(i)).expect("remove"));
    let partial = Copied::new("geometry/3-5");
    fs::write(partial.path("out.bin.partial"), [7u8; 32]).expect("write");
    let cases = [
        ("wrong identity", wrong.run(&other.path("id.txt"))),
        ("MAC mismatch", mac.run(&mac.path("id.txt"))),
        ("no manifest", no_manifest.run(&no_manifest.path("id.txt"))),
        ("stale manifest", stale.run(&stale.path("id.txt"))),
        ("too few shards", too_few.run(&too_few.path("id.txt"))),
        ("leftover .partial", partial.run(&partial.path("id.txt"))),
    ];
    for (name, out) in cases {
        assert_eq!(out.code, EXIT_FAILURE, "{name}: {out:?}");
        assert!(out.stdout.is_empty(), "{name}: stdout");
        let stderr = out.err_text();
        let line = stderr.lines().last().expect("stderr empty");
        assert!(!line.is_empty(), "{name}");
        assert_eq!(stderr.matches(line).count(), 1, "{name}: {stderr:?}");
    }
    assert!(!Path::new(&wrong.path("out.bin")).exists());
}
