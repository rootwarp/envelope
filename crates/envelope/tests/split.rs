//! The command surface of `split` in the production table: the usage
//! errors, the rules of `(k, n)`, the help pages, and the call of the
//! pipeline.
//!
//! The tests call `run` in the process. Each expected text is the text of the
//! Go binary of this tree, except the layout changes of the help pages that
//! `known-differences.md` lists. A valid `-recipient` set with a file
//! identity gives the Go ErrNoPin text.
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

/// The page of `help split`: the Go page with one dash for each flag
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
   -identity FILE                           identity FILE from keygen
   -recipient string [ -recipient string ]  public age recipient
   -in FILE                                 input FILE
   -out DIR                                 output DIR
   -k int                                   shards needed to restore (default: 3)
   -n int                                   total shards (default: 5)
   -help, -h                                show help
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

    /// Asserts a failure of the pipeline: exit code 1, nothing on stdout
    /// and exactly `text` on stderr.
    fn assert_failure(&self, name: &str, text: &str) {
        assert_eq!(self.code, EXIT_FAILURE, "{name}: {self:?}");
        assert!(
            self.stdout.is_empty(),
            "{name}: stdout {:?}",
            self.out_text()
        );
        assert_eq!(self.err_text(), format!("{text}\n"), "{name}");
    }

    /// Asserts a split of 5 shards to `out`: exit code 0, nothing on stdout
    /// and the two status lines on stderr.
    fn assert_split(&self, name: &str, out: &str) {
        assert_eq!(self.code, EXIT_OK, "{name}: {self:?}");
        assert!(self.stdout.is_empty(), "{name}: stdout");
        let text = self.err_text();
        let (encrypted, wrote) = text.split_once('\n').expect("two lines");
        assert!(
            encrypted.starts_with("encrypted ") && encrypted.ends_with(" bytes"),
            "{name}: {text:?}"
        );
        assert_eq!(wrote, format!("wrote 5 shards to {out}\n"), "{name}");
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

/// A scratch directory with a new identity `id.txt` and an input
/// `in.bin` of 32 bytes. `-out` is `shards`, which no run may make.
struct RecipientDir {
    dir: ScratchDir,
}

impl RecipientDir {
    fn new() -> RecipientDir {
        let dir = ScratchDir::new("envelope-split-recipient");
        let id = dir.root().join("id.txt");
        let keygen = run(&["keygen", "-out", id.to_str().expect("UTF-8")]);
        assert_eq!(keygen.code, EXIT_OK, "keygen: {keygen:?}");
        fs::write(dir.root().join("in.bin"), [7u8; 32]).expect("write the input");
        RecipientDir { dir }
    }

    fn path(&self, name: &str) -> String {
        self.dir
            .root()
            .join(name)
            .to_str()
            .expect("UTF-8")
            .to_owned()
    }

    /// The recipient string of `id.txt`.
    fn recipient(&self) -> String {
        let out = run(&["recipient", "-identity", &self.path("id.txt")]);
        assert_eq!(out.code, EXIT_OK, "recipient: {out:?}");
        out.out_text().trim_end().to_owned()
    }

    /// Runs `split -identity <identity> -in in.bin -out shards` and `extra`.
    fn split(&self, identity: &str, extra: &[&str]) -> Outcome {
        let (identity, input, out) = (
            self.path(identity),
            self.path("in.bin"),
            self.path("shards"),
        );
        let mut list = vec!["split", "-identity", &identity, "-in", &input, "-out", &out];
        list.extend_from_slice(extra);
        run(&list)
    }

    /// Asserts that the directory still holds only `id.txt` and `in.bin`,
    /// and that the input did not change.
    fn assert_unchanged(&self, name: &str) {
        let mut names: Vec<String> = fs::read_dir(self.dir.root())
            .expect("read the directory")
            .map(|entry| {
                entry
                    .expect("read an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        assert_eq!(names, ["id.txt", "in.bin"], "{name}: split made a file");
        assert_eq!(
            fs::read(self.dir.root().join("in.bin")).expect("read the input"),
            [7u8; 32],
            "{name}"
        );
    }
}

// Ported from cmd/envelope/split_test.go TestSplitNonRecipientUsage and
// TestSplitPassphraseRecipientUsage: a -recipient string that is not a
// recipient is a usage error that names -recipient and quotes the string,
// with the usage line of split. -out is not made. The Go binary gives each
// text. A plugin recipient gets the same prefix, with the reason of this
// build (known-differences.md).
#[test]
fn test_split_bad_recipient_is_a_usage_error() {
    let dir = RecipientDir::new();
    let valid = dir.recipient();
    let plugin = "age1envfixture1qy94xp7l";
    let plugin_reason = format!(
        "-recipient: not an age recipient: \"{plugin}\": this build has no plugin support \
         (use envelope-legacy)"
    );
    let rows: Vec<(Vec<&str>, String)> = vec![
        (
            vec!["-recipient", "not-a-recipient"],
            r#"-recipient: not an age recipient: "not-a-recipient""#.to_owned(),
        ),
        (
            vec!["-recipient", "correct horse battery staple"],
            r#"-recipient: not an age recipient: "correct horse battery staple""#.to_owned(),
        ),
        (
            vec!["--recipient=bogus"],
            r#"-recipient: not an age recipient: "bogus""#.to_owned(),
        ),
        (
            vec!["-recipient", &valid, "-recipient", "bogus"],
            r#"-recipient: not an age recipient: "bogus""#.to_owned(),
        ),
        (
            vec!["-recipient", " bogus\t"],
            r#"-recipient: not an age recipient: "bogus""#.to_owned(),
        ),
        (vec!["-recipient", plugin], plugin_reason),
    ];
    for (extra, reason) in rows {
        let name = format!("{extra:?}");
        dir.split("id.txt", &extra).assert_usage(&name, &reason);
        dir.assert_unchanged(&name);
    }
}

// A valid -recipient set with a file identity makes the split v2 (I-9), as
// in Go. The payload is encrypted, -out is made, and the pin is needed: a
// file identity has none, so the split gives the Go ErrNoPin text, exit
// code 1, and an empty -out with mode 0700. A hybrid recipient is the same.
#[test]
fn test_split_valid_recipient_with_a_file_identity_gives_err_no_pin() {
    let dir = RecipientDir::new();
    let valid = dir.recipient();
    let other = "age1u9u7dcqgefh2vn8hjwnly22nhz9v3493wcrkn0dfphnnz4u8w4wqecvtaj";
    let hybrid = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/v2-hybrid/pq.recipient.txt"),
    )
    .expect("read the hybrid recipient");
    for extra in [
        vec!["-recipient", hybrid.trim_end()],
        vec!["-recipient", valid.as_str()],
        vec!["-recipient", other],
        vec![
            "-recipient",
            &valid,
            "--recipient",
            other,
            "-recipient",
            &valid,
        ],
    ] {
        let name = format!("{extra:?}");
        dir.split("id.txt", &extra).assert_failure(
            &name,
            "no identity bundle in this run; create one with envelope bind",
        );
        let shards = dir.path("shards");
        assert_eq!(
            fs::read_dir(&shards).expect("-out was made").count(),
            0,
            "{name}: a file in -out"
        );
        fs::remove_dir(&shards).expect("remove -out");
        dir.assert_unchanged(&name);
    }
}

/// The Go text of a mixed recipient set: the label error of age v1.3.1.
const MIXED: &str = "incompatible recipients: can't mix post-quantum and classic recipients, or \
                     the file would be vulnerable to quantum computers";

// A mixed -recipient set, in each order: the Go text, exit code 1 and no
// usage line, as in Go. Go makes -out before the encrypt refuses the set.
// The port makes no file (known-differences.md). A string that is not a
// recipient wins over the mixed set, with the usage error.
#[test]
fn test_split_refuses_a_mixed_recipient_set() {
    let dir = RecipientDir::new();
    let valid = dir.recipient();
    let hybrid = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/v2-hybrid/pq.recipient.txt"),
    )
    .expect("read the hybrid recipient");
    let hybrid = hybrid.trim_end();
    for extra in [
        vec!["-recipient", &valid, "-recipient", hybrid],
        vec!["-recipient", hybrid, "--recipient", &valid],
    ] {
        let name = format!("{:?}", &extra[..2]);
        dir.split("id.txt", &extra).assert_failure(&name, MIXED);
        dir.assert_unchanged(&name);
    }
    dir.split(
        "id.txt",
        &[
            "-recipient",
            &valid,
            "-recipient",
            hybrid,
            "-recipient",
            "bogus",
        ],
    )
    .assert_usage("bogus", r#"-recipient: not an age recipient: "bogus""#);
    dir.assert_unchanged("bogus");
}

// The identity file is read and parsed before the -recipient strings, as in
// Go: an absent, empty or invalid identity file gives its own text and exit
// code 1, not the usage error. The Go binary gives each text.
#[test]
fn test_split_reads_the_identity_before_the_recipients() {
    let dir = RecipientDir::new();
    let missing = dir.path("missing.txt");
    dir.split("missing.txt", &["-recipient", "bogus"])
        .assert_failure(
            "missing identity",
            &format!("open {missing}: no such file or directory"),
        );
    dir.assert_unchanged("missing identity");
    // The parse of the identity file also comes first: an empty file and a
    // line that is not an identity give the Go text and exit code 1, not the
    // usage error of the recipient.
    for (name, content, text) in [
        (
            "empty.txt",
            "",
            "identity file must contain exactly one identity",
        ),
        (
            "comment.txt",
            "# only a comment\n\n",
            "identity file must contain exactly one identity",
        ),
        ("bad.txt", "garbage\n", "identity file is invalid"),
    ] {
        let path = dir.dir.root().join(name);
        fs::write(&path, content).expect("write the identity file");
        let out = dir.split(name, &["-recipient", "bogus"]);
        fs::remove_file(&path).expect("remove the identity file");
        out.assert_failure(name, text);
        dir.assert_unchanged(name);
    }
}

// A valid command line calls the pipeline, which reads the identity first.
// The rows of the flag forms of TestUsageMatrix each give the Go text of the
// open of the absent identity, exit code 1, and no file.
#[test]
fn test_split_valid_command_lines_reach_the_pipeline() {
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
    let open = format!("open {}: no such file or directory", paths.identity);
    for extra in rows {
        run(&paths.split(extra)).assert_failure(&format!("{extra:?}"), &open);
    }
    run(&["split", "-identity=i", "--in", "x", "-out=o", "--"])
        .assert_failure("-- at the end", "open i: no such file or directory");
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
    for flag in ["-identity", "-recipient", "-in", "-out", "-k", "-n"] {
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

// A usage error of (k, n) changes no file, also when each path can be made
// or written: the identity and the input exist, and the parent of -out
// exists. Each run, in the process and as the built binary, leaves the
// names, the sizes, the modes and the bytes of the tree as they were. A
// valid command line adds only the shard set in -out: each file of the tree
// before the run stays as it was.
#[test]
fn test_split_usage_error_changes_no_file_and_split_adds_only_out() {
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
    let geometry: Vec<&str> = geometry.iter().map(String::as_str).collect();
    for (how, outcome) in [("run", run(&geometry)), ("binary", run_binary(&geometry))] {
        outcome.assert_usage(&format!("geometry ({how})"), "n must be greater than k");
        assert!(
            snapshot(scratch.root()) == before,
            "geometry ({how}): the tree changed"
        );
    }

    let valid = split(&[]);
    let valid: Vec<&str> = valid.iter().map(String::as_str).collect();
    let shards = Path::new(&out);
    for how in ["run", "binary"] {
        let outcome = if how == "run" {
            run(&valid)
        } else {
            run_binary(&valid)
        };
        outcome.assert_split(how, &out);
        let after = snapshot(scratch.root());
        let (new, old): (Vec<_>, Vec<_>) = after
            .into_iter()
            .partition(|entry| entry.path.starts_with("parent/shards"));
        let unchanged: Vec<_> = before
            .iter()
            .filter(|entry| entry.path != Path::new("parent"))
            .collect();
        let kept: Vec<_> = old
            .iter()
            .filter(|entry| entry.path != Path::new("parent"))
            .collect();
        assert!(kept == unchanged, "{how}: a file of the tree changed");
        assert_eq!(new.len(), 7, "{how}: -out and the six files of the set");
        fs::remove_dir_all(shards).expect("remove -out");
    }
}

/// `len` bytes that do not repeat in a short period, from a fixed seed.
fn opaque(len: usize) -> Vec<u8> {
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect()
}

/// A scratch directory with a new identity and an input of `len` bytes.
struct Round {
    dir: ScratchDir,
}

impl Round {
    fn new(len: usize) -> Round {
        let dir = ScratchDir::new("envelope-split-run");
        let round = Round { dir };
        let keygen = run(&["keygen", "-out", &round.path("identity.txt")]);
        assert_eq!(keygen.code, EXIT_OK, "keygen: {keygen:?}");
        fs::write(round.path("in.bin"), opaque(len)).expect("write the input");
        round
    }

    fn path(&self, name: &str) -> String {
        self.dir
            .root()
            .join(name)
            .to_str()
            .expect("UTF-8")
            .to_owned()
    }

    /// Splits the input into `out` with `extra`, and asserts a success.
    fn split(&self, out: &str, extra: &[&str]) -> Outcome {
        let (identity, input, out) = (
            self.path("identity.txt"),
            self.path("in.bin"),
            self.path(out),
        );
        let mut list = vec!["split", "-identity", &identity, "-in", &input, "-out", &out];
        list.extend_from_slice(extra);
        let outcome = run(&list);
        assert_eq!(outcome.code, EXIT_OK, "split: {outcome:?}");
        outcome
    }

    /// The number of shard files in `out`, and if it has the manifest.
    fn count(&self, out: &str) -> (usize, bool) {
        let names: Vec<String> = fs::read_dir(self.path(out))
            .expect("read -out")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        let shards = names
            .iter()
            .filter(|name| name.starts_with("shard-"))
            .count();
        (shards, names.iter().any(|name| name == "manifest.age"))
    }
}

// TestFlagSyntaxes: -flag v, -flag=v, --flag v and --flag=v give the same
// split, and the set restores the input.
#[test]
fn test_flag_syntaxes() {
    let round = Round::new(64);
    let (identity, input) = (round.path("identity.txt"), round.path("in.bin"));
    for (i, form) in ["-flag v", "-flag=v", "--flag v", "--flag=v"]
        .iter()
        .enumerate()
    {
        let (shards, out) = (
            round.path(&format!("shards-{i}")),
            round.path(&format!("out-{i}.bin")),
        );
        let flags = |pairs: &[(&str, &str)]| -> Vec<String> {
            let dashes = if form.starts_with("--") { "--" } else { "-" };
            pairs
                .iter()
                .flat_map(|(name, value)| {
                    if form.contains('=') {
                        vec![format!("{dashes}{name}={value}")]
                    } else {
                        vec![format!("{dashes}{name}"), (*value).to_owned()]
                    }
                })
                .collect()
        };
        let mut split = vec!["split".to_owned()];
        split.extend(flags(&[
            ("identity", &identity),
            ("in", &input),
            ("out", &shards),
            ("k", "4"),
            ("n", "6"),
        ]));
        let split: Vec<&str> = split.iter().map(String::as_str).collect();
        assert_eq!(run(&split).code, EXIT_OK, "{form}");
        assert_eq!(round.count(&format!("shards-{i}")), (6, true), "{form}");
        let mut restore = vec!["restore".to_owned()];
        restore.extend(flags(&[
            ("identity", &identity),
            ("in", &shards),
            ("out", &out),
        ]));
        let restore: Vec<&str> = restore.iter().map(String::as_str).collect();
        assert_eq!(run(&restore).code, EXIT_OK, "{form}");
        assert!(
            fs::read(&out).expect("read") == fs::read(&input).expect("read"),
            "{form}: the restored file differs"
        );
    }
}

// TestRunIsReentrant: a second run does not keep the -k and -n of the
// first run.
#[test]
fn test_run_is_reentrant() {
    let round = Round::new(32);
    round.split("first", &["-k", "4", "-n", "6"]);
    round.split("second", &[]);
    assert_eq!(round.count("first"), (6, true));
    assert_eq!(round.count("second"), (5, true));
}

/// A synthetic marker in the input. It is never a path or a usage text.
const PAYLOAD_MARK: &[u8] = b"PAYLOAD-MARK-5f3a9c-never-printed";

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

// TestStatusLinesPayloadFree and TestMarkerNeverReachesOutput: keygen,
// split and restore print the status lines on stderr and nothing on stdout,
// and no stream and no file of the set holds the marker of the input.
#[test]
fn test_status_lines_are_payload_free() {
    let round = Round::new(0);
    let mut input = opaque(4096);
    input[1024..1024 + PAYLOAD_MARK.len()].copy_from_slice(PAYLOAD_MARK);
    fs::write(round.path("in.bin"), &input).expect("write the input");
    let (identity, inp, shards, out) = (
        round.path("identity.txt"),
        round.path("in.bin"),
        round.path("shards"),
        round.path("out.bin"),
    );
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    for list in [
        &[
            "split",
            "-identity",
            &identity,
            "-in",
            &inp,
            "-out",
            &shards,
        ][..],
        &[
            "restore",
            "-identity",
            &identity,
            "-in",
            &shards,
            "-out",
            &out,
        ],
    ] {
        let outcome = run(list);
        assert_eq!(outcome.code, EXIT_OK, "{list:?}: {outcome:?}");
        stdout.extend(outcome.stdout);
        stderr.extend(outcome.stderr);
    }
    assert!(stdout.is_empty(), "a status line on stdout");
    assert!(!contains(&stderr, PAYLOAD_MARK), "the marker is on stderr");
    let stderr = String::from_utf8(stderr).expect("UTF-8");
    assert_eq!(
        stderr,
        format!("encrypted 4296 bytes\nwrote 5 shards to {shards}\nrestored 4096 bytes to {out}\n")
    );
    for entry in fs::read_dir(&shards).expect("read") {
        let path = entry.expect("an entry").path();
        assert!(
            !contains(&fs::read(&path).expect("read"), PAYLOAD_MARK),
            "the marker is in {}",
            path.display()
        );
    }
}

// TestStaleManifestMessage: the manifest of another split of the same input
// matches no shard, and restore gives the stale-manifest diagnosis.
#[test]
fn test_stale_manifest_message() {
    let round = Round::new(4096);
    round.split("a", &[]);
    round.split("b", &[]);
    fs::copy(round.path("a/manifest.age"), round.path("b/manifest.age"))
        .expect("copy the stale manifest");
    let outcome = run(&[
        "restore",
        "-identity",
        &round.path("identity.txt"),
        "-in",
        &round.path("b"),
        "-out",
        &round.path("out.bin"),
    ]);
    assert_eq!(outcome.code, EXIT_FAILURE, "{outcome:?}");
    let text = outcome.err_text();
    assert!(
        text.contains(
            "0 of 5 shards matched the manifest \u{2014} the manifest may not belong to this shard set."
        ),
        "{text}"
    );
    assert!(
        !text.to_lowercase().contains("all shards corrupt"),
        "{text}"
    );
}

// TestErrorPrintedOnce, the cases of split: each failure is printed one
// time on stderr and not on stdout.
#[test]
fn test_split_error_printed_once() {
    let round = Round::new(32);
    fs::create_dir(round.path("full")).expect("mkdir");
    fs::write(round.path("full/occupant"), b"x").expect("write");
    let (identity, input) = (round.path("identity.txt"), round.path("in.bin"));
    let (full, short, absent) = (
        round.path("full"),
        round.path("short"),
        round.path("absent.txt"),
    );
    let cases: [(&str, Vec<&str>); 3] = [
        (
            "output directory is not empty",
            vec![
                "split",
                "-identity",
                &identity,
                "-in",
                &input,
                "-out",
                &full,
            ],
        ),
        (
            "ciphertext is 232 bytes, shorter than k=255",
            vec![
                "split",
                "-identity",
                &identity,
                "-in",
                &input,
                "-out",
                &short,
                "-k",
                "255",
                "-n",
                "256",
            ],
        ),
        (
            "no such file or directory",
            vec!["split", "-identity", &absent, "-in", &input, "-out", &short],
        ),
    ];
    for (want, list) in &cases {
        let outcome = run(list);
        assert_eq!(outcome.code, EXIT_FAILURE, "{want}: {outcome:?}");
        assert!(outcome.stdout.is_empty(), "{want}: stdout");
        let text = outcome.err_text();
        assert_eq!(text.lines().count(), 1, "{want}: {text:?}");
        assert_eq!(text.matches(want).count(), 1, "{want}: {text:?}");
    }
}
