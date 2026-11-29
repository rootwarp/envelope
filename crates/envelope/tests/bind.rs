//! The command surface of `bind` in the production table: the mode
//! validation, the usage errors, the help pages, and the call of the
//! pipeline.
//!
//! The tests call `run` in the process. Each expected text is the text of the
//! Go binary of this tree, except the layout changes of the help pages that
//! `known-differences.md` lists. A valid command line reaches the pipeline.
//! `tests/acceptance.rs` has the acceptance tests of the command against the
//! built binary.

#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod common;

use std::ffi::OsString;
use std::fs;
use std::path::Path;

use common::ScratchDir;
use sha2::{Digest, Sha256};

const EXIT_FAILURE: i32 = 1;
const EXIT_OK: i32 = 0;
const EXIT_USAGE: i32 = 2;

/// A synthetic argument: never a path and never a usage substring, so an echo
/// is obvious. The Go tests use the same marker.
const USAGE_MARK: &str = "MARKERxyzzy";

/// The usage lines of the three modes. Go `usageBindCreate`,
/// `usageBindAdd` and `usageBindReplace`.
const USAGE_BIND_CREATE: &str =
    "envelope bind    -identity stub.txt -recipient age1... -out bundle.txt";
const USAGE_BIND_ADD: &str = "envelope bind    -bundle bundle.txt -add-recipient age1...";
const USAGE_BIND_REPLACE: &str = "envelope bind    -bundle bundle.txt -replace-identity stub.txt";

/// The contract of `bind`: the three usage lines. Go `usageBind`.
const USAGE_BIND: &str = "\
envelope bind    -identity stub.txt -recipient age1... -out bundle.txt
envelope bind    -bundle bundle.txt -add-recipient age1...
envelope bind    -bundle bundle.txt -replace-identity stub.txt";

/// The text of a mode conflict. Go `errBindFlags`.
const BIND_FLAGS: &str = "bind needs exactly one of -identity/-out, -bundle/-add-recipient, or \
                          -bundle/-replace-identity";

/// The Go text of a create with no recipient.
const NO_RECIPIENT: &str = "identity bundle requires at least one recipient: get the public \
                            recipient from the plugin's own listing";

/// The Go text of a bundle with no key id and no pin.
const BUNDLE_FIELD: &str = "identity bundle has an unknown or malformed field";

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

/// The page of `help bind`: the Go page with one dash for each flag
/// (`known-differences.md`).
const BIND_PAGE: &str = "\
NAME:
   envelope bind - create or update an identity bundle

USAGE:
   envelope bind    -identity stub.txt -recipient age1... -out bundle.txt
   envelope bind    -bundle bundle.txt -add-recipient age1...
   envelope bind    -bundle bundle.txt -replace-identity stub.txt

DESCRIPTION:
   Creates or updates an identity bundle. Bind creates no key material on a device: generate or import keys with the plugin itself, then pass the identity file it prints.

   Three modes; exactly one of:
     -identity FILE -recipient AGE1 -out FILE   create a bundle (0 plugin interactions; encryption is to recipient strings)
     -bundle FILE -add-recipient AGE1           re-wrap the same seed to more recipients (1 plugin interaction; never mints a seed)
     -bundle FILE -replace-identity FILE        swap identity lines; pin ciphertext copied verbatim (0 plugin interactions)

   -identity, -recipient, -add-recipient and -replace-identity may be repeated.
   Prints nothing on success. Create refuses to overwrite: identity file already exists (exit 1).
   A conflict or a missing pair is usage (exit 2).

   Examples:
     envelope bind -identity stub.txt -recipient age1... -out bundle.txt
     envelope bind -bundle bundle.txt -add-recipient age1...
     envelope bind -bundle bundle.txt -replace-identity stub.txt

OPTIONS:
   -identity FILE [ -identity FILE ]                  identity FILE
   -recipient string [ -recipient string ]            public age recipient
   -bundle FILE                                       identity bundle FILE
   -add-recipient string [ -add-recipient string ]    public age recipient to add
   -replace-identity FILE [ -replace-identity FILE ]  replacement identity FILE
   -out FILE                                          bundle FILE
   -help, -h                                          show help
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
    /// reason line and the contract of `bind` on stderr, and no echo of the
    /// marker.
    fn assert_usage(&self, name: &str, reason: &str) {
        assert_eq!(self.code, EXIT_USAGE, "{name}: {self:?}");
        assert!(
            self.stdout.is_empty(),
            "{name}: stdout {:?}",
            self.out_text()
        );
        assert_eq!(
            self.err_text(),
            format!("{reason}\n{USAGE_BIND}\n"),
            "{name}"
        );
        assert!(
            !self.err_text().contains(USAGE_MARK),
            "{name}: marker echoed"
        );
    }

    /// Asserts a failure: exit code 1, nothing on stdout and exactly `text`
    /// on stderr.
    fn assert_failure(&self, name: &str, text: &str) {
        assert_eq!(self.code, EXIT_FAILURE, "{name}: {self:?}");
        assert!(
            self.stdout.is_empty(),
            "{name}: stdout {:?}",
            self.out_text()
        );
        assert_eq!(self.err_text(), format!("{text}\n"), "{name}");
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

/// A scratch directory with a new identity `id.txt`, a second identity
/// `id2.txt`, a file `bundle.txt`, and the path `never.txt` that no run may
/// make. The recipient strings are syntactically valid: the mode check does
/// not parse them.
struct BindDir {
    dir: ScratchDir,
}

/// A valid X25519 recipient string: the recipient of
/// `fixtures/v1-shardset`.
const REC: &str = "age1ryawkwtyhajxra5j5fc9vptfmaaa24ew9fd84s29xzwmuer2y9usxlgw5s";

/// A second valid X25519 recipient string, of `fixtures/v2-native`.
const REC2: &str = "age1u9u7dcqgefh2vn8hjwnly22nhz9v3493wcrkn0dfphnnz4u8w4wqecvtaj";

/// The bytes of `bundle.txt`. No run may change them.
const BUNDLE_BYTES: &[u8] = b"# envelope-bundle: v1\n";

impl BindDir {
    fn new() -> BindDir {
        let dir = ScratchDir::new("envelope-bind-surface");
        for name in ["id.txt", "id2.txt"] {
            let path = dir.root().join(name);
            let out = run(&["keygen", "-out", path.to_str().expect("UTF-8")]);
            assert_eq!(out.code, EXIT_OK, "keygen: {out:?}");
        }
        fs::write(dir.root().join("bundle.txt"), BUNDLE_BYTES).expect("write the bundle");
        BindDir { dir }
    }

    fn path(&self, name: &str) -> String {
        self.dir
            .root()
            .join(name)
            .to_str()
            .expect("UTF-8")
            .to_owned()
    }

    /// The name and the SHA-256 of each file of the directory. The digests
    /// hold no byte of a file, so a failed assertion cannot print an
    /// identity line.
    fn files(&self) -> Vec<(String, Vec<u8>)> {
        let mut files: Vec<(String, Vec<u8>)> = fs::read_dir(self.dir.root())
            .expect("read the directory")
            .map(|entry| {
                let entry = entry.expect("read an entry");
                let name = entry.file_name().to_string_lossy().into_owned();
                let digest = Sha256::digest(fs::read(entry.path()).expect("read a file")).to_vec();
                (name, digest)
            })
            .collect();
        files.sort();
        files
    }

    fn root(&self) -> &Path {
        self.dir.root()
    }
}

// Ported from cmd/envelope/bind_test.go TestBindModeMatrix: the invalid
// rows, and more conflicts of the Go rule. Each one is a usage error with
// the Go text, and no file changes: -out is not made and the bundle keeps
// its bytes.
#[test]
fn test_bind_mode_conflicts_are_usage_errors() {
    let dir = BindDir::new();
    let (id, id2, bundle, out) = (
        dir.path("id.txt"),
        dir.path("id2.txt"),
        dir.path("bundle.txt"),
        dir.path("never.txt"),
    );
    let before = dir.files();
    let rows: Vec<(&str, Vec<&str>)> = vec![
        ("no flags", vec!["bind"]),
        (
            "out and bundle",
            vec!["bind", "-out", &out, "-bundle", &bundle, "-identity", &id],
        ),
        ("bundle neither modify", vec!["bind", "-bundle", &bundle]),
        (
            "add and replace",
            vec![
                "bind",
                "-bundle",
                &bundle,
                "-add-recipient",
                REC2,
                "-replace-identity",
                &id2,
            ],
        ),
        (
            "out with add-recipient",
            vec!["bind", "-out", &out, "-add-recipient", REC2],
        ),
        ("only out", vec!["bind", "-out", &out]),
        ("only identity", vec!["bind", "-identity", &id]),
        (
            "out identity bundle",
            vec!["bind", "-out", &out, "-identity", &id, "-bundle", &bundle],
        ),
        (
            "bundle add identity",
            vec![
                "bind",
                "-bundle",
                &bundle,
                "-add-recipient",
                REC2,
                "-identity",
                &id,
            ],
        ),
        (
            "bundle replace recipient",
            vec![
                "bind",
                "-bundle",
                &bundle,
                "-replace-identity",
                &id2,
                "-recipient",
                REC,
            ],
        ),
        (
            "bundle add recipient",
            vec![
                "bind",
                "-bundle",
                &bundle,
                "-add-recipient",
                REC2,
                "-recipient",
                REC,
            ],
        ),
        ("only recipient", vec!["bind", "-recipient", REC]),
        (
            "recipient and out",
            vec!["bind", "-recipient", REC, "-out", &out],
        ),
        (
            "identity and recipient",
            vec!["bind", "-identity", &id, "-recipient", REC],
        ),
        ("only add-recipient", vec!["bind", "-add-recipient", REC2]),
        (
            "only replace-identity",
            vec!["bind", "-replace-identity", &id2],
        ),
        (
            "create with replace-identity",
            vec![
                "bind",
                "-identity",
                &id,
                "-recipient",
                REC,
                "-out",
                &out,
                "-replace-identity",
                &id2,
            ],
        ),
        (
            "create with add-recipient",
            vec![
                "bind",
                "-identity",
                &id,
                "-recipient",
                REC,
                "-out",
                &out,
                "-add-recipient",
                REC2,
            ],
        ),
        (
            "replace with out",
            vec![
                "bind",
                "-bundle",
                &bundle,
                "-replace-identity",
                &id2,
                "-out",
                &out,
            ],
        ),
        (
            "all flags",
            vec![
                "bind",
                "-identity",
                &id,
                "-recipient",
                REC,
                "-bundle",
                &bundle,
                "-add-recipient",
                REC2,
                "-replace-identity",
                &id2,
                "-out",
                &out,
            ],
        ),
    ];
    for (name, list) in rows {
        run(&list).assert_usage(name, BIND_FLAGS);
        assert_eq!(dir.files(), before, "{name}: a file changed");
    }
    assert!(!dir.root().join("never.txt").exists(), "bind made -out");
}

// Ported from TestBindModeMatrix ("positional") and matrix_test.go
// TestUsageMatrix ("bind missing", "bind stray (marker)"): a positional
// argument is refused before the mode check, as the Go noArgs wrapper does.
#[test]
fn test_bind_positional_and_parse_errors_are_usage_errors() {
    let dir = BindDir::new();
    let (id, out) = (dir.path("id.txt"), dir.path("never.txt"));
    let before = dir.files();
    let positional = "unexpected positional argument";
    let rows: Vec<(Vec<&str>, String)> = vec![
        (vec!["bind", USAGE_MARK], positional.to_owned()),
        (
            vec![
                "bind",
                "-identity",
                &id,
                "-recipient",
                REC,
                "-out",
                &out,
                USAGE_MARK,
            ],
            positional.to_owned(),
        ),
        (
            vec!["bind", "-bogus"],
            "flag provided but not defined: -bogus".to_owned(),
        ),
        (
            vec!["bind", "-identity"],
            "flag needs an argument: -identity".to_owned(),
        ),
    ];
    for (list, reason) in rows {
        run(&list).assert_usage(&format!("{list:?}"), &reason);
    }
    assert_eq!(dir.files(), before, "a file changed");
}

// Ported from TestBindEmptyFlags, for each flag of bind and each form of an
// empty value. The Go binary gives each text.
#[test]
fn test_bind_empty_flags() {
    for flag in [
        "identity",
        "recipient",
        "bundle",
        "add-recipient",
        "replace-identity",
        "out",
    ] {
        let reason = format!(r#"invalid value "" for flag -{flag}: -{flag} must not be empty"#);
        let (dash, equals, double) = (
            format!("-{flag}"),
            format!("-{flag}="),
            format!("--{flag}="),
        );
        for list in [
            vec!["bind", dash.as_str(), ""],
            vec!["bind", equals.as_str()],
            vec!["bind", double.as_str()],
        ] {
            run(&list).assert_usage(&format!("{list:?}"), &reason);
        }
    }
}

// A command line of each mode passes the mode check and calls the pipeline.
// Each create with a recipient writes -out and prints nothing. Go treats
// create with no -recipient as create, and its pipeline refuses it. The
// bundle of the update modes has no key id and no pin, so the pipeline
// refuses it with the Go parse error, and no file changes.
// An identity file with a line that is not UTF-8: as in Go, a bad
// recipient string gives the usage error and exit code 2 first. With a
// valid recipient, the line gives `identity file is invalid` and exit code
// 1. The Go binary of this tree gave each stderr.
#[test]
fn test_bind_line_that_is_not_utf8_comes_after_the_recipients() {
    let dir = BindDir::new();
    let bad = dir.path("bad.txt");
    fs::write(&bad, b"\xff\n").expect("write the identity file");
    let out = dir.path("never.txt");
    run(&[
        "bind",
        "-identity",
        &bad,
        "-recipient",
        "bogus",
        "-out",
        &out,
    ])
    .assert_usage("bogus", r#"not an age recipient: "bogus""#);
    run(&["bind", "-identity", &bad, "-recipient", REC, "-out", &out])
        .assert_failure("valid", "identity file is invalid");
    assert!(!Path::new(&out).exists(), "bind made -out");
}

#[test]
fn test_bind_valid_modes_reach_the_pipeline() {
    let dir = BindDir::new();
    let (id, id2, bundle, out) = (
        dir.path("id.txt"),
        dir.path("id2.txt"),
        dir.path("bundle.txt"),
        dir.path("never.txt"),
    );
    let (identity_eq, out_eq) = (format!("--identity={id}"), format!("-out={out}"));
    let recipient_eq = format!("--recipient={REC}");
    let before = dir.files();
    let rows: Vec<(&str, Vec<&str>)> = vec![
        (
            "create",
            vec!["bind", "-identity", &id, "-recipient", REC, "-out", &out],
        ),
        (
            "create with two of each",
            vec![
                "bind",
                "-identity",
                &id,
                "-identity",
                &id2,
                "-recipient",
                REC,
                "--recipient",
                REC2,
                "-out",
                &out,
            ],
        ),
        (
            "create in the = forms",
            vec!["bind", &identity_eq, &recipient_eq, &out_eq],
        ),
        (
            "create with no recipient",
            vec!["bind", "-identity", &id, "-out", &out],
        ),
        (
            "add-recipient",
            vec!["bind", "-bundle", &bundle, "-add-recipient", REC2],
        ),
        (
            "add-recipient twice",
            vec![
                "bind",
                "-add-recipient",
                REC,
                "-bundle",
                &bundle,
                "-add-recipient",
                REC2,
            ],
        ),
        (
            "replace-identity",
            vec!["bind", "-bundle", &bundle, "-replace-identity", &id2],
        ),
        (
            "replace-identity twice",
            vec![
                "bind",
                "-replace-identity",
                &id,
                "-replace-identity",
                &id2,
                "-bundle",
                &bundle,
            ],
        ),
        (
            "-- at the end",
            vec!["bind", "-bundle", &bundle, "-replace-identity", &id2, "--"],
        ),
    ];
    for (name, list) in rows {
        let got = run(&list);
        if name.starts_with("create") && name != "create with no recipient" {
            assert_eq!(got.code, EXIT_OK, "{name}: {got:?}");
            assert!(got.stdout.is_empty() && got.stderr.is_empty(), "{name}");
            let made = fs::read_to_string(&out).expect("read -out");
            assert!(made.starts_with("# envelope-bundle: v1\n"), "{name}");
            fs::remove_file(&out).expect("remove -out");
        } else if name.starts_with("create") {
            got.assert_failure(name, NO_RECIPIENT);
        } else {
            got.assert_failure(name, BUNDLE_FIELD);
        }
        assert_eq!(dir.files(), before, "{name}: a file changed");
    }
}

/// The Go text of a mixed recipient set: the label error of age v1.3.1.
const MIXED: &str = "incompatible recipients: can't mix post-quantum and classic recipients, or \
                     the file would be vulnerable to quantum computers";

/// The hybrid recipient string of `fixtures/v2-hybrid`.
fn hybrid_recipient() -> String {
    fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/v2-hybrid/pq.recipient.txt"),
    )
    .expect("read the hybrid recipient")
    .trim_end()
    .to_owned()
}

// A mixed recipient set on bind -recipient and on bind -add-recipient, in
// each order: the Go text, exit code 1 and no usage line, as in Go. No file
// is made or changed. The Go binary gives each text.
#[test]
fn test_bind_refuses_a_mixed_recipient_set() {
    let dir = BindDir::new();
    let (id, out, bundle) = (
        dir.path("id.txt"),
        dir.path("never.txt"),
        dir.path("x25519.txt"),
    );
    // The bundle records the recipient of its identity, so the pin unwraps.
    let own = run(&["recipient", "-identity", &id]);
    assert_eq!(own.code, EXIT_OK, "recipient: {own:?}");
    let own = own.out_text().trim_end().to_owned();
    let made = run(&[
        "bind",
        "-identity",
        &id,
        "-recipient",
        &own,
        "-out",
        &bundle,
    ]);
    assert_eq!(made.code, EXIT_OK, "bind create: {made:?}");
    let hybrid = hybrid_recipient();
    let before = dir.files();
    let rows: Vec<(&str, Vec<&str>)> = vec![
        (
            "create, X25519 first",
            vec![
                "bind",
                "-identity",
                &id,
                "-recipient",
                REC,
                "-recipient",
                &hybrid,
                "-out",
                &out,
            ],
        ),
        (
            "create, hybrid first",
            vec![
                "bind",
                "-identity",
                &id,
                "-recipient",
                &hybrid,
                "-recipient",
                REC,
                "-out",
                &out,
            ],
        ),
        (
            "add-recipient",
            vec!["bind", "-bundle", &bundle, "-add-recipient", &hybrid],
        ),
        (
            "add-recipient, two",
            vec![
                "bind",
                "-bundle",
                &bundle,
                "-add-recipient",
                REC2,
                "-add-recipient",
                &hybrid,
            ],
        ),
    ];
    for (name, list) in rows {
        run(&list).assert_failure(name, MIXED);
        assert_eq!(dir.files(), before, "{name}: a file changed");
    }
}

#[test]
fn test_help_bind() {
    for list in [
        &["help", "bind"][..],
        &["h", "bind"],
        &["bind", "-h"],
        &["bind", "-help"],
        &["bind", "--help"],
        &["-h", "bind"],
        &["bind", "-h", "-bogus"],
        &["bind", "-bundle", "b", "-h", "-bogus"],
    ] {
        assert_eq!(
            run(list).help_page(&format!("{list:?}")),
            BIND_PAGE,
            "{list:?}"
        );
    }
}

// Ported from TestBindHelpDocumentsModes and help_test.go TestHelpContent
// ("bind"): the page documents the modes, and the root help lists bind and
// each of its usage lines.
#[test]
fn test_bind_help_documents_modes() {
    let page = run(&["help", "bind"]).help_page("help bind");
    for text in [
        "Three modes",
        "-add-recipient",
        "-replace-identity",
        "0 plugin interactions",
        "never mints a seed",
        "Examples:",
    ] {
        assert!(page.contains(text), "help bind missing {text:?}");
    }
    assert!(!page.contains("COMMANDS:"));
    let root = run(&["help"]).help_page("help");
    assert!(root.contains("bind"), "envelope help does not list bind");
    for line in [USAGE_BIND_CREATE, USAGE_BIND_ADD, USAGE_BIND_REPLACE] {
        assert!(
            root.lines().any(|got| got.trim() == line),
            "root help missing {line:?}"
        );
    }
    assert!(
        root.lines()
            .any(|line| line == "   bind        create or update an identity bundle"),
        "the COMMANDS row of bind"
    );
}

// Ported from parity_test.go TestHelpDoesNotAct ("bind"): -h prints help and
// does not call the handler, so no bundle is made.
#[test]
fn test_bind_help_does_not_act() {
    let dir = BindDir::new();
    let (id, out) = (dir.path("id.txt"), dir.path("bundle-new.txt"));
    let before = dir.files();
    run(&["bind", "-identity", &id, "-out", &out, "-h"]).help_page("bind -h");
    assert_eq!(dir.files(), before, "help made a file");
}

// The usage text lists the three lines of bind after keygen, in the Go
// order. The text is the Go constant usageAll.
#[test]
fn test_usage_text_lists_bind_in_the_go_order() {
    let out = run(&[]);
    assert_eq!(out.code, EXIT_USAGE, "{out:?}");
    assert!(out.stdout.is_empty());
    assert_eq!(out.err_text(), PRODUCTION_USAGE);
}

// Ported from help_test.go TestSuggestion: the typos of bind. The Go binary
// gives each suggestion.
#[test]
fn test_bind_suggestion() {
    for typo in ["bnd", "bin", "bindd", "Bind"] {
        let out = run(&[typo]);
        assert_eq!(out.code, EXIT_USAGE, "{typo}");
        assert!(out.stdout.is_empty(), "{typo}");
        assert_eq!(
            out.err_text(),
            format!("did you mean \"bind\"?\n{PRODUCTION_USAGE}"),
            "{typo}"
        );
    }
}
