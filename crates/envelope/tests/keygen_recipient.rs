//! The command surface of `keygen` and `recipient` in the production table:
//! the usage errors, the help pages and the flag forms that reach the
//! pipeline.
//!
//! The tests call `run` in the process. Each expected text is the text of the
//! Go binary, except the layout changes of the help pages that
//! `known-differences.md` lists. `tests/identity.rs` has the behaviour of the
//! two commands, and `tests/acceptance.rs` has their acceptance tests against
//! the built binary.

use std::ffi::OsString;
use std::path::PathBuf;

const EXIT_OK: i32 = 0;
const EXIT_USAGE: i32 = 2;

/// A synthetic argument: never a path and never a usage substring, so an echo
/// is obvious. The Go tests use the same marker.
const USAGE_MARK: &str = "MARKERxyzzy";

const USAGE_KEYGEN: &str = "envelope keygen  -out identity.txt";
const USAGE_RECIPIENT: &str = "envelope recipient -identity identity.txt";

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

/// The page of `help keygen`.
const KEYGEN_PAGE: &str = "\
NAME:
   envelope keygen - create an identity file

USAGE:
   envelope keygen  -out identity.txt

DESCRIPTION:
   Writes one native age identity line, mode 0600.
   Prints nothing on success and refuses to overwrite: identity file already exists (exit 1).
   Losing the identity is unrecoverable.

   Examples:
     envelope keygen -out identity.txt

OPTIONS:
   -out FILE  identity FILE
   -help, -h  show help
";

/// The page of `help recipient`.
const RECIPIENT_PAGE: &str = "\
NAME:
   envelope recipient - print the public recipient of an identity file

USAGE:
   envelope recipient -identity identity.txt

DESCRIPTION:
   Prints the public age1 recipient of -identity.
   A file identity prints one line. A bundle prints the recorded set, one per line, in bundle order.
   A plugin identity stub has no local recipient; record it with bind, or get it from the plugin's own listing.
   Never prints the secret key. The identity file is not modified.

   Examples:
     envelope recipient -identity identity.txt
     envelope recipient -identity bundle.txt

OPTIONS:
   -identity FILE  identity FILE from keygen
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
    fn assert_usage(&self, name: &str, reason: &str, contract: &str) {
        assert_eq!(self.code, EXIT_USAGE, "{name}: {self:?}");
        assert!(
            self.stdout.is_empty(),
            "{name}: stdout {:?}",
            self.out_text()
        );
        assert_eq!(self.err_text(), format!("{reason}\n{contract}\n"), "{name}");
        assert!(
            !self.err_text().contains(USAGE_MARK),
            "{name}: marker echoed"
        );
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
        .join(format!("envelope-keygen-recipient-{}", std::process::id()))
        .join(name)
}

#[test]
fn test_keygen_and_recipient_usage_errors() {
    let missing_out = r#"Required flag "out" not set"#;
    let missing_identity = r#"Required flag "identity" not set"#;
    let empty_out = r#"invalid value "" for flag -out: -out must not be empty"#;
    let empty_identity = r#"invalid value "" for flag -identity: -identity must not be empty"#;
    let positional = "unexpected positional argument";
    let rows: &[(&[&str], &str, &str)] = &[
        // A missing flag.
        (&["keygen"], missing_out, USAGE_KEYGEN),
        (&["keygen", "extra"], missing_out, USAGE_KEYGEN),
        (&["recipient"], missing_identity, USAGE_RECIPIENT),
        (&["recipient", "extra"], missing_identity, USAGE_RECIPIENT),
        // An empty value.
        (&["keygen", "-out="], empty_out, USAGE_KEYGEN),
        (&["keygen", "--out="], empty_out, USAGE_KEYGEN),
        (&["keygen", "-out", ""], empty_out, USAGE_KEYGEN),
        (
            &["recipient", "-identity="],
            empty_identity,
            USAGE_RECIPIENT,
        ),
        (
            &["recipient", "-identity", ""],
            empty_identity,
            USAGE_RECIPIENT,
        ),
        // A flag with no value.
        (
            &["keygen", "-out"],
            "flag needs an argument: -out",
            USAGE_KEYGEN,
        ),
        (
            &["recipient", "--identity"],
            "flag needs an argument: --identity",
            USAGE_RECIPIENT,
        ),
        // A positional argument.
        (&["keygen", "-out", "x", "extra"], positional, USAGE_KEYGEN),
        (&["keygen", "extra", "-out", "x"], positional, USAGE_KEYGEN),
        (&["keygen", "-out", "x", "help"], positional, USAGE_KEYGEN),
        (
            &["keygen", "-out", "x", USAGE_MARK],
            positional,
            USAGE_KEYGEN,
        ),
        (
            &["recipient", "-identity", "x", USAGE_MARK],
            positional,
            USAGE_RECIPIENT,
        ),
        (
            &["recipient", "-identity", "x", "--", "y"],
            positional,
            USAGE_RECIPIENT,
        ),
        // An unknown flag.
        (
            &["keygen", "-bogus"],
            "flag provided but not defined: -bogus",
            USAGE_KEYGEN,
        ),
        (
            &["keygen", "-identity", "x"],
            "flag provided but not defined: -identity",
            USAGE_KEYGEN,
        ),
        (
            &["recipient", "-out", "x"],
            "flag provided but not defined: -out",
            USAGE_RECIPIENT,
        ),
        (
            &["recipient", "-identity", "x", "-k", "3"],
            "flag provided but not defined: -k",
            USAGE_RECIPIENT,
        ),
    ];
    for (list, reason, contract) in rows {
        run(list).assert_usage(&format!("{list:?}"), reason, contract);
    }
}

#[test]
fn test_keygen_and_recipient_flag_forms_reach_the_pipeline() {
    let dir = std::env::temp_dir().join(format!(
        "envelope-keygen-recipient-forms-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create the directory");
    let path = |name: &str| dir.join(name).to_str().expect("UTF-8").to_owned();
    let (a, b, c, d) = (path("a.txt"), path("b.txt"), path("c.txt"), path("d.txt"));
    for list in [
        vec!["keygen", "-out", &a],
        vec!["keygen", "--out", &b],
        vec!["keygen", &format!("-out={c}"), "--"],
        vec!["keygen", &format!("--out={d}"), "--"],
    ] {
        let out = run(&list);
        assert_eq!(out.code, EXIT_OK, "{list:?}: {out:?}");
        assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{list:?}");
    }
    let first = run(&["recipient", "-identity", &a]);
    assert_eq!(first.code, EXIT_OK, "{first:?}");
    assert!(first.out_text().starts_with("age1"), "{first:?}");
    let second = run(&["recipient", &format!("--identity={a}"), "--"]);
    assert_eq!(second.stdout, first.stdout);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_help_keygen_and_help_recipient() {
    for (command, want) in [("keygen", KEYGEN_PAGE), ("recipient", RECIPIENT_PAGE)] {
        for list in [
            vec!["help", command],
            vec!["h", command],
            vec![command, "-h"],
            vec![command, "--help"],
            vec!["-h", command],
            // Help before an argument or a parse error wins, as in the Go
            // binary.
            vec![command, "-h", "extra", "-bogus"],
            vec![command, "-h", ""],
        ] {
            assert_eq!(run(&list).help_page(&format!("{list:?}")), want, "{list:?}");
        }
    }
    let help = run(&["help", "-h"]).help_page("help -h");
    assert_eq!(run(&["help", "-h", ""]).help_page("help -h ''"), help);
}

#[test]
fn test_root_help_lists_keygen_and_recipient() {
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
    assert_eq!(run(&["help"]).help_page("help"), want);
}

#[test]
fn test_root_usage_has_the_lines_of_keygen_and_recipient() {
    for (list, reason) in [
        (&[][..], None),
        (&[USAGE_MARK], None),
        (&["keygn"], Some(r#"did you mean "keygen"?"#)),
        (&["recipent"], Some(r#"did you mean "recipient"?"#)),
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

// Ported from cmd/envelope/recipient_test.go.
#[test]
fn test_recipient_help() {
    let out = run(&["recipient", "-h"]);
    let page = out.help_page("recipient -h");
    assert!(
        page.lines().any(|line| line.trim() == USAGE_RECIPIENT),
        "recipient -h missing contract line"
    );
}

// Ported from cmd/envelope/main_test.go: the keygen case of
// TestHelpMatchesContract, and a recipient case.
#[test]
fn test_help_matches_contract() {
    for (command, contract, flag) in [
        ("keygen", USAGE_KEYGEN, "-out"),
        ("recipient", USAGE_RECIPIENT, "-identity"),
    ] {
        let page = run(&[command, "-h"]).help_page(command);
        assert!(
            page.lines().any(|line| line.trim() == contract),
            "{command}: help missing contract line {contract:?}"
        );
        assert!(page.contains(flag), "{command}: help missing flag {flag}");
    }
}

// Ported from cmd/envelope/help_test.go: the keygen case of TestHelpContent,
// and the keygen case of TestRootHelpListsHelpOnce.
#[test]
fn test_help_content() {
    let page = run(&["keygen", "--help"]).help_page("keygen --help");
    for text in ["refuses to overwrite", "unrecoverable", "Examples:"] {
        assert!(
            page.contains(text),
            "keygen --help missing {text:?}\n{page}"
        );
    }
    for command in ["keygen", "recipient"] {
        let page = run(&[command, "--help"]).help_page(command);
        assert!(
            !page.contains("COMMANDS:"),
            "{command} --help has COMMANDS:"
        );
        assert!(
            !page.to_uppercase().contains("AGE-SECRET-KEY-"),
            "{command} help contains identity material"
        );
    }
}

// Ported from cmd/envelope/main_test.go: the cases "unknown flag", "missing
// required flag" and "explicit help" of TestExitCodes.
#[test]
fn test_exit_codes() {
    assert_eq!(run(&["keygen", "-bogus"]).code, EXIT_USAGE, "unknown flag");
    assert_eq!(run(&["keygen"]).code, EXIT_USAGE, "missing required flag");
    assert_eq!(run(&["keygen", "-h"]).code, EXIT_OK, "explicit help");
}

// Ported from cmd/envelope/parity_test.go: the keygen case of
// TestHelpDoesNotAct. Help does not call the handler, so no file is made.
#[test]
fn test_help_does_not_act() {
    let path = absent_path("help.txt");
    let path = path.to_str().expect("the temporary path is UTF-8");
    for list in [
        vec!["keygen", "-out", path, "-h"],
        vec!["recipient", "-identity", path, "-h"],
    ] {
        run(&list).help_page(&format!("{list:?}"));
    }
    assert!(!std::path::Path::new(path).exists(), "help made {path}");
}

// Ported from cmd/envelope/help_test.go: the case "keygen -bogus" of
// TestUsageErrorNames, and the case "keygn" of TestSuggestion.
#[test]
fn test_usage_error_names() {
    let out = run(&["keygen", "-bogus"]);
    let stderr = out.err_text();
    let (reason, after) = stderr.split_once('\n').expect("stderr has a newline");
    assert!(reason.contains("-bogus"), "reason {reason:?}");
    assert_eq!(after, format!("{USAGE_KEYGEN}\n"));

    let out = run(&["keygn"]);
    assert_eq!(
        out.err_text(),
        format!("did you mean \"keygen\"?\n{PRODUCTION_USAGE}")
    );
}

/// One row of the Go `TestUsageMatrix`.
struct UsageRow {
    name: &'static str,
    args: &'static [&'static str],
    code: i32,
    stdout_non_empty: bool,
    contract: Option<&'static str>,
}

const fn help_row(name: &'static str, args: &'static [&'static str]) -> UsageRow {
    UsageRow {
        name,
        args,
        code: EXIT_OK,
        stdout_non_empty: true,
        contract: None,
    }
}

const fn usage_row(
    name: &'static str,
    args: &'static [&'static str],
    contract: &'static str,
) -> UsageRow {
    UsageRow {
        name,
        args,
        code: EXIT_USAGE,
        stdout_non_empty: false,
        contract: Some(contract),
    }
}

// Ported from cmd/envelope/matrix_test.go: the rows of keygen and recipient.
// The Go rows give a path in a temporary directory as the value of -out. A
// usage error comes before the handler, so the value "x" gives the same
// stderr and makes no file.
#[test]
fn test_usage_matrix() {
    let rows = [
        help_row("keygen -h", &["keygen", "-h"]),
        help_row("keygen -help", &["keygen", "-help"]),
        help_row("keygen --help", &["keygen", "--help"]),
        help_row("recipient -h", &["recipient", "-h"]),
        usage_row("keygen -bogus", &["keygen", "-bogus"], USAGE_KEYGEN),
        help_row("keygen -h -bogus", &["keygen", "-h", "-bogus"]),
        usage_row(
            "keygen -bogus -h",
            &["keygen", "-bogus", "-h"],
            USAGE_KEYGEN,
        ),
        usage_row("keygen missing", &["keygen"], USAGE_KEYGEN),
        usage_row("keygen -out=", &["keygen", "-out="], USAGE_KEYGEN),
        usage_row("keygen -out ''", &["keygen", "-out", ""], USAGE_KEYGEN),
        usage_row(
            "keygen -out (missing value)",
            &["keygen", "-out"],
            USAGE_KEYGEN,
        ),
        usage_row(
            "keygen stray (marker)",
            &["keygen", "-out", "x", USAGE_MARK],
            USAGE_KEYGEN,
        ),
        usage_row(
            "keygen -out x extra",
            &["keygen", "-out", "x", "extra"],
            USAGE_KEYGEN,
        ),
        usage_row(
            "keygen help positional",
            &["keygen", "-out", "x", "help"],
            USAGE_KEYGEN,
        ),
        usage_row("recipient missing", &["recipient"], USAGE_RECIPIENT),
        usage_row(
            "recipient -identity=",
            &["recipient", "-identity="],
            USAGE_RECIPIENT,
        ),
        usage_row(
            "recipient stray (marker)",
            &["recipient", "-identity", "x", USAGE_MARK],
            USAGE_RECIPIENT,
        ),
        usage_row(
            "recipient -identity id -k 3",
            &["recipient", "-identity", "x", "-k", "3"],
            USAGE_RECIPIENT,
        ),
    ];
    for row in rows {
        let out = run(row.args);
        let name = row.name;
        assert_eq!(out.code, row.code, "{name}: {out:?}");
        if row.code == EXIT_USAGE {
            assert!(out.stdout.is_empty(), "{name}: exit-2 stdout");
        }
        if row.stdout_non_empty {
            assert!(!out.stdout.is_empty(), "{name}: stdout empty");
            assert!(out.stderr.is_empty(), "{name}: stderr {:?}", out.err_text());
        }
        if let Some(contract) = row.contract {
            assert!(
                out.err_text().ends_with(&format!("{contract}\n")),
                "{name}: {:?}",
                out.err_text()
            );
        }
        assert!(
            !out.out_text().contains(USAGE_MARK) && !out.err_text().contains(USAGE_MARK),
            "{name}: marker echoed"
        );
    }
}
