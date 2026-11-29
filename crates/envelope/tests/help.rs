//! Help: `help`, `help <command>`, the alias `h`, and `-h` and `--help`.
//!
//! The tests call `run` and `run_with` in the process. Each test that has the
//! name of a Go test in `cmd/envelope` ports the cases of that test that a test
//! table can run. The test table has the Go texts of `keygen`, `split` and
//! `restore`: the summaries, the usage lines, the flag texts and the
//! descriptions of `cmd/envelope/usage.go` and `cmd/envelope/app.go`.
//!
//! The layout of a page is the layout of the port. The commit message lists
//! each change from the layout of the Go binary.

use std::ffi::OsString;
use std::io::{self, Write};

use envelope::{Action, Command, Error, Flag, FlagKind, Invocation, Io};

const EXIT_OK: i32 = 0;
const EXIT_FAILURE: i32 = 1;
const EXIT_USAGE: i32 = 2;

/// A synthetic argument: never a path and never a usage substring, so an echo
/// is obvious. The Go tests use the same marker.
const USAGE_MARK: &str = "MARKERxyzzy";

const USAGE_KEYGEN: &str = "envelope keygen  -out identity.txt";
const USAGE_SPLIT: &str =
    "envelope split   -identity identity.txt -in secret.bin -out shards/ [-k 3] [-n 5]";
const USAGE_RESTORE: &str = "envelope restore -identity identity.txt -in shards/ -out secret.bin";
const USAGE_HELP: &str = "envelope help [command]";
const USAGE_COMPLETION: &str = "envelope completion bash|zsh|fish";
const USAGE_VERSION: &str = "envelope -version";

const SUMMARY_KEYGEN: &str = "create an identity file";
const SUMMARY_SPLIT: &str = "encrypt a file and write n shards";
const SUMMARY_RESTORE: &str = "restore a file from k shards";

const DESCRIPTION_KEYGEN: &str = "Writes one native age identity line, mode 0600.
Prints nothing on success and refuses to overwrite: identity file already exists (exit 1).
Losing the identity is unrecoverable.

Examples:
  envelope keygen -out identity.txt";
const DESCRIPTION_SPLIT: &str = "Protects -in using the identity from keygen, or a bundle from bind.
Optional -recipient replaces the recorded recipient set for this split only; it never rewrites the bundle.
Constraint: 1 ≤ k < n ≤ 256. -out must be absent or empty; created 0700 if absent.
manifest.age is written last. A directory without it is an incomplete split — delete it and run again.

Examples:
  envelope split -identity identity.txt -in secret.bin -out shards/ -k 3 -n 5
  envelope split -identity bundle.txt -in secret.bin -out shards/";
const DESCRIPTION_RESTORE: &str = "Restores a file from at least k shards and a manifest.age in -in.
-identity may be repeated. Identities are tried in the order given.
-in may be repeated. Directories are searched in the order given; the first usable copy of each shard wins. A manifest is needed in at least one of them.
The result is mode 0600. An existing -out is overwritten.
Only a leftover .partial blocks restore; an existing destination file is replaced without asking.

Examples:
  envelope restore -identity identity.txt -in shards/ -out secret.bin
  envelope restore -identity identity.txt -in /mnt/a -in /mnt/b -in /mnt/c -out secret.bin";

/// The test table: the three Go commands that the help tests of the Go binary
/// read, with the Go texts, and a command with no text and no flag.
const COMMANDS: &[Command] = &[
    Command {
        name: "keygen",
        summary: SUMMARY_KEYGEN,
        usage: USAGE_KEYGEN,
        description: DESCRIPTION_KEYGEN,
        flags: &[Flag::required("out", FlagKind::Path).with_help("identity `FILE`")],
        action: Action::Run(act),
    },
    Command {
        name: "split",
        summary: SUMMARY_SPLIT,
        usage: USAGE_SPLIT,
        description: DESCRIPTION_SPLIT,
        flags: &[
            Flag::required("identity", FlagKind::Path).with_help("identity `FILE` from keygen"),
            Flag::optional("recipient", FlagKind::StringList).with_help("public age recipient"),
            Flag::required("in", FlagKind::Path).with_help("input `FILE`"),
            Flag::required("out", FlagKind::Path).with_help("output `DIR`"),
            Flag::optional("k", FlagKind::Integer { default: 3 })
                .with_help("shards needed to restore"),
            Flag::optional("n", FlagKind::Integer { default: 5 }).with_help("total shards"),
        ],
        action: Action::Run(act),
    },
    Command {
        name: "restore",
        summary: SUMMARY_RESTORE,
        usage: USAGE_RESTORE,
        description: DESCRIPTION_RESTORE,
        flags: &[
            Flag::required("identity", FlagKind::PathList).with_help("identity `FILE` from keygen"),
            Flag::required("in", FlagKind::PathList).with_help("shard `DIR`"),
            Flag::required("out", FlagKind::Path).with_help("output `FILE`"),
        ],
        action: Action::Run(act),
    },
    Command {
        name: "bare",
        summary: "",
        usage: "envelope bare",
        description: "",
        flags: &[Flag::optional("quiet", FlagKind::Boolean)],
        action: Action::Run(act),
    },
];

/// The handler of each command of the test table. Help must not call it.
fn act(_: &Invocation, io: &mut Io<'_>) -> Result<(), Error> {
    io.stdout.write_all(b"ACTED\n").map_err(Error::Stdout)
}

/// The usage text of the test table.
fn test_usage() -> String {
    [
        USAGE_KEYGEN,
        USAGE_SPLIT,
        USAGE_RESTORE,
        "envelope bare",
        USAGE_HELP,
        USAGE_COMPLETION,
        USAGE_VERSION,
    ]
    .join("\n")
        + "\n"
}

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

    /// Asserts a help page: exit code 0, a page on stdout, and an empty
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
        assert!(!page.contains("ACTED"), "{name}: help called the handler");
        page
    }

    /// Asserts a usage error with exactly `stderr` on stderr, nothing on
    /// stdout and no echo of the marker.
    fn assert_usage_exactly(&self, name: &str, stderr: &str) {
        assert_eq!(self.code, EXIT_USAGE, "{name}: {self:?}");
        assert!(
            self.stdout.is_empty(),
            "{name}: stdout {:?}",
            self.out_text()
        );
        assert_eq!(self.err_text(), stderr, "{name}");
        assert!(
            !self.out_text().contains(USAGE_MARK) && !self.err_text().contains(USAGE_MARK),
            "{name}: marker echoed"
        );
    }
}

fn args(list: &[&str]) -> Vec<OsString> {
    list.iter().map(OsString::from).collect()
}

/// Runs the production table.
fn run(list: &[&str]) -> Outcome {
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let code = envelope::run(
        &args(list),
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

/// Runs the test table.
fn run_table(list: &[&str]) -> Outcome {
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let code = envelope::run_with(
        COMMANDS,
        &args(list),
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

/// The page of `help` and `-h` at the root of the production table.
const PRODUCTION_ROOT_PAGE: &str = "\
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

/// The page of the help command.
const HELP_PAGE: &str = "\
NAME:
   envelope help - show help for envelope or one command

USAGE:
   envelope help [command]

OPTIONS:
   -help, -h  show help
";

/// The page of `split` in the test table.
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

/// The page of `restore` in the test table: two list flags.
const RESTORE_OPTIONS: &str = "\
OPTIONS:
   -identity FILE [ -identity FILE ]  identity FILE from keygen
   -in DIR [ -in DIR ]                shard DIR
   -out FILE                          output FILE
   -help, -h                          show help
";

/// The page of `bare`: no summary, no description, and a flag with no text.
const BARE_PAGE: &str = "\
NAME:
   envelope bare

USAGE:
   envelope bare

OPTIONS:
   -quiet
   -help, -h  show help
";

#[test]
fn test_root_help_layout() {
    let page = run(&["help"]).help_page("help");
    assert_eq!(page, PRODUCTION_ROOT_PAGE);
}

#[test]
fn test_root_help_lists_each_command_of_the_table() {
    let page = run_table(&["help"]).help_page("help");
    let want = format!(
        "\
NAME:
   envelope - encrypt one file with age, then Reed-Solomon it into n shards

USAGE:
{}
COMMANDS:
   help, h     show help for envelope or one command
   keygen      create an identity file
   split       encrypt a file and write n shards
   restore     restore a file from k shards
   bare
   completion  Output shell completion script for bash, zsh, or fish

GLOBAL OPTIONS:
   -version   print version and dependency pins
   -help, -h  show help
",
        test_usage()
            .lines()
            .map(|line| format!("   {line}\n"))
            .collect::<String>()
    );
    assert_eq!(page, want);
}

#[test]
fn test_command_help_layout() {
    assert_eq!(run_table(&["help", "split"]).help_page("split"), SPLIT_PAGE);
    let restore = run_table(&["restore", "-h"]).help_page("restore");
    assert!(restore.ends_with(RESTORE_OPTIONS), "{restore}");
    assert_eq!(run_table(&["bare", "-h"]).help_page("bare"), BARE_PAGE);
}

#[test]
fn test_help_command_layout() {
    assert_eq!(run(&["help", "-h"]).help_page("help -h"), HELP_PAGE);
    assert_eq!(run(&["-h", "help"]).help_page("-h help"), HELP_PAGE);
}

// Ported from cmd/envelope/help_test.go, against the test table.
#[test]
fn test_help_equivalence() {
    let cases: &[(&str, &[&str], &[&str])] = &[
        ("help == --help", &["help"], &["--help"]),
        ("h == --help", &["h"], &["--help"]),
        (
            "help split == split --help",
            &["help", "split"],
            &["split", "--help"],
        ),
        (
            "h split == split --help",
            &["h", "split"],
            &["split", "--help"],
        ),
    ];
    for (name, a, b) in cases {
        let a = run_table(a).help_page(name);
        let b = run_table(b).help_page(name);
        assert_eq!(a, b, "{name}");
    }
}

#[test]
fn test_help_command_and_dash_h_print_the_same_page() {
    for command in ["keygen", "split", "restore", "bare"] {
        let help = run_table(&["help", command]).help_page(command);
        for form in [
            vec![command, "-h"],
            vec![command, "--h"],
            vec![command, "-help"],
            vec![command, "--help"],
            vec![command, "-h=true"],
            vec![command, "-h=1"],
            vec!["h", command],
            vec!["-h", command],
            vec!["--help", command],
            vec!["-h", "--", command],
            vec!["help", "--", command],
        ] {
            let page = run_table(&form).help_page(&format!("{form:?}"));
            assert_eq!(page, help, "{form:?}");
        }
    }
}

// Ported from cmd/envelope/help_test.go, against the test table.
#[test]
fn test_help_command_usage_errors() {
    let bogus = run_table(&["help", "-bogus"]);
    bogus.assert_usage_exactly(
        "help -bogus",
        "flag provided but not defined: -bogus\nenvelope help [command]\n",
    );

    let rows: &[(&str, &[&str])] = &[
        ("help MARK", &["help", USAGE_MARK]),
        ("help help", &["help", "help"]),
        ("help split extra", &["help", "split", "extra"]),
    ];
    for (name, list) in rows {
        run_table(list).assert_usage_exactly(name, &test_usage());
    }
}

/// Each usage error of help: the usage text and exit code 2, with no echo of
/// the token of the operator.
#[test]
fn test_help_usage_errors_do_not_echo_the_token() {
    let rows: &[&[&str]] = &[
        &["help", USAGE_MARK],
        &["h", USAGE_MARK],
        &["help", "help"],
        &["help", "h"],
        &["h", "help"],
        &["help", "split", USAGE_MARK],
        &["help", USAGE_MARK, "split"],
        &["help", "--", USAGE_MARK],
        &["help", "--", "-h"],
        &["help", ""],
        &["help", "-"],
        &["help", " split"],
        &["help", "-h", USAGE_MARK],
        &["help", "-h", "split"],
        &["help", "-h", "--", "split"],
        &["-h", USAGE_MARK],
        &["-h", USAGE_MARK, "split"],
        &["-h", " split"],
        &["-h", "-"],
        &["split", "-h", USAGE_MARK],
        &["split", USAGE_MARK, "-h"],
        &["split", "-h", "--", USAGE_MARK],
        &["split", "split", "-h"],
        &["split", "help", "-h"],
    ];
    for list in rows {
        run_table(list).assert_usage_exactly(&format!("{list:?}"), &test_usage());
    }
}

/// A parse error of help gives the reason and the usage line of help. The
/// reason names the flag, as each parse error of the Go binary does.
#[test]
fn test_help_command_parse_errors() {
    let rows: &[(&[&str], &str)] = &[
        (&["help", "-bogus"], "flag provided but not defined: -bogus"),
        (
            &["help", "split", "-bogus"],
            "flag provided but not defined: -bogus",
        ),
        (
            &["help", "-bogus", "-h"],
            "flag provided but not defined: -bogus",
        ),
        (
            &["help", "-version"],
            "flag provided but not defined: -version",
        ),
        (
            &["help", "-h=maybe"],
            r#"invalid value "maybe" for flag -h: parse error"#,
        ),
        (
            &["help", "-help=maybe"],
            r#"invalid value "maybe" for flag -help: parse error"#,
        ),
        (&["h", "-bogus"], "flag provided but not defined: -bogus"),
        (
            &["h", "-h=maybe"],
            r#"invalid value "maybe" for flag -h: parse error"#,
        ),
    ];
    for (list, reason) in rows {
        run_table(list)
            .assert_usage_exactly(&format!("{list:?}"), &format!("{reason}\n{USAGE_HELP}\n"));
    }
}

/// The help flag is a boolean flag with two names and one value.
#[test]
fn test_help_flag_is_one_boolean_with_two_names() {
    // A false value is no help, so the usual checks run.
    run_table(&["split", "-h=false"]).assert_usage_exactly(
        "split -h=false",
        &format!("Required flags \"identity, in, out\" not set\n{USAGE_SPLIT}\n"),
    );
    run_table(&["split", "-h=0", "extra"]).assert_usage_exactly(
        "split -h=0 extra",
        &format!("Required flags \"identity, in, out\" not set\n{USAGE_SPLIT}\n"),
    );
    // The last value wins, across the two names.
    run_table(&["split", "-h", "-help=false"]).assert_usage_exactly(
        "split -h -help=false",
        &format!("Required flags \"identity, in, out\" not set\n{USAGE_SPLIT}\n"),
    );
    run_table(&["-help", "-h=0"]).assert_usage_exactly("-help -h=0", &test_usage());
    let page = run_table(&["split", "-help=false", "-h"]).help_page("split -help=false -h");
    assert_eq!(page, SPLIT_PAGE);
    // An invalid value names the flag as the operator typed it.
    run_table(&["split", "-h=maybe"]).assert_usage_exactly(
        "split -h=maybe",
        &format!("invalid value \"maybe\" for flag -h: parse error\n{USAGE_SPLIT}\n"),
    );
    run_table(&["split", "--help=maybe"]).assert_usage_exactly(
        "split --help=maybe",
        &format!("invalid value \"maybe\" for flag -help: parse error\n{USAGE_SPLIT}\n"),
    );
    run_table(&["-h=maybe"]).assert_usage_exactly(
        "-h=maybe",
        &format!(
            "invalid value \"maybe\" for flag -h: parse error\n{}",
            test_usage()
        ),
    );
    // A help help page with a false value is the root page.
    let root = run_table(&["help"]).help_page("help");
    assert_eq!(
        run_table(&["help", "-h=false"]).help_page("help -h=false"),
        root
    );
    assert_eq!(
        run_table(&["help", "-h=false", "split"]).help_page("help -h=false split"),
        SPLIT_PAGE
    );
}

/// Help that comes before a parse error wins. A parse error before help is a
/// usage error, and help is not reached.
#[test]
fn test_help_before_a_parse_error_wins() {
    for list in [
        &["split", "-h", "-bogus"][..],
        &["split", "-h", "-k", "abc"],
        &["split", "-h", "-out"],
        &["split", "--help", "-bogus"],
        &["split", "-out", "x", "-h", "-bogus"],
    ] {
        assert_eq!(run_table(list).help_page(&format!("{list:?}")), SPLIT_PAGE);
    }
    let root = run_table(&["help"]).help_page("help");
    for list in [
        &["-h", "-bogus"][..],
        &["-h", "--version=maybe"],
        &["-h", "-h"],
        &["-h", "-help=maybe"],
        &["-h", "-h=maybe"],
    ] {
        assert_eq!(run_table(list).help_page(&format!("{list:?}")), root);
    }
    assert_eq!(
        run_table(&["help", "-h", "-bogus"]).help_page("help -h -bogus"),
        {
            let help = run_table(&["help", "-h"]).help_page("help -h");
            assert!(help.contains("envelope help - "), "{help}");
            help
        }
    );

    run_table(&["split", "-bogus", "-h"]).assert_usage_exactly(
        "split -bogus -h",
        &format!("flag provided but not defined: -bogus\n{USAGE_SPLIT}\n"),
    );
    run_table(&["split", "-k", "abc", "-h"]).assert_usage_exactly(
        "split -k abc -h",
        &format!(
            "invalid value \"abc\" for flag -k: strconv.ParseInt: parsing \"abc\": invalid syntax\n{USAGE_SPLIT}\n"
        ),
    );
    run_table(&["-bogus", "-h"]).assert_usage_exactly(
        "-bogus -h",
        &format!("flag provided but not defined: -bogus\n{}", test_usage()),
    );
}

/// At the root, help with a command name prints the page of that command.
/// The arguments after the name have no effect.
#[test]
fn test_root_help_with_a_command() {
    assert_eq!(
        run_table(&["-h", "split", "extra"]).help_page("-h split extra"),
        SPLIT_PAGE
    );
    assert_eq!(
        run_table(&["-h", "split", "-bogus"]).help_page("-h split -bogus"),
        SPLIT_PAGE
    );
    assert_eq!(
        run_table(&["--version=true", "-h", "split"]).help_page("--version=true -h split"),
        SPLIT_PAGE
    );
    assert_eq!(run_table(&["-h", "h"]).help_page("-h h"), HELP_PAGE);
    // -version is a branch before the dispatch.
    let version = run_table(&["-version", "-h"]);
    assert_eq!(version.code, EXIT_OK);
    assert!(version.out_text().starts_with("envelope 0.2.0\n"));
}

// Ported from cmd/envelope/help_test.go, against the test table.
#[test]
fn test_root_help_lists_help_once() {
    let page = run_table(&["--help"]).help_page("--help");
    let section = commands_section(&page).expect("root help has COMMANDS:");
    let count = section
        .lines()
        .filter(|line| line.replace(',', " ").split_whitespace().next() == Some("help"))
        .count();
    assert_eq!(count, 1, "COMMANDS listed help {count} times:\n{section}");

    for command in ["keygen", "split", "restore", "help"] {
        let out = run_table(&[command, "--help"]).help_page(command);
        assert!(
            !out.contains("COMMANDS:"),
            "{command} --help has COMMANDS:\n{out}"
        );
    }
}

fn commands_section(page: &str) -> Option<&str> {
    let start = page.find("COMMANDS:")?;
    let section = &page[start..];
    let end = ["GLOBAL OPTIONS:", "OPTIONS:"]
        .iter()
        .find_map(|end| section.find(end))
        .unwrap_or(section.len());
    Some(&section[..end])
}

// Ported from cmd/envelope/help_test.go, against the test table. The Go case
// "bind" is in tests/bind.rs, against the production table.
#[test]
fn test_help_content() {
    let pages: &[(&str, &[&str])] = &[
        (
            "keygen",
            &["refuses to overwrite", "unrecoverable", "Examples:"],
        ),
        (
            "split",
            &[
                "(default: 3)",
                "(default: 5)",
                "1 ≤ k < n ≤ 256",
                "absent or empty",
                "written last",
                "-recipient",
                "Examples:",
            ],
        ),
        ("restore", &["is overwritten", ".partial", "Examples:"]),
    ];
    for (command, want) in pages {
        let help = run_table(&[command, "--help"]).help_page(command);
        for text in *want {
            assert!(
                help.contains(text),
                "{command} --help missing {text:?}\n{help}"
            );
        }
    }

    // Each page of both tables has no identity material and no machine path.
    let secret = "AGE-SECRET-KEY-";
    let mut scans: Vec<(String, Outcome)> = vec![
        ("root".to_owned(), run(&["--help"])),
        ("test root".to_owned(), run_table(&["--help"])),
        ("help".to_owned(), run(&["help", "--help"])),
    ];
    for command in COMMANDS {
        scans.push((
            command.name.to_owned(),
            run_table(&[command.name, "--help"]),
        ));
    }
    for (name, out) in scans {
        let help = out.help_page(&name);
        assert!(
            !help.to_uppercase().contains(secret),
            "{name} help contains identity material"
        );
        for path in ["/Users/", "/home/"] {
            assert!(!help.contains(path), "{name} help contains {path:?}");
        }
    }
}

// Ported from cmd/envelope/main_test.go, against the test table.
#[test]
fn test_help_matches_contract() {
    let cases: &[(&str, &str, &[&str])] = &[
        ("keygen", USAGE_KEYGEN, &["-out"]),
        (
            "split",
            USAGE_SPLIT,
            &["-identity", "-recipient", "-in", "-out", "-k", "-n"],
        ),
        ("restore", USAGE_RESTORE, &["-identity", "-in", "-out"]),
    ];
    for (command, contract, flags) in cases {
        let help = run_table(&[command, "-h"]).help_page(command);
        assert!(
            help.lines().any(|line| line.trim() == *contract),
            "{command}: help missing contract line {contract:?}"
        );
        for flag in *flags {
            assert!(help.contains(flag), "{command}: help missing flag {flag}");
        }
    }
}

// Ported from cmd/envelope/parity_test.go, against the test table: -h prints
// help and does not call the handler. The Go case "bind" is in
// tests/bind.rs.
#[test]
fn test_help_does_not_act() {
    let cases: &[&[&str]] = &[
        &["split", "-identity", "id", "-in", "in", "-out", "d", "-h"],
        &["keygen", "-out", "x", "-h"],
        &["restore", "-identity", "id", "-in", "s", "-out", "o", "-h"],
    ];
    for list in cases {
        run_table(list).help_page(&format!("{list:?}"));
    }
    // The handler runs without the help flag, so the check above is sound.
    let acted = run_table(&["keygen", "-out", "x"]);
    assert_eq!(acted.code, EXIT_OK);
    assert_eq!(acted.stdout, b"ACTED\n");
}

// Ported from cmd/envelope/parity_test.go: root -h has each usage line.
#[test]
fn test_root_help_carries_contract() {
    for (page, usage) in [
        (run(&["-h"]).help_page("-h"), PRODUCTION_USAGE.to_owned()),
        (run_table(&["-h"]).help_page("-h"), test_usage()),
    ] {
        for want in usage.lines() {
            assert!(
                page.lines().any(|line| line.trim() == want),
                "root help missing contract line {want:?}"
            );
        }
    }
}

/// One row of the Go `TestUsageMatrix`.
struct UsageRow {
    name: &'static str,
    args: &'static [&'static str],
    code: i32,
    stdout_non_empty: bool,
    exact_stderr: Option<String>,
    reason: Option<&'static str>,
}

const fn page(name: &'static str, args: &'static [&'static str]) -> UsageRow {
    UsageRow {
        name,
        args,
        code: EXIT_OK,
        stdout_non_empty: true,
        exact_stderr: None,
        reason: None,
    }
}

// Ported from cmd/envelope/matrix_test.go: the rows of help, against the test
// table. The rows of the commands that land later are in the phase of each
// command.
#[test]
fn test_usage_matrix() {
    let rows = [
        page("help", &["help"]),
        page("h", &["h"]),
        page("help split", &["help", "split"]),
        UsageRow {
            name: "help unknown (marker)",
            args: &["help", USAGE_MARK],
            code: EXIT_USAGE,
            stdout_non_empty: false,
            exact_stderr: Some(test_usage()),
            reason: None,
        },
        UsageRow {
            name: "help -bogus",
            args: &["help", "-bogus"],
            code: EXIT_USAGE,
            stdout_non_empty: false,
            exact_stderr: None,
            reason: Some("flag provided but not defined: -bogus"),
        },
        page("help -h", &["help", "-h"]),
        UsageRow {
            name: "help -h nope",
            args: &["help", "-h", "nope"],
            code: EXIT_USAGE,
            stdout_non_empty: false,
            exact_stderr: Some(test_usage()),
            reason: None,
        },
        page("h split", &["h", "split"]),
        UsageRow {
            name: "-h unknown (marker)",
            args: &["-h", USAGE_MARK],
            code: EXIT_USAGE,
            stdout_non_empty: false,
            exact_stderr: Some(test_usage()),
            reason: None,
        },
        UsageRow {
            name: "split -h unknown (marker)",
            args: &["split", "-h", USAGE_MARK],
            code: EXIT_USAGE,
            stdout_non_empty: false,
            exact_stderr: Some(test_usage()),
            reason: None,
        },
        page("-h", &["-h"]),
        page("-help", &["-help"]),
        page("--help", &["--help"]),
        page("keygen -h", &["keygen", "-h"]),
        page("keygen -help", &["keygen", "-help"]),
        page("keygen --help", &["keygen", "--help"]),
        page("split -h", &["split", "-h"]),
        page("split -help", &["split", "-help"]),
        page("split --help", &["split", "--help"]),
        page("restore -h", &["restore", "-h"]),
        page("restore -help", &["restore", "-help"]),
        page("restore --help", &["restore", "--help"]),
        page("keygen -h -bogus", &["keygen", "-h", "-bogus"]),
        UsageRow {
            name: "keygen -bogus -h",
            args: &["keygen", "-bogus", "-h"],
            code: EXIT_USAGE,
            stdout_non_empty: false,
            exact_stderr: Some(format!(
                "flag provided but not defined: -bogus\n{USAGE_KEYGEN}\n"
            )),
            reason: None,
        },
        UsageRow {
            name: "keygen help positional",
            args: &["keygen", "-out", "x", "help"],
            code: EXIT_USAGE,
            stdout_non_empty: false,
            exact_stderr: Some(format!("unexpected positional argument\n{USAGE_KEYGEN}\n")),
            reason: None,
        },
        UsageRow {
            name: "split h positional",
            args: &["split", "-identity", "i", "-in", "i", "-out", "o", "h"],
            code: EXIT_USAGE,
            stdout_non_empty: false,
            exact_stderr: Some(format!("unexpected positional argument\n{USAGE_SPLIT}\n")),
            reason: None,
        },
    ];
    for row in rows {
        let out = run_table(row.args);
        let name = row.name;
        assert_eq!(out.code, row.code, "{name}: {out:?}");
        if row.code == EXIT_USAGE {
            assert!(out.stdout.is_empty(), "{name}: exit-2 stdout");
        }
        if row.stdout_non_empty {
            assert!(!out.stdout.is_empty(), "{name}: stdout empty");
            assert!(out.stderr.is_empty(), "{name}: stderr {:?}", out.err_text());
        }
        if let Some(stderr) = &row.exact_stderr {
            assert_eq!(&out.err_text(), stderr, "{name}");
        }
        if let Some(reason) = row.reason {
            assert!(
                out.err_text().contains(reason),
                "{name}: {:?}",
                out.err_text()
            );
            assert!(
                out.err_text().ends_with(&format!("{USAGE_HELP}\n")),
                "{name}"
            );
        }
        assert!(
            !out.out_text().contains(USAGE_MARK) && !out.err_text().contains(USAGE_MARK),
            "{name}: marker echoed"
        );
    }
}

/// Each help path of the production table prints a page on stdout, leaves
/// stderr empty and gives exit code 0.
#[test]
fn test_each_help_path_of_the_binary() {
    let root = run(&["help"]).help_page("help");
    for list in [
        &["h"][..],
        &["-h"],
        &["--h"],
        &["-help"],
        &["--help"],
        &["-h=true"],
        &["--help=1"],
        &["help", "-h=false"],
        &["--version=true", "-h"],
    ] {
        assert_eq!(run(list).help_page(&format!("{list:?}")), root, "{list:?}");
    }
    for list in [
        &["help", "-h"][..],
        &["h", "--help"],
        &["-h", "help"],
        &["help", "-help"],
    ] {
        assert_eq!(
            run(list).help_page(&format!("{list:?}")),
            HELP_PAGE,
            "{list:?}"
        );
    }
}

// Ported from cmd/envelope/main_test.go: the case "explicit help".
#[test]
fn test_exit_codes() {
    assert_eq!(run_table(&["keygen", "-h"]).code, EXIT_OK, "explicit help");
}

/// `help` is not a suggestion target.
#[test]
fn test_help_is_not_a_suggestion_target() {
    for token in ["hlep", "hel", "helps", "hh", "H"] {
        run_table(&[token]).assert_usage_exactly(token, &test_usage());
    }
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

/// A help page on a stdout that refuses the write gives exit code 0 and an
/// empty stderr. The help printer of the Go binary discards the write error.
#[test]
fn test_help_on_a_closed_stdout_exits_ok() {
    for list in [
        &["help"][..],
        &["-h"],
        &["split", "-h"],
        &["help", "split"],
        &["help", "-h"],
        &["-h", "x", "-bogus"],
    ] {
        let mut stderr = Vec::new();
        let code = envelope::run_with(
            COMMANDS,
            &args(list),
            &mut ClosedPipe,
            &mut stderr,
            envelope::Signals::default(),
        );
        assert_eq!(code, EXIT_OK, "{list:?}");
        assert!(
            stderr.is_empty(),
            "{list:?}: {:?}",
            String::from_utf8_lossy(&stderr)
        );
    }
    // A command that writes to the same stdout still fails.
    let mut stderr = Vec::new();
    let code = envelope::run_with(
        COMMANDS,
        &args(&["keygen", "-out", "x"]),
        &mut ClosedPipe,
        &mut stderr,
        envelope::Signals::default(),
    );
    assert_eq!(code, EXIT_FAILURE);
    assert!(!stderr.is_empty());
}

/// After the help flag and a parse error, the page is the page of the current
/// command. The positional arguments before the error have no effect.
#[test]
fn test_help_then_a_parse_error_prints_the_current_page() {
    let root = run_table(&["help"]).help_page("help");
    for list in [
        &["-h", "x", "-bogus"][..],
        &["-h", "", "-bogus"],
        &["-h", USAGE_MARK, "-bogus"],
    ] {
        assert_eq!(
            run_table(list).help_page(&format!("{list:?}")),
            root,
            "{list:?}"
        );
    }
    for list in [
        &["help", "-h", "x", "-bogus"][..],
        &["help", "-h", "x", "-h=maybe"],
        &["help", "-h", "", "-bogus"],
        &["h", "-h", USAGE_MARK, "-bogus"],
    ] {
        assert_eq!(
            run_table(list).help_page(&format!("{list:?}")),
            HELP_PAGE,
            "{list:?}"
        );
    }
    for list in [
        &["split", "-h", "x", "-bogus"][..],
        &["split", "-h", "", "-bogus"],
        &["split", "-h", USAGE_MARK, "-k", "abc"],
    ] {
        assert_eq!(
            run_table(list).help_page(&format!("{list:?}")),
            SPLIT_PAGE,
            "{list:?}"
        );
    }
}

/// With the help flag, an empty first positional argument is no topic, as in
/// the Go binary. Only the first positional argument counts.
#[test]
fn test_help_with_an_empty_first_positional() {
    let root = run_table(&["help"]).help_page("help");
    for list in [
        &["-h", ""][..],
        &["-help", ""],
        &["-h", "", "x"],
        &["-h", "--", ""],
    ] {
        assert_eq!(
            run_table(list).help_page(&format!("{list:?}")),
            root,
            "{list:?}"
        );
    }
    for list in [
        &["help", "-h", ""][..],
        &["help", "-h", "", "x"],
        &["h", "-h", ""],
    ] {
        assert_eq!(
            run_table(list).help_page(&format!("{list:?}")),
            HELP_PAGE,
            "{list:?}"
        );
    }
    let keygen = run_table(&["help", "keygen"]).help_page("help keygen");
    assert_eq!(
        run_table(&["keygen", "-h", "", "x"]).help_page("keygen -h '' x"),
        keygen
    );
    for list in [&["split", "-h", ""][..], &["split", "-h", "--", ""]] {
        assert_eq!(
            run_table(list).help_page(&format!("{list:?}")),
            SPLIT_PAGE,
            "{list:?}"
        );
    }
    // A non-empty first positional argument keeps the usual rule.
    for list in [
        &["help", ""][..],
        &["help", "--", ""],
        &["-h", "x", ""],
        &["help", "-h", "x", ""],
        &["split", "-h", "x", ""],
        &["keygen", "-h", "x", ""],
    ] {
        run_table(list).assert_usage_exactly(&format!("{list:?}"), &test_usage());
    }
}
