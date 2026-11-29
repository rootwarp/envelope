//! The command contract: the parser, the usage errors, the exit codes and
//! `-version`.
//!
//! The tests call `run` in the process. Each test that has the name of a Go
//! test in `cmd/envelope` ports the cases of that test that need no command of
//! the Go binary. The other tests run a test table with one flag of each kind
//! against the rules of the Go parser (`urfave/cli` v3.12.0).

use std::ffi::OsString;
use std::io::{self, Write};
use std::os::unix::ffi::OsStringExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use envelope::{Action, Command, Error, Flag, FlagKind, Invocation, Io};

const EXIT_OK: i32 = 0;
const EXIT_FAILURE: i32 = 1;
const EXIT_USAGE: i32 = 2;

/// A synthetic argument: never a path and never a usage substring, so an echo
/// is obvious. The Go tests use the same marker.
const USAGE_MARK: &str = "MARKERxyzzy";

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

const USAGE_KEYGEN: &str = "envelope keygen  -out identity.txt";
const USAGE_SPLIT: &str =
    "envelope split   -identity identity.txt -in secret.bin -out shards/ [-k 3] [-n 5]";
const USAGE_RESTORE: &str = "envelope restore -identity identity.txt -in shards/ -out secret.bin";
const USAGE_PROBE: &str = "envelope probe [-path p] [-paths p] [-strings s] [-count 3] [-force]";
const USAGE_STUB: &str = "envelope stub";
const USAGE_CARELESS: &str = "envelope careless";
const USAGE_TOKEN: &str = "envelope token";

/// The usage text of the test table: each usage line, then the lines of
/// `help`, `completion` and `-version`.
fn test_usage() -> String {
    [
        USAGE_KEYGEN,
        USAGE_SPLIT,
        USAGE_RESTORE,
        USAGE_PROBE,
        USAGE_STUB,
        USAGE_CARELESS,
        USAGE_TOKEN,
        "envelope help [command]",
        "envelope completion bash|zsh|fish",
        "envelope -version",
    ]
    .join("\n")
        + "\n"
}

/// The test table. `keygen`, `split` and `restore` have the flags of the Go
/// commands, so the Go texts stay the same. `probe` has one optional flag of
/// each kind.
const COMMANDS: &[Command] = &[
    Command {
        name: "keygen",
        summary: "",
        usage: USAGE_KEYGEN,
        description: "",
        flags: &[Flag::required("out", FlagKind::Path)],
        action: Action::Run(record),
    },
    Command {
        name: "split",
        summary: "",
        usage: USAGE_SPLIT,
        description: "",
        flags: &[
            Flag::required("identity", FlagKind::Path),
            Flag::optional("recipient", FlagKind::StringList),
            Flag::required("in", FlagKind::Path),
            Flag::required("out", FlagKind::Path),
            Flag::optional("k", FlagKind::Integer { default: 3 }),
            Flag::optional("n", FlagKind::Integer { default: 5 }),
        ],
        action: Action::Run(record),
    },
    Command {
        name: "restore",
        summary: "",
        usage: USAGE_RESTORE,
        description: "",
        flags: &[
            Flag::required("identity", FlagKind::PathList),
            Flag::required("in", FlagKind::PathList),
            Flag::required("out", FlagKind::Path),
        ],
        action: Action::Run(record),
    },
    Command {
        name: "probe",
        summary: "",
        usage: USAGE_PROBE,
        description: "",
        flags: &[
            Flag::optional("path", FlagKind::Path),
            Flag::optional("paths", FlagKind::PathList),
            Flag::optional("strings", FlagKind::StringList),
            Flag::optional("count", FlagKind::Integer { default: 3 }),
            Flag::optional("force", FlagKind::Boolean),
        ],
        action: Action::Run(record_probe),
    },
    Command {
        name: "stub",
        summary: "",
        usage: USAGE_STUB,
        description: "",
        flags: &[],
        action: Action::NotBuilt,
    },
    Command {
        name: "careless",
        summary: "",
        usage: USAGE_CARELESS,
        description: "",
        flags: &[],
        action: Action::Run(careless),
    },
    Command {
        name: "token",
        summary: "",
        usage: USAGE_TOKEN,
        description: "",
        flags: &[],
        action: Action::Run(token),
    },
];

/// Records the parsed command line on stdout.
fn record(invocation: &Invocation, io: &mut Io<'_>) -> Result<(), Error> {
    writeln!(io.stdout, "{invocation:?}").map_err(Error::Stdout)
}

/// Records each value of `probe` through the accessors.
fn record_probe(invocation: &Invocation, io: &mut Io<'_>) -> Result<(), Error> {
    writeln!(
        io.stdout,
        "path={:?} paths={:?} strings={:?} count={:?} force={:?}",
        invocation.path("path"),
        invocation.list("paths"),
        invocation.list("strings"),
        invocation.integer("count"),
        invocation.boolean("force"),
    )
    .map_err(Error::Stdout)
}

/// Writes to stdout, ignores the write error and succeeds.
fn careless(_: &Invocation, io: &mut Io<'_>) -> Result<(), Error> {
    let _ = io.stdout.write_all(b"report line\n");
    let _ = io.stdout.write_all(b"second line\n");
    Ok(())
}

/// Writes the state of the cancellation token.
fn token(_: &Invocation, io: &mut Io<'_>) -> Result<(), Error> {
    writeln!(
        io.stdout,
        "cancelled={}",
        io.signals.cancel().load(Ordering::SeqCst)
    )
    .map_err(Error::Stdout)
}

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

    /// Asserts a usage error: exit code 2, nothing on stdout, and stderr is
    /// exactly the reason line and the contract.
    fn assert_usage(&self, reason: Option<&str>, contract: &str) {
        assert_eq!(self.code, EXIT_USAGE, "{self:?}");
        assert!(self.stdout.is_empty(), "stdout: {:?}", self.out_text());
        let contract = contract.strip_suffix('\n').unwrap_or(contract);
        let want = match reason {
            Some(reason) => format!("{reason}\n{contract}\n"),
            None => format!("{contract}\n"),
        };
        assert_eq!(self.err_text(), want);
    }
}

fn args(list: &[&str]) -> Vec<OsString> {
    list.iter().map(OsString::from).collect()
}

fn run_args(args: &[OsString]) -> Outcome {
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let code = envelope::run(args, &mut stdout, &mut stderr, envelope::Signals::default());
    Outcome {
        code,
        stdout,
        stderr,
    }
}

/// Runs the production table.
fn run(list: &[&str]) -> Outcome {
    run_args(&args(list))
}

fn run_table_args(args: &[OsString]) -> Outcome {
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let code = envelope::run_with(
        COMMANDS,
        args,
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
    run_table_args(&args(list))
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

fn run_closed_stdout(commands: Option<&[Command]>, list: &[&str]) -> Outcome {
    let mut stderr = Vec::new();
    let args = args(list);
    let code = match commands {
        Some(commands) => envelope::run_with(
            commands,
            &args,
            &mut ClosedPipe,
            &mut stderr,
            envelope::Signals::default(),
        ),
        None => envelope::run(
            &args,
            &mut ClosedPipe,
            &mut stderr,
            envelope::Signals::default(),
        ),
    };
    Outcome {
        code,
        stdout: Vec::new(),
        stderr,
    }
}

// Ported from cmd/envelope/main_test.go: the case that needs no command.
#[test]
fn test_exit_codes() {
    let unknown = run(&["nope"]);
    assert_eq!(unknown.code, EXIT_USAGE, "unknown subcommand");
}

// Ported from cmd/envelope/main_test.go. The Go test looks for the age pin;
// the Rust binary prints its own version line first.
#[test]
fn test_version_precedes_dispatch() {
    let out = run(&["-version", "split"]);
    assert_eq!(out.code, EXIT_OK);
    assert!(
        out.out_text().starts_with("envelope 0.2.0\n"),
        "did not take the version branch: {:?}",
        out.out_text()
    );
}

#[test]
fn test_version_prints_the_version_lines() {
    let lock = include_str!("../../../Cargo.lock");
    let out = run(&["-version"]);
    assert_eq!(out.code, EXIT_OK);
    assert!(out.stderr.is_empty());
    let stdout = out.out_text();
    let mut lines = stdout.lines();
    assert_eq!(lines.next(), Some("envelope 0.2.0"));
    for line in lines {
        let (name, version) = line
            .split_once(' ')
            .expect("a pin line has a name and a version");
        let entry = format!("name = \"{name}\"\nversion = \"{version}\"\n");
        assert!(lock.contains(&entry), "{line} is not in Cargo.lock");
    }
    assert!(stdout.ends_with('\n'));
}

// Ported from cmd/envelope/stdout_test.go: the version case. The writer gives
// the text of Go io.ErrClosedPipe, so the expected text is the Go text.
#[test]
fn test_stdout_failure_exits_failure() {
    let out = run_closed_stdout(None, &["-version"]);
    assert_eq!(out.code, EXIT_FAILURE, "{out:?}");
    assert!(
        out.err_text().contains("io: read/write on closed pipe"),
        "stderr missing write failure: {}",
        out.err_text()
    );
}

/// Asserts the Go `assertErrorPrintedOnce`: exit code 1, nothing on stdout,
/// and the last line of stderr is on stderr one time.
fn assert_error_printed_once(out: &Outcome) {
    assert_eq!(out.code, EXIT_FAILURE, "{out:?}");
    assert!(out.stdout.is_empty(), "stdout: {:?}", out.out_text());
    let stderr = out.err_text();
    let line = stderr.trim_end_matches('\n').lines().last().unwrap_or("");
    assert!(!line.is_empty(), "stderr empty");
    assert_eq!(
        stderr.matches(line).count(),
        1,
        "error {line:?} printed more than one time"
    );
}

// Ported from cmd/envelope/streams_test.go. Each Go case needs a command. The
// Rust cases are the failures that this phase has: a command that is not
// built, and a stdout that refuses the version.
#[test]
fn test_error_printed_once() {
    let stub = run_table(&["stub"]);
    assert_error_printed_once(&stub);
    assert_eq!(stub.err_text(), "stub is not built yet\n");

    let version = run_closed_stdout(None, &["-version"]);
    assert_error_printed_once(&version);
    assert_eq!(version.err_text(), "io: read/write on closed pipe\n");

    let careless = run_closed_stdout(Some(COMMANDS), &["careless"]);
    assert_error_printed_once(&careless);
    assert_eq!(careless.err_text(), "io: read/write on closed pipe\n");
}

#[test]
fn test_stdout_error_is_latched_when_the_command_ignores_it() {
    let out = run_closed_stdout(Some(COMMANDS), &["careless"]);
    assert_eq!(out.code, EXIT_FAILURE);
    assert_eq!(out.err_text(), "io: read/write on closed pipe\n");
}

#[test]
fn test_stub_command_is_not_built_yet() {
    let out = run_table(&["stub"]);
    assert_eq!(out.code, EXIT_FAILURE);
    assert!(out.stdout.is_empty());
    assert_eq!(out.err_text(), "stub is not built yet\n");
    // A usage error comes before the stub error.
    run_table(&["stub", "-bogus"])
        .assert_usage(Some("flag provided but not defined: -bogus"), USAGE_STUB);
    run_table(&["stub", "extra"]).assert_usage(Some("unexpected positional argument"), USAGE_STUB);
}

#[test]
fn test_handler_gets_the_cancellation_token() {
    let cancel = Arc::new(AtomicBool::new(true));
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let code = envelope::run_with(
        COMMANDS,
        &args(&["token"]),
        &mut stdout,
        &mut stderr,
        envelope::Signals::new(cancel),
    );
    assert_eq!(code, EXIT_OK);
    assert_eq!(stdout, b"cancelled=true\n");
}

/// One row of the Go `TestUsageMatrix`.
struct UsageRow {
    name: &'static str,
    args: &'static [&'static str],
    code: i32,
    stdout_non_empty: bool,
    contract: Option<&'static str>,
}

// Ported from cmd/envelope/matrix_test.go: the rows at the root that need no
// command and no help. tests/help.rs has the rows of help.
#[test]
fn test_usage_matrix() {
    let usage = Some(PRODUCTION_USAGE);
    let rows = [
        UsageRow {
            name: "bare",
            args: &[],
            code: EXIT_USAGE,
            stdout_non_empty: false,
            contract: usage,
        },
        UsageRow {
            name: "unknown cmd (marker)",
            args: &[USAGE_MARK],
            code: EXIT_USAGE,
            stdout_non_empty: false,
            contract: usage,
        },
        UsageRow {
            name: "-version",
            args: &["-version"],
            code: EXIT_OK,
            stdout_non_empty: true,
            contract: None,
        },
        UsageRow {
            name: "--version",
            args: &["--version"],
            code: EXIT_OK,
            stdout_non_empty: true,
            contract: None,
        },
        UsageRow {
            name: "-version split",
            args: &["-version", "split"],
            code: EXIT_OK,
            stdout_non_empty: true,
            contract: None,
        },
        UsageRow {
            name: "-version -bogus",
            args: &["-version", "-bogus"],
            code: EXIT_OK,
            stdout_non_empty: true,
            contract: None,
        },
        UsageRow {
            name: "--version=true",
            args: &["--version=true"],
            code: EXIT_USAGE,
            stdout_non_empty: false,
            contract: usage,
        },
        UsageRow {
            name: "-v",
            args: &["-v"],
            code: EXIT_USAGE,
            stdout_non_empty: false,
            contract: usage,
        },
        UsageRow {
            name: "version",
            args: &["version"],
            code: EXIT_USAGE,
            stdout_non_empty: false,
            contract: usage,
        },
        UsageRow {
            name: "spl",
            args: &["spl"],
            code: EXIT_USAGE,
            stdout_non_empty: false,
            contract: usage,
        },
        UsageRow {
            name: "root -bogus",
            args: &["-bogus"],
            code: EXIT_USAGE,
            stdout_non_empty: false,
            contract: usage,
        },
    ];
    for row in rows {
        let out = run(row.args);
        assert_eq!(out.code, row.code, "{}: {out:?}", row.name);
        if row.code == EXIT_USAGE {
            assert!(out.stdout.is_empty(), "{}: exit-2 stdout", row.name);
        }
        if row.stdout_non_empty {
            assert!(!out.stdout.is_empty(), "{}: stdout empty", row.name);
            assert!(
                out.stderr.is_empty(),
                "{}: stderr {:?}",
                row.name,
                out.err_text()
            );
        }
        if let Some(contract) = row.contract {
            assert!(
                out.err_text().ends_with(contract),
                "{}: {:?}",
                row.name,
                out.err_text()
            );
        }
        assert!(
            !out.out_text().contains(USAGE_MARK) && !out.err_text().contains(USAGE_MARK),
            "{}: marker echoed",
            row.name
        );
    }
}

#[test]
fn test_root_usage_errors_of_the_go_binary() {
    // Each stderr is the stderr of the Go binary, with the production usage text.
    run(&[]).assert_usage(None, PRODUCTION_USAGE);
    run(&["--version=true"]).assert_usage(None, PRODUCTION_USAGE);
    run(&["-version=false"]).assert_usage(None, PRODUCTION_USAGE);
    run(&["--version="]).assert_usage(None, PRODUCTION_USAGE);
    run(&["-v"]).assert_usage(Some("flag provided but not defined: -v"), PRODUCTION_USAGE);
    run(&["--bogus"]).assert_usage(
        Some("flag provided but not defined: -bogus"),
        PRODUCTION_USAGE,
    );
    run(&["---version"]).assert_usage(
        Some("flag provided but not defined: --version"),
        PRODUCTION_USAGE,
    );
    run(&["-bogus", "-version"]).assert_usage(
        Some("flag provided but not defined: -bogus"),
        PRODUCTION_USAGE,
    );
    run(&["--version=maybe"]).assert_usage(
        Some(r#"invalid value "maybe" for flag -version: parse error"#),
        PRODUCTION_USAGE,
    );
    run(&["x", "y"]).assert_usage(None, PRODUCTION_USAGE);
    run(&["x", "-bogus"]).assert_usage(
        Some("flag provided but not defined: -bogus"),
        PRODUCTION_USAGE,
    );
    run(&["--"]).assert_usage(None, PRODUCTION_USAGE);
    run(&["-"]).assert_usage(None, PRODUCTION_USAGE);
    run(&[""]).assert_usage(None, PRODUCTION_USAGE);
    let nbsp = run_args(&[OsString::from_vec(b"--version=\xa0".to_vec())]);
    nbsp.assert_usage(
        Some(r#"invalid value "\xa0" for flag -version: parse error"#),
        PRODUCTION_USAGE,
    );
}

// Ported from cmd/envelope/help_test.go: the cases that need no help, against
// the test table. The Go case "split -k 0" needs the check of k and n of the
// production table, so tests/split.rs has it.
#[test]
fn test_usage_error_names() {
    let kn = [
        "split",
        "-identity",
        "id",
        "-in",
        "in.bin",
        "-out",
        "shards",
    ];
    let cases: Vec<(&str, Vec<&str>, &str, &str)> = vec![
        (
            "split",
            vec!["split"],
            r#""identity, in, out""#,
            USAGE_SPLIT,
        ),
        (
            "keygen -bogus",
            vec!["keygen", "-bogus"],
            "-bogus",
            USAGE_KEYGEN,
        ),
        (
            "split -k abc",
            [kn.as_slice(), &["-k", "abc"]].concat(),
            "-k",
            USAGE_SPLIT,
        ),
    ];
    for (name, list, named, contract) in cases {
        let out = run_table(&list);
        assert_eq!(out.code, EXIT_USAGE, "{name}");
        assert!(out.stdout.is_empty(), "{name}: stdout");
        let stderr = out.err_text();
        let (reason, after) = stderr.split_once('\n').expect("stderr has a newline");
        assert!(
            reason.contains(named),
            "{name}: reason {reason:?} does not name {named:?}"
        );
        assert_eq!(after, format!("{contract}\n"), "{name}");
    }
}

// Ported from cmd/envelope/help_test.go, against the test table.
#[test]
fn test_suggestion() {
    let cases: &[(&str, Option<&str>)] = &[
        ("splt", Some("split")),
        ("restor", Some("restore")),
        ("keygn", Some("keygen")),
        ("xyzzy", None),
        ("hlep", None),
    ];
    for (token, mean) in cases {
        let out = run_table(&[token]);
        assert_eq!(out.code, EXIT_USAGE, "{token}");
        assert!(out.stdout.is_empty(), "{token}");
        let want = match mean {
            Some(mean) => format!("did you mean \"{mean}\"?\n{}", test_usage()),
            None => test_usage(),
        };
        assert_eq!(out.err_text(), want, "{token}");
    }
}

#[test]
fn test_suggestion_uses_the_raw_token() {
    // The parser finds the command with the trimmed token, but the dispatch
    // uses the raw token. The Go binary gives a suggestion for " split".
    let out = run_table(&[" split"]);
    out.assert_usage(Some(r#"did you mean "split"?"#), &test_usage());
    let out = run_table(&["split "]);
    out.assert_usage(Some(r#"did you mean "split"?"#), &test_usage());
}

#[test]
fn test_root_parse_stops_at_the_trimmed_command_name() {
    // The trimmed " split" names a command, so the root parse stops there and
    // does not read -bogus. The raw " split" is not a command, so the run gives
    // the suggestion (stderr of the Go binary).
    let out = run_table(&[" split", "-bogus"]);
    out.assert_usage(Some(r#"did you mean "split"?"#), &test_usage());
}

/// Gives the arguments of one flag in one of the four syntaxes.
fn flag_args(form: &str, name: &str, value: &str) -> Vec<String> {
    match form {
        "-flag v" => vec![format!("-{name}"), value.to_owned()],
        "-flag=v" => vec![format!("-{name}={value}")],
        "--flag v" => vec![format!("--{name}"), value.to_owned()],
        "--flag=v" => vec![format!("--{name}={value}")],
        _ => panic!("unknown flag form {form}"),
    }
}

const FORMS: [&str; 4] = ["-flag v", "-flag=v", "--flag v", "--flag=v"];

// Ported from cmd/envelope/parity_test.go, against the test table. The Go
// test runs split and restore; this test checks the parsed command for each
// flag kind. A boolean takes no separate value, so its four syntaxes are
// -f, --f, -f=true and --f=true.
#[test]
fn test_flag_syntaxes() {
    let kinds = [
        (
            "path",
            "a b",
            "path=Some(\"a b\") paths=Some([]) strings=Some([]) count=Some(3) force=Some(false)\n",
        ),
        (
            "paths",
            "d,1",
            "path=None paths=Some([\"d,1\"]) strings=Some([]) count=Some(3) force=Some(false)\n",
        ),
        (
            "strings",
            "age1x",
            "path=None paths=Some([]) strings=Some([\"age1x\"]) count=Some(3) force=Some(false)\n",
        ),
        (
            "count",
            "-7",
            "path=None paths=Some([]) strings=Some([]) count=Some(-7) force=Some(false)\n",
        ),
    ];
    for (name, value, want) in kinds {
        for form in FORMS {
            let mut list = vec!["probe".to_owned()];
            list.extend(flag_args(form, name, value));
            let list: Vec<&str> = list.iter().map(String::as_str).collect();
            let out = run_table(&list);
            assert_eq!(out.code, EXIT_OK, "{name} {form}: {out:?}");
            assert_eq!(out.out_text(), want, "{name} {form}");
            assert!(out.stderr.is_empty(), "{name} {form}");
        }
    }
    let want = "path=None paths=Some([]) strings=Some([]) count=Some(3) force=Some(true)\n";
    for form in [
        "-force",
        "--force",
        "-force=true",
        "--force=true",
        "-force=",
        "-force=1",
    ] {
        let out = run_table(&["probe", form]);
        assert_eq!(out.code, EXIT_OK, "{form}");
        assert_eq!(out.out_text(), want, "{form}");
    }
    let out = run_table(&["probe", "--force=false"]);
    assert!(out.out_text().ends_with("force=Some(false)\n"));
}

#[test]
fn test_flag_syntaxes_give_the_same_invocation() {
    let mut seen = Vec::new();
    for form in FORMS {
        let mut list = vec!["split".to_owned()];
        for (name, value) in [
            ("identity", "id"),
            ("recipient", "r1"),
            ("in", "in.bin"),
            ("out", "s"),
            ("k", "4"),
            ("n", "6"),
            ("recipient", "r2"),
        ] {
            list.extend(flag_args(form, name, value));
        }
        let list: Vec<&str> = list.iter().map(String::as_str).collect();
        let out = run_table(&list);
        assert_eq!(out.code, EXIT_OK, "{form}: {out:?}");
        seen.push(out.out_text());
    }
    assert!(seen.windows(2).all(|pair| pair[0] == pair[1]), "{seen:#?}");
}

// Ported from cmd/envelope/parity_test.go, against the test table.
#[test]
fn test_run_is_reentrant() {
    // k n then defaults
    let first = run_table(&["probe", "-count", "9"]);
    assert!(first.out_text().contains("count=Some(9)"));
    let second = run_table(&["probe"]);
    assert!(
        second.out_text().contains("count=Some(3)"),
        "{:?}",
        second.out_text()
    );

    // required flag after set
    assert_eq!(run_table(&["keygen", "-out", "a"]).code, EXIT_OK);
    let out = run_table(&["keygen"]);
    assert_eq!(out.code, EXIT_USAGE);
    assert!(
        out.err_text().contains(r#"Required flag "out" not set"#),
        "{:?}",
        out.err_text()
    );
}

// Each rule of the parser with the stderr of the Go binary (probe of the Go
// binary at v3.12.0 of urfave/cli).
#[test]
fn test_usage_errors() {
    let id = ["-identity", "id", "-in", "in", "-out", "out"];
    let split = |extra: &[&'static str]| -> Vec<&'static str> {
        [["split"].as_slice(), &id, extra].concat()
    };
    let cases: Vec<(Vec<&str>, &str, &str)> = vec![
        (
            vec!["keygen"],
            r#"Required flag "out" not set"#,
            USAGE_KEYGEN,
        ),
        (
            vec!["split"],
            r#"Required flags "identity, in, out" not set"#,
            USAGE_SPLIT,
        ),
        (
            vec!["split", "-identity", "a", "--", "x"],
            r#"Required flags "in, out" not set"#,
            USAGE_SPLIT,
        ),
        (
            vec!["split", "--", "-identity", "x"],
            r#"Required flags "identity, in, out" not set"#,
            USAGE_SPLIT,
        ),
        (
            vec!["restore", "-out", "o"],
            r#"Required flags "identity, in" not set"#,
            USAGE_RESTORE,
        ),
        (
            vec!["keygen", "-bogus"],
            "flag provided but not defined: -bogus",
            USAGE_KEYGEN,
        ),
        (
            vec!["keygen", "-bogus=1"],
            "flag provided but not defined: -bogus",
            USAGE_KEYGEN,
        ),
        (
            vec!["keygen", "-k"],
            "flag provided but not defined: -k",
            USAGE_KEYGEN,
        ),
        (
            vec!["keygen", "---out", "x"],
            "flag provided but not defined: --out",
            USAGE_KEYGEN,
        ),
        (
            vec!["keygen", "--=x"],
            "flag provided but not defined: -",
            USAGE_KEYGEN,
        ),
        (
            vec!["keygen", "-version"],
            "flag provided but not defined: -version",
            USAGE_KEYGEN,
        ),
        (
            vec!["keygen", "-H"],
            "flag provided but not defined: -H",
            USAGE_KEYGEN,
        ),
        (
            vec!["keygen", "x", "-bogus"],
            "flag provided but not defined: -bogus",
            USAGE_KEYGEN,
        ),
        (
            vec!["keygen", "-bogus", "-out", ""],
            "flag provided but not defined: -bogus",
            USAGE_KEYGEN,
        ),
        (
            vec!["keygen", "-out"],
            "flag needs an argument: -out",
            USAGE_KEYGEN,
        ),
        (
            vec!["keygen", "--out"],
            "flag needs an argument: --out",
            USAGE_KEYGEN,
        ),
        (
            vec!["split", "-k"],
            "flag needs an argument: -k",
            USAGE_SPLIT,
        ),
        (
            vec!["keygen", "-out="],
            r#"invalid value "" for flag -out: -out must not be empty"#,
            USAGE_KEYGEN,
        ),
        (
            vec!["keygen", "--out="],
            r#"invalid value "" for flag -out: -out must not be empty"#,
            USAGE_KEYGEN,
        ),
        (
            vec!["keygen", "-out", ""],
            r#"invalid value "" for flag -out: -out must not be empty"#,
            USAGE_KEYGEN,
        ),
        (
            vec!["keygen", "-out", "", "-bogus"],
            r#"invalid value "" for flag -out: -out must not be empty"#,
            USAGE_KEYGEN,
        ),
        (
            vec!["restore", "-in", ""],
            r#"invalid value "" for flag -in: -in must not be empty"#,
            USAGE_RESTORE,
        ),
        (
            vec!["restore", "-in", "a", "-in", ""],
            r#"invalid value "" for flag -in: -in must not be empty"#,
            USAGE_RESTORE,
        ),
        (
            split(&["-recipient="]),
            r#"invalid value "" for flag -recipient: -recipient must not be empty"#,
            USAGE_SPLIT,
        ),
        (
            split(&["-k", "abc"]),
            r#"invalid value "abc" for flag -k: strconv.ParseInt: parsing "abc": invalid syntax"#,
            USAGE_SPLIT,
        ),
        (
            split(&["-k", "1.5"]),
            r#"invalid value "1.5" for flag -k: strconv.ParseInt: parsing "1.5": invalid syntax"#,
            USAGE_SPLIT,
        ),
        (
            split(&["-k", ""]),
            r#"invalid value "" for flag -k: strconv.ParseInt: parsing "": invalid syntax"#,
            USAGE_SPLIT,
        ),
        (
            split(&["-k="]),
            r#"invalid value "" for flag -k: strconv.ParseInt: parsing "": invalid syntax"#,
            USAGE_SPLIT,
        ),
        (
            split(&["-k", " 4"]),
            r#"invalid value " 4" for flag -k: strconv.ParseInt: parsing " 4": invalid syntax"#,
            USAGE_SPLIT,
        ),
        (
            split(&["-k", "99999999999999999999"]),
            r#"invalid value "99999999999999999999" for flag -k: strconv.ParseInt: parsing "99999999999999999999": value out of range"#,
            USAGE_SPLIT,
        ),
        (
            split(&["-k", "é\u{1}\"\\"]),
            r#"invalid value "é\x01\"\\" for flag -k: strconv.ParseInt: parsing "é\x01\"\\": invalid syntax"#,
            USAGE_SPLIT,
        ),
        (
            vec!["probe", "-force=maybe"],
            r#"invalid value "maybe" for flag -force: parse error"#,
            USAGE_PROBE,
        ),
        (
            vec!["keygen", "-out", "x", "extra"],
            "unexpected positional argument",
            USAGE_KEYGEN,
        ),
        (
            vec!["keygen", "extra", "-out", "x"],
            "unexpected positional argument",
            USAGE_KEYGEN,
        ),
        (
            vec!["keygen", "-out", "x", "-1"],
            "unexpected positional argument",
            USAGE_KEYGEN,
        ),
        (
            vec!["keygen", "-out", "x", USAGE_MARK],
            "unexpected positional argument",
            USAGE_KEYGEN,
        ),
        (
            vec!["keygen", "-out", "x", "help"],
            "unexpected positional argument",
            USAGE_KEYGEN,
        ),
        (
            vec!["probe", "-force", "true"],
            "unexpected positional argument",
            USAGE_PROBE,
        ),
        (
            vec!["keygen", "-out", "x", "-"],
            "unexpected positional argument",
            USAGE_KEYGEN,
        ),
        (
            vec!["keygen", "-out", "x", ""],
            "unexpected positional argument",
            USAGE_KEYGEN,
        ),
        // A positional argument with no required flag gives the required flag first.
        (
            vec!["keygen", "extra"],
            r#"Required flag "out" not set"#,
            USAGE_KEYGEN,
        ),
        // "-" stops the parse, so the later -bogus is not seen.
        (
            vec!["keygen", "-", "-bogus"],
            r#"Required flag "out" not set"#,
            USAGE_KEYGEN,
        ),
        // A dash and a byte that is not a letter stops the parse.
        (
            vec!["keygen", "-1"],
            r#"Required flag "out" not set"#,
            USAGE_KEYGEN,
        ),
        (
            vec!["keygen", "-=x"],
            r#"Required flag "out" not set"#,
            USAGE_KEYGEN,
        ),
    ];
    for (list, reason, contract) in cases {
        let out = run_table(&list);
        assert!(
            !out.err_text().contains(USAGE_MARK),
            "{list:?}: marker echoed"
        );
        let stderr = out.err_text();
        assert_eq!(out.code, EXIT_USAGE, "{list:?}: {stderr}");
        assert!(
            out.stdout.is_empty(),
            "{list:?}: stdout {:?}",
            out.out_text()
        );
        assert_eq!(stderr, format!("{reason}\n{contract}\n"), "{list:?}");
    }
}

#[test]
fn test_usage_errors_keep_raw_bytes() {
    // The Go binary reads the second byte as a Latin-1 rune: 0xc3 and 0xff are
    // letters, so the argument is a flag. 0xb0 is not a letter, so it stops
    // the parse.
    for (arg, reason) in [
        (
            b"-\xc3x".as_slice(),
            b"flag provided but not defined: -\xc3x".as_slice(),
        ),
        (b"-\xffx", b"flag provided but not defined: -\xffx"),
        (b"--bo\xffgus", b"flag provided but not defined: -bo\xffgus"),
    ] {
        let out = run_table_args(&[OsString::from("keygen"), OsString::from_vec(arg.to_vec())]);
        assert_eq!(out.code, EXIT_USAGE);
        assert_eq!(
            out.stderr,
            [reason, b"\n", USAGE_KEYGEN.as_bytes(), b"\n"].concat()
        );
    }
    let out = run_table_args(&[
        OsString::from("keygen"),
        OsString::from_vec(b"-\xb0x".to_vec()),
    ]);
    out.assert_usage(Some(r#"Required flag "out" not set"#), USAGE_KEYGEN);
    let out = run_table_args(&[
        OsString::from("probe"),
        OsString::from("-count"),
        OsString::from_vec(b"\xff".to_vec()),
    ]);
    out.assert_usage(
        Some(r#"invalid value "\xff" for flag -count: strconv.ParseInt: parsing "\xff": invalid syntax"#),
        USAGE_PROBE,
    );
}

#[test]
fn test_parser_rules() {
    let probe = |list: &[&str]| run_table(&[["probe"].as_slice(), list].concat()).out_text();
    // A comma is a plain character, and a repeated list flag adds a value.
    assert!(probe(&["-paths", "a,b", "-paths", "c"]).contains(r#"paths=Some(["a,b", "c"])"#));
    assert!(probe(&["-strings", "x", "--strings=y"]).contains(r#"strings=Some(["x", "y"])"#));
    // A repeated single flag keeps the last value.
    assert!(probe(&["-count", "4", "-count", "2"]).contains("count=Some(2)"));
    assert!(probe(&["-path", "a", "-path", "b"]).contains(r#"path=Some("b")"#));
    // The value after the first '=' is the value, with each later '='.
    assert!(probe(&["-path=a=b"]).contains(r#"path=Some("a=b")"#));
    // A separate value can start with a dash.
    assert!(probe(&["-path", "-bogus"]).contains(r#"path=Some("-bogus")"#));
    assert!(probe(&["-count", "-1"]).contains("count=Some(-1)"));
    // White space around a flag is trimmed, but a value keeps its white space.
    assert!(probe(&[" -path", " a "]).contains(r#"path=Some(" a ")"#));
    assert!(probe(&["-path=a "]).contains(r#"path=Some("a ")"#));
    // Base prefixes of Go strconv.ParseInt.
    assert!(probe(&["-count", "0x10"]).contains("count=Some(16)"));
    assert!(probe(&["-count", "010"]).contains("count=Some(8)"));
    assert!(probe(&["-count", "1_000"]).contains("count=Some(1000)"));
    assert!(probe(&["-count", "+4"]).contains("count=Some(4)"));
    // "--" ends the flags.
    let out = run_table(&["keygen", "-out", "x", "--"]);
    assert_eq!(out.code, EXIT_OK, "{out:?}");
    // "--" before a command name at the root.
    let out = run_table(&["--", "stub"]);
    assert_eq!(out.err_text(), "stub is not built yet\n");
}

#[test]
fn test_root_flags_before_a_command() {
    // The root flag -version can be set before a command. It has no effect.
    let out = run_table(&["--version=true", "stub"]);
    assert_eq!(out.code, EXIT_FAILURE);
    assert_eq!(out.err_text(), "stub is not built yet\n");
    // A positional argument before the command name gives the root usage.
    run_table(&["x", "stub"]).assert_usage(None, &test_usage());
}
