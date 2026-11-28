//! The mode selection of `bind` and the map of its pipeline errors, with a
//! fake pipeline.

use std::cell::RefCell;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;

use envelope_pipeline::Feature;

use super::*;
use crate::parser::parse;

fn invocation(args: &[&str]) -> Invocation {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    parse(&args, BIND.flags, |_| false).expect("the arguments parse")
}

/// The result of one call of `bind_with` with buffers and a fake pipeline.
struct Recorded {
    result: Result<(), Error>,
    seen: Option<BindOptions>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// Runs `bind_with` with a fake pipeline that records the options, writes
/// one status line, and gives `error`.
fn record(args: &[&str], error: impl FnOnce() -> Option<envelope_pipeline::Error>) -> Recorded {
    let seen = RefCell::new(None);
    let cancel = Arc::default();
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let result = bind_with(
        &invocation(args),
        &mut Io {
            stdout: &mut stdout,
            stderr: &mut stderr,
            cancel: &cancel,
        },
        |options, status| {
            *seen.borrow_mut() = Some(options.clone());
            status
                .write_all(b"status line\n")
                .expect("write the status");
            error().map_or(Ok(()), Err)
        },
    );
    Recorded {
        result,
        seen: seen.into_inner(),
        stdout,
        stderr,
    }
}

fn paths_of(names: &[&str]) -> Vec<PathBuf> {
    names.iter().map(PathBuf::from).collect()
}

fn strings_of(values: &[&str]) -> Vec<OsString> {
    values.iter().map(OsString::from).collect()
}

/// The error of `parse_recipients` for the string `bogus`. The binary
/// crate cannot name the error of `envelope-key` (D2), so the test gets the
/// error from a split with a real identity.
fn bad_recipient() -> envelope_pipeline::Error {
    let dir = std::env::temp_dir().join(format!("envelope-bind-unit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create the directory");
    let session = Session::new(Cancel::default());
    session.keygen(&dir.join("id.txt")).expect("keygen");
    let error = session
        .split(
            &envelope_pipeline::SplitOptions {
                identity_path: dir.join("id.txt"),
                in_path: dir.join("in.bin"),
                out_dir: dir.join("out"),
                recipients: strings_of(&["bogus"]),
                k: 3,
                n: 5,
            },
            &mut Vec::new(),
        )
        .expect_err("a bad recipient");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(error.is_bad_recipient(), "{error:?}");
    error
}

// Each mode gives its inputs to the pipeline, in the order of the command
// line, and the status lines go to stderr.
#[test]
fn test_bind_gives_each_mode_to_the_pipeline() {
    let rows: Vec<(Vec<&str>, BindMode)> = vec![
        (
            vec![
                "-identity",
                "a",
                "-recipient",
                " r1 ",
                "-identity",
                "b",
                "-out",
                "o",
            ],
            BindMode::Create {
                identity_paths: paths_of(&["a", "b"]),
                recipients: strings_of(&[" r1 "]),
                out_path: PathBuf::from("o"),
            },
        ),
        (
            vec!["-out", "o", "-identity", "a"],
            BindMode::Create {
                identity_paths: paths_of(&["a"]),
                recipients: Vec::new(),
                out_path: PathBuf::from("o"),
            },
        ),
        (
            vec![
                "-add-recipient",
                "r2",
                "-bundle",
                "b.txt",
                "--add-recipient=r1",
            ],
            BindMode::AddRecipient {
                bundle_path: PathBuf::from("b.txt"),
                recipients: strings_of(&["r2", "r1"]),
            },
        ),
        (
            vec![
                "-bundle",
                "b.txt",
                "-replace-identity",
                "y",
                "-replace-identity",
                "x",
            ],
            BindMode::ReplaceIdentity {
                bundle_path: PathBuf::from("b.txt"),
                identity_paths: paths_of(&["y", "x"]),
            },
        ),
    ];
    for (args, mode) in rows {
        let got = record(&args, || None);
        assert!(got.result.is_ok(), "{args:?}: {:?}", got.result);
        assert_eq!(got.seen, Some(BindOptions { mode }), "{args:?}");
        assert_eq!(got.stderr, b"status line\n", "{args:?}");
        assert!(got.stdout.is_empty(), "{args:?}");
    }
}

// A command line with no mode or with two modes does not call the pipeline,
// and gives the usage error of bind with the Go text.
#[test]
fn test_bind_refuses_a_conflict_before_the_pipeline() {
    for args in [
        &[][..],
        &["-bundle", "b"],
        &["-out", "o"],
        &["-identity", "a"],
        &["-identity", "a", "-recipient", "r"],
        &["-out", "o", "-identity", "a", "-bundle", "b"],
        &["-out", "o", "-identity", "a", "-add-recipient", "r"],
        &["-out", "o", "-identity", "a", "-replace-identity", "x"],
        &[
            "-bundle",
            "b",
            "-add-recipient",
            "r",
            "-replace-identity",
            "x",
        ],
        &["-bundle", "b", "-add-recipient", "r", "-recipient", "r"],
        &["-bundle", "b", "-add-recipient", "r", "-identity", "a"],
        &["-bundle", "b", "-add-recipient", "r", "-out", "o"],
        &["-bundle", "b", "-replace-identity", "x", "-recipient", "r"],
        &["-bundle", "b", "-replace-identity", "x", "-identity", "a"],
        &["-bundle", "b", "-replace-identity", "x", "-out", "o"],
        &["-add-recipient", "r"],
        &["-replace-identity", "x"],
    ] {
        let got = record(args, || None);
        assert!(
            matches!(got.result, Err(Error::Usage(_))),
            "{args:?}: {:?}",
            got.result
        );
        assert_eq!(got.seen, None, "{args:?}: the pipeline was called");
        assert_eq!(
            String::from_utf8(got.stderr).expect("UTF-8"),
            format!("{BIND_FLAGS}\n{USAGE_BIND}\n"),
            "{args:?}"
        );
        assert!(got.stdout.is_empty(), "{args:?}");
    }
}

// Go bindAction: an ErrBadRecipient of the pipeline is a usage error with
// the text of the error, no prefix, and the usage lines of bind.
#[test]
fn test_bind_bad_recipient_is_a_usage_error() {
    let got = record(
        &["-identity", "a", "-recipient", "bogus", "-out", "o"],
        || Some(bad_recipient()),
    );
    assert!(
        matches!(got.result, Err(Error::Usage(_))),
        "{:?}",
        got.result
    );
    assert_eq!(
        String::from_utf8(got.stderr).expect("UTF-8"),
        format!("status line\nnot an age recipient: \"bogus\"\n{USAGE_BIND}\n")
    );
    assert!(got.stdout.is_empty());
}

// Each other error of the pipeline is the error of the run, with exit code
// 1, and no usage text.
#[test]
fn test_bind_gives_the_other_pipeline_errors() {
    let got = record(&["-bundle", "b", "-replace-identity", "x"], || {
        Some(envelope_pipeline::Error::NotBuilt(Feature::HybridKeys))
    });
    assert!(
        matches!(
            got.result,
            Err(Error::Pipeline(envelope_pipeline::Error::NotBuilt(
                Feature::HybridKeys
            )))
        ),
        "{:?}",
        got.result
    );
    assert_eq!(got.stderr, b"status line\n");
}

// The row calls the pipeline, and does not use the stub of the table. The
// pipeline gives the Go text of the stat of a missing bundle.
#[test]
fn test_bind_handler_calls_the_pipeline() {
    let cancel = Arc::default();
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let missing = std::env::temp_dir().join(format!(
        "envelope-bind-handler-{}/bundle.txt",
        std::process::id()
    ));
    let result = bind(
        &invocation(&[
            "-bundle",
            missing.to_str().expect("UTF-8"),
            "-add-recipient",
            "r",
        ]),
        &mut Io {
            stdout: &mut stdout,
            stderr: &mut stderr,
            cancel: &cancel,
        },
    );
    let Err(Error::Pipeline(error)) = &result else {
        panic!("{result:?}");
    };
    assert_eq!(
        error.to_string(),
        format!("stat {}: no such file or directory", missing.display())
    );
    assert!(stdout.is_empty() && stderr.is_empty());
    assert!(matches!(BIND.action, Action::Run(_)));
}
