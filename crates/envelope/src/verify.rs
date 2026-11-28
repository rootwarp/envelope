//! The `verify` command and its report.
//!
//! The Go source is `cmd/envelope/verify.go`. The flags `-identity` and
//! `-in` are lists from the first phase, so the command line does not change
//! in a later phase.
//!
//! The report has `n + 4` lines on stdout: the manifest line, one line for
//! each shard, the usable line, the payload line and the result line. The
//! report comes first, also for `damaged` and `unrestorable`. Then the
//! error of the result goes to stderr, and the exit code is 1.

use std::io::{self, Write};
use std::sync::Arc;

use envelope_pipeline::{
    Cancel, PayloadCheck, Session, VerifyOptions, VerifyOutcome, VerifyReport,
};

use crate::app::{Action, Command, Io, required_paths};
use crate::error::Error;
use crate::parser::{Flag, FlagKind, Invocation};
use crate::sticky::StickyWriter;
use crate::usage::{DESCRIPTION_VERIFY, SUMMARY_VERIFY, USAGE_VERIFY};

/// The flag that names the identity files.
const IDENTITY: &str = "identity";

/// The flag that names the shard directories.
const IN: &str = "in";

/// The row of `verify` in the command table.
pub(crate) const VERIFY: Command = Command {
    name: "verify",
    summary: SUMMARY_VERIFY,
    usage: USAGE_VERIFY,
    description: DESCRIPTION_VERIFY,
    flags: &[
        Flag::required(IDENTITY, FlagKind::PathList).with_help("identity `FILE` from keygen"),
        Flag::required(IN, FlagKind::PathList).with_help("shard `DIR`"),
    ],
    action: Action::Run(verify),
};

/// Checks the shard set in `-in` and prints its report.
fn verify(invocation: &Invocation, io: &mut Io<'_>) -> Result<(), Error> {
    let session = Session::new(Cancel::new(Arc::clone(io.cancel)));
    verify_with(invocation, io, |options, status| {
        session.verify(options, status)
    })
}

/// Calls `run` with the options of the command line. The status lines of
/// `run` go to stderr. The report goes to stdout before the error of the
/// result, as in the Go binary. The handler gives the pipeline function as
/// `run`, and a test gives a fake.
///
/// An error with no report, for example a cancel, prints no report.
fn verify_with(
    invocation: &Invocation,
    io: &mut Io<'_>,
    run: impl FnOnce(&VerifyOptions, &mut dyn Write) -> Result<VerifyOutcome, envelope_pipeline::Error>,
) -> Result<(), Error> {
    let options = VerifyOptions {
        identity_paths: required_paths(invocation, IDENTITY),
        in_dirs: required_paths(invocation, IN),
    };
    let VerifyOutcome { report, error } = run(&options, io.stderr)?;
    let written = write_report(io.stdout, &report);
    // Go joins only a real write failure to the error of the result.
    match (error, written) {
        (None, Ok(())) => Ok(()),
        (None, Err(stdout)) => Err(Error::Stdout(stdout)),
        (Some(error), Ok(())) => Err(Error::Pipeline(error)),
        (Some(error), Err(stdout)) => Err(Error::Joined { error, stdout }),
    }
}

/// Writes the `n + 4` lines of `report` to `stdout` through a
/// [`StickyWriter`]: the first write error stops the report, and the
/// function gives that error. Go `writeVerifyReport`.
///
/// Each line is one write, as each `fmt.Fprintf` of the Go binary.
pub(crate) fn write_report(stdout: &mut dyn Write, report: &VerifyReport) -> io::Result<()> {
    let mut sticky = StickyWriter::new(stdout);
    let mut line = |text: String| {
        // The sticky writer keeps the first error, and finish gives it.
        let _ = sticky.write_all(text.as_bytes());
    };
    line(format!("manifest ok: k={} n={}\n", report.k, report.n));
    for shard in &report.shards {
        line(format!("{} {}\n", shard.name, shard.state));
    }
    line(format!(
        "usable {} of {}, need {}\n",
        report.usable, report.n, report.k
    ));
    line(match report.payload {
        PayloadCheck::Skipped => "payload skipped\n".to_owned(),
        PayloadCheck::Failed => "payload failed\n".to_owned(),
        PayloadCheck::Ok { plaintext_len } => format!("payload ok: {plaintext_len} bytes\n"),
    });
    line(format!("result: {}\n", report.result));
    sticky.finish()
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::sync::Arc;

    use envelope_pipeline::{ShardState, ShardStatus, VerifyResult};

    use super::*;
    use crate::parser::parse;

    fn invocation(args: &[&str]) -> Invocation {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        parse(&args, VERIFY.flags, |_| false).expect("the arguments parse")
    }

    fn paths(names: &[&str]) -> Vec<PathBuf> {
        names.iter().map(PathBuf::from).collect()
    }

    /// A report of `n` shards with the states `changed`, for `k = 3`.
    fn report(
        n: usize,
        changed: &[(usize, ShardState)],
        payload: PayloadCheck,
        result: VerifyResult,
    ) -> VerifyReport {
        let mut shards: Vec<ShardStatus> = (0..n)
            .map(|i| ShardStatus {
                name: format!("shard-{i:02}"),
                state: ShardState::Ok,
            })
            .collect();
        for &(index, state) in changed {
            shards[index].state = state;
        }
        let usable = shards.iter().filter(|s| s.state == ShardState::Ok).count();
        VerifyReport {
            k: 3,
            n,
            shards,
            usable,
            payload,
            result,
        }
    }

    fn healthy32() -> VerifyReport {
        report(
            5,
            &[],
            PayloadCheck::Ok { plaintext_len: 32 },
            VerifyResult::Healthy,
        )
    }

    /// The report text of a healthy (3, 5) set of 32 bytes. Go
    /// `wantHealthy32` of `cmd/envelope/verify_test.go`.
    const HEALTHY32: &str = "manifest ok: k=3 n=5\nshard-00 ok\nshard-01 ok\nshard-02 ok\n\
        shard-03 ok\nshard-04 ok\nusable 5 of 5, need 3\npayload ok: 32 bytes\n\
        result: healthy\n";

    fn text(report: &VerifyReport) -> String {
        let mut out = Vec::new();
        write_report(&mut out, report).expect("write the report");
        String::from_utf8(out).expect("UTF-8")
    }

    // The cases of TestVerifyReportGolden of cmd/envelope/verify_test.go.
    #[test]
    fn test_verify_report_golden() {
        use ShardState::{Corrupt, Missing};
        assert_eq!(text(&healthy32()), HEALTHY32);
        assert_eq!(
            text(&report(
                5,
                &[(1, Missing), (2, Corrupt)],
                PayloadCheck::Ok { plaintext_len: 32 },
                VerifyResult::Damaged,
            )),
            "manifest ok: k=3 n=5\nshard-00 ok\nshard-01 missing\nshard-02 corrupt\n\
             shard-03 ok\nshard-04 ok\nusable 3 of 5, need 3\npayload ok: 32 bytes\n\
             result: damaged\n"
        );
        assert_eq!(
            text(&report(
                5,
                &[(3, Missing), (4, Missing)],
                PayloadCheck::Ok { plaintext_len: 32 },
                VerifyResult::Degraded,
            )),
            "manifest ok: k=3 n=5\nshard-00 ok\nshard-01 ok\nshard-02 ok\nshard-03 missing\n\
             shard-04 missing\nusable 3 of 5, need 3\npayload ok: 32 bytes\nresult: degraded\n"
        );
        // The case "payload failed".
        assert_eq!(
            text(&report(
                5,
                &[],
                PayloadCheck::Failed,
                VerifyResult::Unrestorable
            )),
            "manifest ok: k=3 n=5\nshard-00 ok\nshard-01 ok\nshard-02 ok\nshard-03 ok\n\
             shard-04 ok\nusable 5 of 5, need 3\npayload failed\nresult: unrestorable\n"
        );
        // The case "payload skipped".
        assert_eq!(
            text(&report(
                5,
                &[(0, Missing), (1, Missing), (2, Missing)],
                PayloadCheck::Skipped,
                VerifyResult::Unrestorable,
            )),
            "manifest ok: k=3 n=5\nshard-00 missing\nshard-01 missing\nshard-02 missing\n\
             shard-03 ok\nshard-04 ok\nusable 2 of 5, need 3\npayload skipped\n\
             result: unrestorable\n"
        );
    }

    // The report has n + 4 lines: the manifest line, n shard lines in index
    // order, the usable line, the payload line and the result line.
    #[test]
    fn test_report_has_n_plus_4_lines() {
        for n in [2usize, 5, 256] {
            let text = text(&report(
                n,
                &[(n - 1, ShardState::Missing)],
                PayloadCheck::Ok { plaintext_len: 7 },
                VerifyResult::Degraded,
            ));
            let lines: Vec<&str> = text.lines().collect();
            assert_eq!(lines.len(), n + 4, "n {n}");
            assert!(text.ends_with('\n'), "n {n}");
            assert_eq!(lines[0], format!("manifest ok: k=3 n={n}"));
            for (index, line) in lines[1..=n].iter().enumerate() {
                let state = if index == n - 1 { "missing" } else { "ok" };
                assert_eq!(*line, format!("shard-{index:02} {state}"), "n {n}");
            }
            assert_eq!(lines[n + 1], format!("usable {} of {n}, need 3", n - 1));
            assert_eq!(lines[n + 2], "payload ok: 7 bytes");
            assert_eq!(lines[n + 3], "result: degraded");
        }
        assert!(
            text(&report(
                256,
                &[],
                PayloadCheck::Skipped,
                VerifyResult::Unrestorable
            ))
            .contains("\nshard-255 ok\n")
        );
    }

    /// A writer that fails each write after the first `good` writes, and
    /// counts each write.
    struct FailAfter<'a> {
        good: usize,
        calls: &'a Cell<usize>,
        written: Vec<u8>,
    }

    impl Write for FailAfter<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.calls.set(self.calls.get() + 1);
            if self.calls.get() > self.good {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "io: read/write on closed pipe",
                ));
            }
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    // Each line is one write. The first write error stops the report, and
    // the writer gives that error.
    #[test]
    fn test_report_stops_at_the_first_write_error() {
        let calls = Cell::new(0);
        let mut stdout = FailAfter {
            good: 2,
            calls: &calls,
            written: Vec::new(),
        };
        let error = write_report(&mut stdout, &healthy32()).expect_err("the write fails");
        assert_eq!(error.to_string(), "io: read/write on closed pipe");
        assert_eq!(calls.get(), 3, "a write after the first error");
        assert_eq!(stdout.written, b"manifest ok: k=3 n=5\nshard-00 ok\n");

        let calls = Cell::new(0);
        let mut stdout = FailAfter {
            good: usize::MAX,
            calls: &calls,
            written: Vec::new(),
        };
        write_report(&mut stdout, &healthy32()).expect("write");
        assert_eq!(calls.get(), 9, "one write for each line");
    }

    /// Runs `verify_with` with the stdout `stdout` and a fake pipeline that
    /// records the options, writes one status line and gives `outcome`.
    fn record(
        args: &[&str],
        stdout: &mut dyn Write,
        outcome: Result<VerifyOutcome, envelope_pipeline::Error>,
    ) -> (Result<(), Error>, Option<VerifyOptions>, Vec<u8>) {
        let seen = RefCell::new(None);
        let cancel = Arc::default();
        let mut stderr = Vec::new();
        let result = verify_with(
            &invocation(args),
            &mut Io {
                stdout,
                stderr: &mut stderr,
                cancel: &cancel,
            },
            |options, status| {
                *seen.borrow_mut() = Some(options.clone());
                status
                    .write_all(b"status line\n")
                    .expect("write the status");
                outcome
            },
        );
        (result, seen.into_inner(), stderr)
    }

    fn outcome(error: Option<envelope_pipeline::Error>) -> VerifyOutcome {
        VerifyOutcome {
            report: healthy32(),
            error,
        }
    }

    #[test]
    fn test_verify_gives_the_flags_to_the_pipeline() {
        let mut stdout = Vec::new();
        let (result, seen, stderr) = record(
            &[
                "-identity",
                "first.txt",
                "--identity=second.txt",
                "-in",
                "shards/",
            ],
            &mut stdout,
            Ok(outcome(None)),
        );
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(
            seen,
            Some(VerifyOptions {
                identity_paths: paths(&["first.txt", "second.txt"]),
                in_dirs: paths(&["shards/"]),
            })
        );
        assert_eq!(stderr, b"status line\n", "the status lines go to stderr");
        assert_eq!(stdout, HEALTHY32.as_bytes(), "the report goes to stdout");
    }

    // The values of a list flag come in the order of the command line. A
    // comma and a space are plain characters.
    #[test]
    fn test_verify_keeps_the_lists_as_given() {
        let mut stdout = Vec::new();
        let (_, seen, _) = record(
            &[
                "--in",
                "b",
                "-identity",
                "y",
                "-in=a,c",
                "--identity",
                "x ",
                "--in= d",
            ],
            &mut stdout,
            Ok(outcome(None)),
        );
        let seen = seen.expect("the pipeline was called");
        assert_eq!(seen.identity_paths, paths(&["y", "x "]));
        assert_eq!(seen.in_dirs, paths(&["b", "a,c", " d"]));
    }

    // The error of the result comes after the report: damaged and
    // unrestorable print the report and fail.
    #[test]
    fn test_verify_prints_the_report_before_the_error() {
        let mut stdout = Vec::new();
        let (result, _, _) = record(
            &["-identity", "id", "-in", "d"],
            &mut stdout,
            Ok(outcome(Some(envelope_pipeline::Error::Damaged))),
        );
        assert!(
            matches!(
                &result,
                Err(Error::Pipeline(envelope_pipeline::Error::Damaged))
            ),
            "{result:?}"
        );
        assert_eq!(stdout, HEALTHY32.as_bytes());
    }

    // An error with no report prints no report: for example a cancel.
    #[test]
    fn test_verify_with_no_report_prints_nothing() {
        let mut stdout = Vec::new();
        let (result, _, stderr) = record(
            &["-identity", "id", "-in", "d"],
            &mut stdout,
            Err(envelope_pipeline::Error::Canceled),
        );
        assert!(
            matches!(
                &result,
                Err(Error::Pipeline(envelope_pipeline::Error::Canceled))
            ),
            "{result:?}"
        );
        assert!(stdout.is_empty(), "a report after a cancel");
        assert_eq!(stderr, b"status line\n");
    }

    // TestVerifyReportsStdoutFailure and
    // TestVerifyReportsOperationAndOutputFailure: a write failure of the
    // report is the error of a healthy set, and it is joined after the
    // error of a damaged set. No error text holds a line of the report.
    #[test]
    fn test_verify_reports_a_stdout_failure() {
        let calls = Cell::new(0);
        let mut closed = FailAfter {
            good: 0,
            calls: &calls,
            written: Vec::new(),
        };
        let (result, _, _) = record(
            &["-identity", "id", "-in", "d"],
            &mut closed,
            Ok(outcome(None)),
        );
        let Err(Error::Stdout(error)) = &result else {
            panic!("not a stdout error: {result:?}");
        };
        assert_eq!(error.to_string(), "io: read/write on closed pipe");

        let calls = Cell::new(0);
        let mut closed = FailAfter {
            good: 0,
            calls: &calls,
            written: Vec::new(),
        };
        let (result, _, _) = record(
            &["-identity", "id", "-in", "d"],
            &mut closed,
            Ok(outcome(Some(envelope_pipeline::Error::Damaged))),
        );
        let error = result.expect_err("damaged");
        assert!(
            matches!(
                &error,
                Error::Joined {
                    error: envelope_pipeline::Error::Damaged,
                    ..
                }
            ),
            "{error:?}"
        );
        let text = String::from_utf8(error.render()).expect("UTF-8");
        assert_eq!(
            text,
            "shard set is damaged: at least one shard failed its digest\n\
             io: read/write on closed pipe"
        );
        assert!(!text.contains("manifest ok") && !text.contains("result:"));
    }

    // The handler of the row calls the pipeline: the absent manifest comes
    // first for one -in, and the check of each directory for two.
    #[test]
    fn test_verify_handler_calls_the_pipeline() {
        let dir =
            std::env::temp_dir().join(format!("envelope-verify-handler-{}", std::process::id()));
        let shards = dir.join("d");
        let cancel = Arc::default();
        let run = |args: &[&str]| {
            let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
            let result = verify(
                &invocation(args),
                &mut Io {
                    stdout: &mut stdout,
                    stderr: &mut stderr,
                    cancel: &cancel,
                },
            );
            assert!(stdout.is_empty() && stderr.is_empty(), "{args:?}");
            result
        };
        let result = run(&["-identity", "id", "-in", shards.to_str().expect("UTF-8")]);
        assert!(
            matches!(
                &result,
                Err(Error::Pipeline(envelope_pipeline::Error::NoManifest(path)))
                    if *path == shards.join("manifest.age")
            ),
            "{result:?}"
        );
        let a = dir.join("a");
        let result = run(&[
            "-identity",
            "id",
            "-in",
            a.to_str().expect("UTF-8"),
            "-in",
            "b",
        ]);
        assert!(
            matches!(
                &result,
                Err(Error::Pipeline(envelope_pipeline::Error::InDir(e))) if e.path() == a
            ),
            "{result:?}"
        );
        assert!(!dir.exists(), "verify made a file");
    }
}
