//! The `restore` command.
//!
//! The Go source is the `restore` row of the command table in
//! `cmd/envelope/app.go`. The flags `-identity` and `-in` are lists from the
//! first phase, so the command line does not change in a later phase.

use std::io::Write;
use std::sync::Arc;

use envelope_pipeline::{Cancel, RestoreOptions, Session};

use crate::app::{Action, Command, Io, required_path, required_paths};
use crate::error::Error;
use crate::parser::{Flag, FlagKind, Invocation};
use crate::usage::{DESCRIPTION_RESTORE, SUMMARY_RESTORE, USAGE_RESTORE};

/// The flag that names the identity files.
const IDENTITY: &str = "identity";

/// The flag that names the shard directories.
const IN: &str = "in";

/// The flag that names the output file.
const OUT: &str = "out";

/// The row of `restore` in the command table.
pub(crate) const RESTORE: Command = Command {
    name: "restore",
    summary: SUMMARY_RESTORE,
    usage: USAGE_RESTORE,
    description: DESCRIPTION_RESTORE,
    flags: &[
        Flag::required(IDENTITY, FlagKind::PathList).with_help("identity `FILE` from keygen"),
        Flag::required(IN, FlagKind::PathList).with_help("shard `DIR`"),
        Flag::required(OUT, FlagKind::Path).with_help("output `FILE`"),
    ],
    action: Action::Run(restore),
};

/// Restores the file of the shard set in `-in` to `-out`.
fn restore(invocation: &Invocation, io: &mut Io<'_>) -> Result<(), Error> {
    let session = Session::new(Cancel::new(Arc::clone(io.cancel)));
    restore_with(invocation, io, |options, status| {
        session.restore(options, status)
    })
}

/// Calls `run` with the options of the command line. The status lines of
/// `run` go to stderr, and stdout stays empty, as in the Go binary. The
/// handler gives the pipeline function as `run`, and a test gives a fake.
fn restore_with(
    invocation: &Invocation,
    io: &mut Io<'_>,
    run: impl FnOnce(&RestoreOptions, &mut dyn Write) -> Result<(), envelope_pipeline::Error>,
) -> Result<(), Error> {
    let options = RestoreOptions {
        identity_paths: required_paths(invocation, IDENTITY),
        in_dirs: required_paths(invocation, IN),
        out_path: required_path(invocation, OUT).to_path_buf(),
    };
    run(&options, io.stderr)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::sync::Arc;

    use envelope_pipeline::Feature;

    use super::*;
    use crate::parser::parse;

    fn invocation(args: &[&str]) -> Invocation {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        parse(&args, RESTORE.flags, |_| false).expect("the arguments parse")
    }

    fn paths(names: &[&str]) -> Vec<PathBuf> {
        names.iter().map(PathBuf::from).collect()
    }

    /// Runs `restore_with` with buffers and a fake pipeline that records the
    /// options and writes one status line. Gives the result, the options and
    /// the bytes of stdout and stderr.
    fn record(args: &[&str]) -> (Result<(), Error>, Option<RestoreOptions>, Vec<u8>, Vec<u8>) {
        let seen = RefCell::new(None);
        let cancel = Arc::default();
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let result = restore_with(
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
                Ok(())
            },
        );
        (result, seen.into_inner(), stdout, stderr)
    }

    #[test]
    fn test_restore_gives_the_flags_to_the_pipeline() {
        let (result, seen, stdout, stderr) = record(&[
            "-identity",
            "first.txt",
            "--identity=second.txt",
            "-in",
            "shards/",
            "-out",
            "secret.bin",
        ]);
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(
            seen,
            Some(RestoreOptions {
                identity_paths: paths(&["first.txt", "second.txt"]),
                in_dirs: paths(&["shards/"]),
                out_path: PathBuf::from("secret.bin"),
            })
        );
        assert_eq!(stderr, b"status line\n", "the status lines go to stderr");
        assert!(stdout.is_empty(), "restore wrote on stdout");
    }

    // Ported from TestCommaDirectoryIsOneDirectory and
    // TestTrailingSpaceDirectory of cmd/envelope/indir_test.go: a comma is a
    // plain character, and a space is not trimmed.
    #[test]
    fn test_restore_keeps_each_value_as_given() {
        for (value, want) in [("a,b", "a,b"), ("shards ", "shards "), (" a", " a")] {
            let (result, seen, _, _) = record(&["-identity", "id", "-in", value, "-out", "o"]);
            assert!(result.is_ok(), "{value:?}: {result:?}");
            let seen = seen.expect("the pipeline was called");
            assert_eq!(seen.in_dirs, paths(&[want]), "{value:?}");
        }
    }

    // The values of a list flag come in the order of the command line, in
    // each flag form.
    #[test]
    fn test_restore_keeps_the_order_of_the_lists() {
        let (result, seen, _, _) = record(&[
            "--in",
            "b",
            "-identity",
            "y",
            "-in=a",
            "--identity",
            "x",
            "--in=c",
            "-out",
            "o",
        ]);
        assert!(result.is_ok(), "{result:?}");
        let seen = seen.expect("the pipeline was called");
        assert_eq!(seen.identity_paths, paths(&["y", "x"]));
        assert_eq!(seen.in_dirs, paths(&["b", "a", "c"]));
    }

    // Ported from TestFlagAccumulationForms of cmd/envelope/indir_test.go:
    // each form of the flag and each mix of forms adds a directory in the
    // order of the command line. The Go test also restores and reads the
    // order from stderr, and that part needs the pipeline of many
    // directories.
    #[test]
    fn test_restore_flag_accumulation_forms() {
        for (name, forms, want) in [
            ("-in a -in b", &["-in", "a", "-in", "b"][..], ["a", "b"]),
            ("-in=a -in=b", &["-in=a", "-in=b"], ["a", "b"]),
            ("--in a --in b", &["--in", "a", "--in", "b"], ["a", "b"]),
            ("--in=a --in=b", &["--in=a", "--in=b"], ["a", "b"]),
            ("-in a --in=b", &["-in", "a", "--in=b"], ["a", "b"]),
            ("--in a -in=b", &["--in", "a", "-in=b"], ["a", "b"]),
            ("-in=a --in b", &["-in=a", "--in", "b"], ["a", "b"]),
            ("-in b -in a", &["-in", "b", "-in", "a"], ["b", "a"]),
        ] {
            let args: Vec<&str> = ["-identity", "id"]
                .into_iter()
                .chain(forms.iter().copied())
                .chain(["-out", "out.bin"])
                .collect();
            let (result, seen, _, _) = record(&args);
            assert!(result.is_ok(), "{name}: {result:?}");
            let seen = seen.expect("the pipeline was called");
            assert_eq!(seen.in_dirs, paths(&want), "{name}");
        }
    }

    #[test]
    fn test_restore_gives_the_pipeline_error() {
        let cancel = Arc::default();
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let result = restore_with(
            &invocation(&["-identity", "id", "-in", "d", "-out", "o"]),
            &mut Io {
                stdout: &mut stdout,
                stderr: &mut stderr,
                cancel: &cancel,
            },
            |_, _| Err(envelope_pipeline::Error::NotBuilt(Feature::RestoreBundle)),
        );
        assert!(
            matches!(
                &result,
                Err(Error::Pipeline(envelope_pipeline::Error::NotBuilt(
                    Feature::RestoreBundle
                )))
            ),
            "{result:?}"
        );
        assert!(stdout.is_empty() && stderr.is_empty());
    }

    /// Runs the handler of the row with buffers.
    fn run_handler(args: &[&str]) -> (Result<(), Error>, Vec<u8>, Vec<u8>) {
        let cancel = Arc::default();
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let result = restore(
            &invocation(args),
            &mut Io {
                stdout: &mut stdout,
                stderr: &mut stderr,
                cancel: &cancel,
            },
        );
        (result, stdout, stderr)
    }

    #[test]
    fn test_restore_handler_calls_the_pipeline() {
        // The pipeline reads the absent manifest first.
        let dir =
            std::env::temp_dir().join(format!("envelope-restore-handler-{}", std::process::id()));
        let shards = dir.join("d");
        let args = [
            "-identity",
            "id",
            "-in",
            shards.to_str().expect("UTF-8"),
            "-out",
            "o",
        ];
        let (result, stdout, stderr) = run_handler(&args);
        assert!(
            matches!(
                &result,
                Err(Error::Pipeline(envelope_pipeline::Error::NoManifest(path)))
                    if *path == shards.join("manifest.age")
            ),
            "{result:?}"
        );
        assert!(stdout.is_empty() && stderr.is_empty());
        assert!(!dir.exists(), "restore made a file");

        // Two -in values: the pipeline checks each directory first.
        let a = dir.join("a");
        let args = [
            "-identity",
            "id",
            "-in",
            a.to_str().expect("UTF-8"),
            "-in",
            "b",
            "-out",
            "o",
        ];
        let (result, stdout, stderr) = run_handler(&args);
        assert!(
            matches!(
                &result,
                Err(Error::Pipeline(envelope_pipeline::Error::InDir(e))) if e.path() == a
            ),
            "{result:?}"
        );
        assert!(stdout.is_empty() && stderr.is_empty());
        assert!(!dir.exists(), "restore made a file");
    }
}
