//! The `split` command.
//!
//! The Go source is the `split` row of the command table in
//! `cmd/envelope/app.go`. The flag `-recipient` is not in the table yet. It
//! comes with the bundles, because a flag whose only result is an error is
//! worse than no flag.
//!
//! The handler checks `(k, n)` before it calls the pipeline, as the Go
//! handler does. A bad geometry is a usage error with the Go text, and no
//! file changes. The pipeline writes a v1 shard set, and its two status
//! lines go to stderr.

use std::io::Write;
use std::sync::Arc;

use envelope_pipeline::{Cancel, Session, SplitOptions, validate_kn};

use crate::app::{Action, Command, Io, integer, required_path};
use crate::error::{Error, UsageReason, usage_fail};
use crate::parser::{Flag, FlagKind, Invocation};
use crate::usage::{DESCRIPTION_SPLIT, SUMMARY_SPLIT, USAGE_SPLIT};

/// The flag that names the identity file.
const IDENTITY: &str = "identity";

/// The flag that names the input file.
const IN: &str = "in";

/// The flag that names the output directory.
const OUT: &str = "out";

/// The flag of the number of data shards.
const K: &str = "k";

/// The flag of the number of shards in total.
const N: &str = "n";

/// The default of `-k`. Go `defaultK`.
const DEFAULT_K: i64 = 3;

/// The default of `-n`. Go `defaultN`.
const DEFAULT_N: i64 = 5;

/// The row of `split` in the command table.
pub(crate) const SPLIT: Command = Command {
    name: "split",
    summary: SUMMARY_SPLIT,
    usage: USAGE_SPLIT,
    description: DESCRIPTION_SPLIT,
    flags: &[
        Flag::required(IDENTITY, FlagKind::Path).with_help("identity `FILE` from keygen"),
        Flag::required(IN, FlagKind::Path).with_help("input `FILE`"),
        Flag::required(OUT, FlagKind::Path).with_help("output `DIR`"),
        Flag::optional(K, FlagKind::Integer { default: DEFAULT_K })
            .with_help("shards needed to restore"),
        Flag::optional(N, FlagKind::Integer { default: DEFAULT_N }).with_help("total shards"),
    ],
    action: Action::Run(split),
};

/// Splits the file of `-in` into a shard set in `-out`.
fn split(invocation: &Invocation, io: &mut Io<'_>) -> Result<(), Error> {
    let session = Session::new(Cancel::new(Arc::clone(io.cancel)));
    split_with(invocation, io, |options, status| {
        session.split(options, status).map(drop)
    })
}

/// Checks `(k, n)`, then calls `run` with the options of the command line.
/// The status lines of `run` go to stderr, and stdout stays empty, as in the
/// Go binary. The handler gives the pipeline function as `run`, and a test
/// gives a fake.
///
/// A bad geometry gives the usage error of `split` with the Go text, and
/// `run` is not called. Thus no file changes.
fn split_with(
    invocation: &Invocation,
    io: &mut Io<'_>,
    run: impl FnOnce(&SplitOptions, &mut dyn Write) -> Result<(), envelope_pipeline::Error>,
) -> Result<(), Error> {
    let (k, n) = match validate_kn(integer(invocation, K), integer(invocation, N)) {
        Ok(geometry) => geometry,
        Err(error) => {
            let reason = UsageReason::Rejected(error.render());
            return Err(usage_fail(io.stderr, USAGE_SPLIT, Some(reason)));
        }
    };
    let options = SplitOptions {
        identity_path: required_path(invocation, IDENTITY).to_path_buf(),
        in_path: required_path(invocation, IN).to_path_buf(),
        out_dir: required_path(invocation, OUT).to_path_buf(),
        k,
        n,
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
        parse(&args, SPLIT.flags, |_| false).expect("the arguments parse")
    }

    /// The result of one call of `split_with` with buffers and a fake
    /// pipeline.
    struct Recorded {
        result: Result<(), Error>,
        seen: Option<SplitOptions>,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    }

    /// Runs `split_with` with buffers and a fake pipeline that records the
    /// options and writes one status line.
    fn record(args: &[&str]) -> Recorded {
        let seen = RefCell::new(None);
        let cancel = Arc::default();
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let result = split_with(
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
        Recorded {
            result,
            seen: seen.into_inner(),
            stdout,
            stderr,
        }
    }

    fn options(k: usize, n: usize) -> SplitOptions {
        SplitOptions {
            identity_path: PathBuf::from("id.txt"),
            in_path: PathBuf::from("secret.bin"),
            out_dir: PathBuf::from("shards/"),
            k,
            n,
        }
    }

    const PATHS: [&str; 6] = [
        "-identity",
        "id.txt",
        "-in",
        "secret.bin",
        "-out",
        "shards/",
    ];

    #[test]
    fn test_split_gives_the_flags_to_the_pipeline() {
        for (extra, k, n) in [
            (&[][..], 3, 5),
            (&["-k", "4", "-n", "6"], 4, 6),
            (&["--n=4"], 3, 4),
            (&["-k", "1", "-n", "256"], 1, 256),
            (&["-k", "2", "-k", "4", "-n", "7"], 4, 7),
        ] {
            let got = record(&[&PATHS[..], extra].concat());
            assert!(got.result.is_ok(), "{extra:?}: {:?}", got.result);
            assert_eq!(got.seen, Some(options(k, n)), "{extra:?}");
            assert_eq!(
                got.stderr, b"status line\n",
                "the status lines go to stderr"
            );
            assert!(got.stdout.is_empty(), "split wrote on stdout");
        }
    }

    // The check of (k, n) comes before the pipeline: a bad geometry does not
    // call it, and gives the usage error of split with the Go text.
    #[test]
    fn test_split_checks_the_geometry_before_the_pipeline() {
        for (extra, reason) in [
            (&["-k", "0"][..], "k must be at least 1"),
            (&["-k", "5", "-n", "3"], "n must be greater than k"),
            (&["-n", "3", "-k", "3"], "n must be greater than k"),
            (&["-n", "257"], "n must not exceed 256"),
        ] {
            let got = record(&[&PATHS[..], extra].concat());
            assert!(
                matches!(got.result, Err(Error::Usage(_))),
                "{extra:?}: {:?}",
                got.result
            );
            assert_eq!(got.seen, None, "{extra:?}: the pipeline was called");
            assert_eq!(
                String::from_utf8(got.stderr).expect("UTF-8"),
                format!("{reason}\n{USAGE_SPLIT}\n"),
                "{extra:?}"
            );
            assert!(got.stdout.is_empty(), "{extra:?}");
        }
    }

    #[test]
    fn test_split_gives_the_pipeline_error() {
        let cancel = Arc::default();
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let result = split_with(
            &invocation(&PATHS),
            &mut Io {
                stdout: &mut stdout,
                stderr: &mut stderr,
                cancel: &cancel,
            },
            |_, _| Err(envelope_pipeline::Error::NotBuilt(Feature::SplitBundle)),
        );
        assert!(
            matches!(
                &result,
                Err(Error::Pipeline(envelope_pipeline::Error::NotBuilt(
                    Feature::SplitBundle
                )))
            ),
            "{result:?}"
        );
        assert!(stdout.is_empty() && stderr.is_empty());
    }

    // The row calls the pipeline and does not use the stub of the table. The
    // pipeline reads the identity first, so an absent identity gives the Go
    // text of the open, and no file is made.
    #[test]
    fn test_split_handler_calls_the_pipeline() {
        let dir =
            std::env::temp_dir().join(format!("envelope-split-handler-{}", std::process::id()));
        let path = |name: &str| dir.join(name).to_str().expect("UTF-8").to_owned();
        let (identity, input, out) = (path("id.txt"), path("secret.bin"), path("shards"));
        let args = ["-identity", &identity, "-in", &input, "-out", &out];
        let cancel = Arc::default();
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let result = split(
            &invocation(&args),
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
            format!("open {identity}: no such file or directory")
        );
        assert!(stdout.is_empty() && stderr.is_empty());
        assert!(!dir.exists(), "split made a file");
        assert!(matches!(SPLIT.action, Action::Run(_)));
    }
}
