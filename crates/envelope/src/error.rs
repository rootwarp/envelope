//! The error of a run, the usage failure and the exit code contract.
//!
//! The exit codes are 0 (success), 1 (failure) and 2 (usage). [`usage_fail`]
//! is the only function that makes the error for exit code 2, and
//! [`exit_code`] is the only mapping from an error to an exit code.

use std::fmt;
use std::io::{self, Write};

use crate::strconv::{NumError, quote};

const EXIT_OK: i32 = 0;
const EXIT_FAILURE: i32 = 1;
const EXIT_USAGE: i32 = 2;

/// The error of a run.
#[derive(Debug)]
pub enum Error {
    /// The command line is not valid. [`usage_fail`] wrote the reason and the
    /// contract line to stderr. The exit code is 2.
    Usage(UsageFailed),
    /// The command has no pipeline function yet. The exit code is 1.
    NotBuilt(&'static str),
    /// A pipeline function failed. The text is the text of the pipeline
    /// error. The exit code is 1.
    Pipeline(envelope_pipeline::Error),
    /// A write to stdout failed. The exit code is 1.
    Stdout(io::Error),
    /// A pipeline function failed, and the write of its report to stdout
    /// also failed. The text has one line for each error, as Go
    /// `errors.Join` gives. The exit code is 1.
    Joined {
        /// The error of the pipeline function.
        error: envelope_pipeline::Error,
        /// The error of the write to stdout.
        stdout: io::Error,
    },
}

impl From<envelope_pipeline::Error> for Error {
    fn from(error: envelope_pipeline::Error) -> Error {
        Error::Pipeline(error)
    }
}

impl Error {
    /// The text of the error, as bytes. The text of a pipeline error can hold
    /// a path with bytes that are not UTF-8. The Go binary writes these bytes
    /// as they are.
    pub(crate) fn render(&self) -> Vec<u8> {
        match self {
            Error::Pipeline(error) => error.render(),
            Error::Joined { error, stdout } => [
                error.render().as_slice(),
                b"\n",
                stdout.to_string().as_bytes(),
            ]
            .concat(),
            other => other.to_string().into_bytes(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Usage(failed) => match &failed.reason {
                Some(reason) => write!(f, "invalid usage: {reason}"),
                None => f.write_str("invalid usage"),
            },
            Error::NotBuilt(command) => write!(f, "{command} is not built yet"),
            Error::Pipeline(error) => write!(f, "{error}"),
            Error::Stdout(error) => write!(f, "{error}"),
            Error::Joined { error, stdout } => write!(f, "{error}\n{stdout}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Pipeline(error) | Error::Joined { error, .. } => Some(error),
            Error::Stdout(error) => Some(error),
            Error::Usage(_) | Error::NotBuilt(_) => None,
        }
    }
}

/// The proof that [`usage_fail`] wrote a usage error to stderr. Only
/// [`usage_fail`] can make a value of this type.
#[derive(Debug)]
pub struct UsageFailed {
    reason: Option<UsageReason>,
}

/// The reason of a usage error. Each text is the text of the Go binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UsageReason {
    /// The flag name, without the dashes and the value.
    UnknownFlag(Vec<u8>),
    /// The argument of the flag, with its dashes.
    MissingValue(Vec<u8>),
    /// The value is not valid for the flag.
    InvalidValue {
        value: Vec<u8>,
        flag: &'static str,
        cause: ValueError,
    },
    /// The names of the required flags that the command line does not set.
    RequiredFlags(Vec<&'static str>),
    /// The command takes no positional argument.
    Positional,
    /// The nearest command name to an unknown command.
    DidYouMean(&'static str),
    /// A check of the handler refused the command line, for example the
    /// shard counts of `split`. The bytes are the text of the error of the
    /// check, as Go `usageFail` prints it.
    Rejected(Vec<u8>),
}

/// The reason that a flag refuses a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ValueError {
    /// The value of a path flag or a list flag is empty.
    Empty,
    /// The value of an integer flag is not an integer.
    Integer(NumError),
    /// The value of a boolean flag is not a boolean.
    Boolean,
}

impl UsageReason {
    /// The text of the reason. A flag name or an argument can contain bytes
    /// that are not UTF-8. The Go binary writes these bytes as they are, so
    /// the text is bytes.
    pub(crate) fn render(&self) -> Vec<u8> {
        match self {
            UsageReason::UnknownFlag(name) => {
                [b"flag provided but not defined: -".as_slice(), name].concat()
            }
            UsageReason::MissingValue(arg) => {
                [b"flag needs an argument: ".as_slice(), arg].concat()
            }
            UsageReason::InvalidValue { value, flag, cause } => {
                let cause = match cause {
                    ValueError::Empty => format!("-{flag} must not be empty"),
                    ValueError::Integer(error) => error.to_string(),
                    ValueError::Boolean => "parse error".to_owned(),
                };
                format!("invalid value {} for flag -{flag}: {cause}", quote(value)).into_bytes()
            }
            UsageReason::RequiredFlags(names) => match names.as_slice() {
                [name] => format!("Required flag {} not set", quote(name.as_bytes())),
                _ => format!(
                    "Required flags {} not set",
                    quote(names.join(", ").as_bytes())
                ),
            }
            .into_bytes(),
            UsageReason::Positional => b"unexpected positional argument".to_vec(),
            UsageReason::DidYouMean(name) => {
                format!("did you mean {}?", quote(name.as_bytes())).into_bytes()
            }
            UsageReason::Rejected(text) => text.clone(),
        }
    }
}

impl fmt::Display for UsageReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&String::from_utf8_lossy(&self.render()))
    }
}

/// Writes the reason, if there is one, and the contract line to stderr. Gives
/// the error for exit code 2. [`exit_code`] does not print it again.
///
/// The Go binary does not check a write to stderr, so this function also does
/// not check it.
pub(crate) fn usage_fail(
    stderr: &mut dyn Write,
    contract: &str,
    reason: Option<UsageReason>,
) -> Error {
    if let Some(reason) = &reason {
        let _ = stderr.write_all(&reason.render());
        let _ = stderr.write_all(b"\n");
    }
    let _ = writeln!(
        stderr,
        "{}",
        contract.strip_suffix('\n').unwrap_or(contract)
    );
    Error::Usage(UsageFailed { reason })
}

/// Gives the exit code of a run. For an error that is not a usage error, the
/// function writes the error to stderr one time.
pub(crate) fn exit_code(result: Result<(), Error>, stderr: &mut dyn Write) -> i32 {
    match result {
        Ok(()) => EXIT_OK,
        Err(Error::Usage(_)) => EXIT_USAGE,
        Err(error) => {
            // The Go binary does not check this write either.
            let _ = stderr.write_all(&error.render());
            let _ = stderr.write_all(b"\n");
            EXIT_FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strconv::parse_int;

    /// The pipeline error of `recipient` for the missing relative path
    /// `name`. The name has a prefix that no test makes, in a directory that
    /// does not exist.
    fn missing_identity(name: &[u8]) -> envelope_pipeline::Error {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        use std::path::Path;

        let path = Path::new(OsStr::from_bytes(name));
        assert!(!path.exists(), "the test path exists");
        envelope_pipeline::Session::new(envelope_pipeline::Cancel::default())
            .recipient(path)
            .expect_err("the path does not exist")
    }

    fn text(reason: UsageReason) -> Vec<u8> {
        reason.render()
    }

    #[test]
    fn test_usage_reason_texts_are_the_go_texts() {
        let cases: Vec<(UsageReason, &[u8])> = vec![
            (
                UsageReason::UnknownFlag(b"bogus".to_vec()),
                b"flag provided but not defined: -bogus",
            ),
            (
                UsageReason::UnknownFlag(b"bo\xffgus".to_vec()),
                b"flag provided but not defined: -bo\xffgus",
            ),
            (
                UsageReason::MissingValue(b"--out".to_vec()),
                b"flag needs an argument: --out",
            ),
            (
                UsageReason::InvalidValue {
                    value: Vec::new(),
                    flag: "out",
                    cause: ValueError::Empty,
                },
                b"invalid value \"\" for flag -out: -out must not be empty",
            ),
            (
                UsageReason::InvalidValue {
                    value: b"abc".to_vec(),
                    flag: "k",
                    cause: ValueError::Integer(parse_int(b"abc").unwrap_err()),
                },
                b"invalid value \"abc\" for flag -k: strconv.ParseInt: parsing \"abc\": invalid syntax",
            ),
            (
                UsageReason::InvalidValue {
                    value: b"\xa0".to_vec(),
                    flag: "version",
                    cause: ValueError::Boolean,
                },
                b"invalid value \"\\xa0\" for flag -version: parse error",
            ),
            (
                UsageReason::RequiredFlags(vec!["out"]),
                b"Required flag \"out\" not set",
            ),
            (
                UsageReason::RequiredFlags(vec!["identity", "in", "out"]),
                b"Required flags \"identity, in, out\" not set",
            ),
            (UsageReason::Positional, b"unexpected positional argument"),
            (
                UsageReason::DidYouMean("split"),
                b"did you mean \"split\"?",
            ),
            (
                UsageReason::Rejected(b"n must be greater than k".to_vec()),
                b"n must be greater than k",
            ),
        ];
        for (reason, want) in cases {
            assert_eq!(text(reason.clone()), want, "{reason:?}");
        }
    }

    #[test]
    fn test_usage_fail_writes_reason_and_contract() {
        let mut stderr = Vec::new();
        let error = usage_fail(
            &mut stderr,
            "envelope -version\n",
            Some(UsageReason::Positional),
        );
        assert!(matches!(error, Error::Usage(_)));
        assert_eq!(
            stderr,
            b"unexpected positional argument\nenvelope -version\n"
        );
    }

    #[test]
    fn test_usage_fail_with_no_reason_writes_only_contract() {
        let mut stderr = Vec::new();
        let error = usage_fail(&mut stderr, "envelope a\nenvelope b", None);
        assert!(matches!(error, Error::Usage(_)));
        assert_eq!(stderr, b"envelope a\nenvelope b\n");
    }

    #[test]
    fn test_usage_fail_writes_raw_bytes_of_a_flag_name() {
        let mut stderr = Vec::new();
        usage_fail(
            &mut stderr,
            "c",
            Some(UsageReason::UnknownFlag(b"\xff".to_vec())),
        );
        assert_eq!(stderr, b"flag provided but not defined: -\xff\nc\n");
    }

    #[test]
    fn test_exit_code_maps_each_result() {
        let mut stderr = Vec::new();
        assert_eq!(exit_code(Ok(()), &mut stderr), 0);
        assert!(stderr.is_empty());

        let mut usage_stderr = Vec::new();
        let usage = usage_fail(&mut usage_stderr, "contract", None);
        let mut stderr = Vec::new();
        assert_eq!(exit_code(Err(usage), &mut stderr), 2);
        assert!(stderr.is_empty(), "a usage error is not printed again");

        let mut stderr = Vec::new();
        assert_eq!(exit_code(Err(Error::NotBuilt("keygen")), &mut stderr), 1);
        assert_eq!(stderr, b"keygen is not built yet\n");

        let mut stderr = Vec::new();
        let pipeline = Error::from(missing_identity(b"missing.txt"));
        assert_eq!(exit_code(Err(pipeline), &mut stderr), 1);
        assert_eq!(stderr, b"open missing.txt: no such file or directory\n");

        // The bytes of a path that are not UTF-8 go to stderr as they are.
        let mut stderr = Vec::new();
        let pipeline = Error::from(missing_identity(b"missing\xff.txt"));
        assert_eq!(exit_code(Err(pipeline), &mut stderr), 1);
        assert_eq!(stderr, b"open missing\xff.txt: no such file or directory\n");

        let mut stderr = Vec::new();
        let broken = io::Error::new(io::ErrorKind::BrokenPipe, "io: read/write on closed pipe");
        assert_eq!(exit_code(Err(Error::Stdout(broken)), &mut stderr), 1);
        assert_eq!(stderr, b"io: read/write on closed pipe\n");
    }

    #[test]
    fn test_error_display() {
        let mut sink = Vec::new();
        let usage = usage_fail(&mut sink, "c", Some(UsageReason::Positional));
        assert_eq!(
            usage.to_string(),
            "invalid usage: unexpected positional argument"
        );
        let bare = usage_fail(&mut sink, "c", None);
        assert_eq!(bare.to_string(), "invalid usage");
        assert_eq!(
            Error::NotBuilt("split").to_string(),
            "split is not built yet"
        );
        let stdout = Error::Stdout(io::Error::other("full"));
        assert_eq!(stdout.to_string(), "full");
        assert!(std::error::Error::source(&stdout).is_some());
        assert!(std::error::Error::source(&usage).is_none());
        let pipeline = Error::from(missing_identity(b"missing.txt"));
        assert_eq!(
            pipeline.to_string(),
            "open missing.txt: no such file or directory"
        );
        assert!(std::error::Error::source(&pipeline).is_some());

        // Go errors.Join: one line for each error, the error of the command
        // first.
        let joined = Error::Joined {
            error: envelope_pipeline::Error::Damaged,
            stdout: io::Error::other("write /dev/stdout: no space left on device"),
        };
        let want = "shard set is damaged: at least one shard failed its digest\n\
                    write /dev/stdout: no space left on device";
        assert_eq!(joined.to_string(), want);
        assert_eq!(joined.render(), want.as_bytes());
        assert!(std::error::Error::source(&joined).is_some());
        let mut stderr = Vec::new();
        assert_eq!(exit_code(Err(joined), &mut stderr), 1);
        assert_eq!(stderr, format!("{want}\n").into_bytes());
    }
}
