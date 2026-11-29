//! The `recipient` command.
//!
//! The Go source is `cmd/envelope/recipient.go`.

use std::path::Path;
use std::sync::Arc;

use envelope_pipeline::{Cancel, Session};

use crate::app::{Action, Command, Io, required_path};
use crate::error::Error;
use crate::parser::{Flag, FlagKind, Invocation};
use crate::usage::{DESCRIPTION_RECIPIENT, SUMMARY_RECIPIENT, USAGE_RECIPIENT};

/// The flag that names the identity file.
const IDENTITY: &str = "identity";

/// The row of `recipient` in the command table.
pub(crate) const RECIPIENT: Command = Command {
    name: "recipient",
    summary: SUMMARY_RECIPIENT,
    usage: USAGE_RECIPIENT,
    description: DESCRIPTION_RECIPIENT,
    flags: &[Flag::required(IDENTITY, FlagKind::Path).with_help("identity `FILE` from keygen")],
    action: Action::Run(recipient),
};

/// Prints each recipient of the identity file of `-identity` on one line of
/// stdout.
fn recipient(invocation: &Invocation, io: &mut Io<'_>) -> Result<(), Error> {
    let session = Session::new(Cancel::new(Arc::clone(io.signals.cancel())));
    recipient_with(invocation, io, |path| session.recipient(path))
}

/// Calls `recipients` with the path of `-identity` and prints each recipient
/// with a newline, in the order that `recipients` gives. The handler gives
/// the pipeline function as `recipients`, and a test gives a fake.
///
/// The first write error stops the output, as in the Go binary.
fn recipient_with(
    invocation: &Invocation,
    io: &mut Io<'_>,
    recipients: impl FnOnce(&Path) -> Result<Vec<String>, envelope_pipeline::Error>,
) -> Result<(), Error> {
    for recipient in recipients(required_path(invocation, IDENTITY))? {
        let line = format!("{recipient}\n");
        io.stdout
            .write_all(line.as_bytes())
            .map_err(Error::Stdout)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::ffi::OsString;
    use std::io::{self, Write};
    use std::path::PathBuf;

    use super::*;
    use crate::parser::parse;
    use crate::terminal::Signals;

    fn invocation(args: &[&str]) -> Invocation {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        parse(&args, RECIPIENT.flags, |_| false).expect("the arguments parse")
    }

    /// Runs `recipient_with` with buffers. Gives the result and the two
    /// streams.
    fn run(
        args: &[&str],
        recipients: impl FnOnce(&Path) -> Result<Vec<String>, envelope_pipeline::Error>,
    ) -> (Result<(), Error>, Vec<u8>, Vec<u8>) {
        let signals = Signals::default();
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let result = recipient_with(
            &invocation(args),
            &mut Io {
                stdout: &mut stdout,
                stderr: &mut stderr,
                signals: &signals,
            },
            recipients,
        );
        (result, stdout, stderr)
    }

    #[test]
    fn test_recipient_prints_each_recipient_on_one_line() {
        let seen = RefCell::new(None::<PathBuf>);
        let (result, stdout, stderr) = run(&["-identity", "bundle.txt"], |path| {
            *seen.borrow_mut() = Some(path.to_path_buf());
            Ok(vec!["age1first".to_owned(), "age1second".to_owned()])
        });
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(seen.into_inner(), Some(PathBuf::from("bundle.txt")));
        assert_eq!(stdout, b"age1first\nage1second\n");
        assert!(stderr.is_empty());
    }

    /// The error of `recipient` for a path that does not exist.
    fn missing_error() -> envelope_pipeline::Error {
        let path = std::env::temp_dir()
            .join(format!("envelope-recipient-unit-{}", std::process::id()))
            .join("missing.txt");
        Session::new(Cancel::default())
            .recipient(&path)
            .expect_err("the path does not exist")
    }

    #[test]
    fn test_recipient_gives_the_pipeline_error_and_prints_nothing() {
        let (result, stdout, stderr) = run(&["-identity", "x"], |_| Err(missing_error()));
        assert!(
            matches!(&result, Err(Error::Pipeline(e)) if e.to_string().ends_with("missing.txt: no such file or directory")),
            "{result:?}"
        );
        assert!(stdout.is_empty() && stderr.is_empty());
    }

    /// A writer that takes `room` writes, then refuses each write. It counts
    /// each call.
    struct ShortPipe {
        room: usize,
        attempts: usize,
        written: Vec<u8>,
    }

    impl Write for ShortPipe {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.attempts += 1;
            if self.room == 0 {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed pipe"));
            }
            self.room -= 1;
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn test_recipient_stops_at_the_first_write_error() {
        let signals = Signals::default();
        let mut stdout = ShortPipe {
            room: 1,
            attempts: 0,
            written: Vec::new(),
        };
        let mut stderr = Vec::new();
        let result = recipient_with(
            &invocation(&["-identity", "x"]),
            &mut Io {
                stdout: &mut stdout,
                stderr: &mut stderr,
                signals: &signals,
            },
            |_| {
                Ok(vec![
                    "age1a".to_owned(),
                    "age1b".to_owned(),
                    "age1c".to_owned(),
                ])
            },
        );
        assert!(
            matches!(&result, Err(Error::Stdout(e)) if e.kind() == io::ErrorKind::BrokenPipe),
            "{result:?}"
        );
        assert_eq!(stdout.written, b"age1a\n");
        assert_eq!(stdout.attempts, 2, "a write after the first error");
        assert!(stderr.is_empty());
    }

    #[test]
    fn test_recipient_handler_calls_the_pipeline() {
        let dir =
            std::env::temp_dir().join(format!("envelope-recipient-handler-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the directory");
        let path = dir.join("id.txt");
        Session::new(Cancel::default())
            .keygen(&path)
            .expect("keygen");
        let want = Session::new(Cancel::default())
            .recipient(&path)
            .expect("recipient");
        let signals = Signals::default();
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let result = recipient(
            &invocation(&["-identity", path.to_str().expect("UTF-8")]),
            &mut Io {
                stdout: &mut stdout,
                stderr: &mut stderr,
                signals: &signals,
            },
        );
        let _ = std::fs::remove_dir_all(&dir);
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(stdout, format!("{}\n", want[0]).as_bytes());
        assert!(stderr.is_empty());
    }
}
