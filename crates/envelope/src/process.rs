//! The stdout writer of the process.
//!
//! The Go binary writes to `os.Stdout`. A failed write gives the Go
//! `*os.PathError` text `write /dev/stdout: <errno text>`, and a write to a
//! pipe with no reader stops the process with SIGPIPE. `main` puts the process
//! stdout in a [`ProcessStdout`], so the Rust binary does the same. This type
//! does not name the process streams: `main` gives it the writer (I-14).

use std::fmt;
use std::io::{self, Write};

use crate::errno::ERRNO_TEXTS;

/// The path that the Go binary prints for its stdout.
const STDOUT_PATH: &str = "/dev/stdout";

/// A writer that gives each error in the form of the Go binary.
///
/// On a `BrokenPipe` error, the writer calls `on_broken_pipe` before it
/// returns the error. `main` gives a function that stops the process with
/// SIGPIPE, as the Go runtime does for a write to fd 1.
pub struct ProcessStdout<W> {
    inner: W,
    on_broken_pipe: fn(),
}

impl<W> fmt::Debug for ProcessStdout<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessStdout").finish_non_exhaustive()
    }
}

impl<W: Write> ProcessStdout<W> {
    /// Wraps `inner`.
    pub fn new(inner: W, on_broken_pipe: fn()) -> ProcessStdout<W> {
        ProcessStdout {
            inner,
            on_broken_pipe,
        }
    }

    /// Gives `result` with its error in the form of the Go binary.
    fn go_error<T>(&self, result: io::Result<T>) -> io::Result<T> {
        result.map_err(|error| {
            if error.kind() == io::ErrorKind::BrokenPipe {
                (self.on_broken_pipe)();
            }
            let kind = error.kind();
            io::Error::new(kind, PathError { source: error })
        })
    }
}

/// A write error with the text of Go `*os.PathError`.
#[derive(Debug)]
struct PathError {
    source: io::Error,
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "write {STDOUT_PATH}: {}", go_errno_text(&self.source))
    }
}

impl std::error::Error for PathError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// The text of an OS error as Go `syscall.Errno.Error` gives it: the text of
/// the Go table for the target, or `errno N` for a number that the table does
/// not have. An error that is not an OS error keeps its own text.
fn go_errno_text(error: &io::Error) -> String {
    let Some(errno) = error.raw_os_error() else {
        return error.to_string();
    };
    usize::try_from(errno)
        .ok()
        .and_then(|index| ERRNO_TEXTS.get(index))
        .filter(|text| !text.is_empty())
        .map_or_else(|| format!("errno {errno}"), |text| (*text).to_owned())
}

impl<W: Write> Write for ProcessStdout<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let result = self.inner.write(buf);
        self.go_error(result)
    }

    fn flush(&mut self) -> io::Result<()> {
        let result = self.inner.flush();
        self.go_error(result)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// A writer that fails each write and each flush with one OS error.
    struct Fails(i32);

    impl Write for Fails {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::from_raw_os_error(self.0))
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::from_raw_os_error(self.0))
        }
    }

    fn ignore() {}

    /// The Go texts of `syscall.Errno` of go1.26.6. The numbers and the texts
    /// are the same on Linux and on macOS.
    const GO_ERRNO_TEXTS: &[(i32, &str)] = &[
        (5, "input/output error"),
        (9, "bad file descriptor"),
        (27, "file too large"),
        (28, "no space left on device"),
        (32, "broken pipe"),
    ];

    #[test]
    fn test_process_stdout_gives_the_go_path_error_text() {
        for &(errno, text) in GO_ERRNO_TEXTS {
            let mut stdout = ProcessStdout::new(Fails(errno), ignore);
            let error = stdout.write(b"x").unwrap_err();
            assert_eq!(error.to_string(), format!("write /dev/stdout: {text}"));
            assert_eq!(error.kind(), io::Error::from_raw_os_error(errno).kind());
            let source = std::error::Error::source(&error)
                .and_then(|e| e.downcast_ref::<io::Error>())
                .and_then(io::Error::raw_os_error);
            assert_eq!(source, Some(errno), "the error keeps its OS error");
        }
    }

    /// A sample of `syscall.Errno(n).Error()` of go1.26.6 for the target. Go
    /// keeps the upper case of "RPC" and gives `errno N` for a number that its
    /// table does not have.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    const GO_ERRNO_SAMPLE: &[(i32, &str)] = &[
        (0, "errno 0"),
        (1, "operation not permitted"),
        (72, "RPC struct is bad"),
        (73, "RPC version wrong"),
        (74, "RPC prog. not avail"),
        (95, "EMULTIHOP (Reserved)"),
        (97, "ENOLINK (Reserved)"),
        (101, "STREAM ioctl timeout"),
        (106, "interface output queue is full"),
        (107, "errno 107"),
        (200, "errno 200"),
    ];

    /// A sample of `syscall.Errno(n).Error()` of go1.26.6 for the target.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    const GO_ERRNO_SAMPLE: &[(i32, &str)] = &[
        (0, "errno 0"),
        (1, "operation not permitted"),
        (41, "errno 41"),
        (72, "multihop attempted"),
        (95, "operation not supported"),
        (107, "transport endpoint is not connected"),
        (132, "operation not possible due to RF-kill"),
        (133, "errno 133"),
        (200, "errno 200"),
    ];

    #[test]
    fn test_process_stdout_gives_the_go_errno_table() {
        for &(errno, text) in GO_ERRNO_SAMPLE {
            let error = ProcessStdout::new(Fails(errno), ignore)
                .write(b"x")
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("write /dev/stdout: {text}"),
                "errno {errno}"
            );
        }
    }

    #[test]
    fn test_process_stdout_formats_a_flush_error() {
        let mut stdout = ProcessStdout::new(Fails(9), ignore);
        let error = stdout.flush().unwrap_err();
        assert_eq!(error.to_string(), "write /dev/stdout: bad file descriptor");
    }

    #[test]
    fn test_process_stdout_formats_an_error_that_is_not_an_os_error() {
        struct Short;
        impl Write for Short {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::WriteZero, "short write"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let error = ProcessStdout::new(Short, ignore).write(b"x").unwrap_err();
        assert_eq!(error.to_string(), "write /dev/stdout: short write");
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
    }

    #[test]
    fn test_process_stdout_calls_the_hook_on_broken_pipe_only() {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        fn count() {
            CALLS.fetch_add(1, Ordering::SeqCst);
        }
        assert!(ProcessStdout::new(Fails(9), count).write(b"x").is_err());
        assert!(ProcessStdout::new(Fails(27), count).flush().is_err());
        assert_eq!(CALLS.load(Ordering::SeqCst), 0);
        assert!(ProcessStdout::new(Fails(32), count).write(b"x").is_err());
        assert!(ProcessStdout::new(Fails(32), count).flush().is_err());
        assert_eq!(CALLS.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn test_process_stdout_passes_writes_through() {
        let mut stdout = ProcessStdout::new(Vec::new(), ignore);
        stdout.write_all(b"envelope 0.2.0-dev\n").unwrap();
        stdout.flush().unwrap();
        assert_eq!(stdout.inner, b"envelope 0.2.0-dev\n");
    }
}
