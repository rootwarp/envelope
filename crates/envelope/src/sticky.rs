//! A writer that keeps the first write error.

use std::io::{self, Write};

/// A writer that latches the first write error and refuses each later write.
///
/// The Go binary uses the same type, so a report of many lines can use plain
/// write calls and check for an error one time. [`crate::run`] puts the
/// process stdout in a `StickyWriter`. Thus, a write error on stdout gives exit
/// code 1, also if a command does not look at the error.
#[derive(Debug)]
pub struct StickyWriter<W> {
    inner: W,
    error: Option<io::Error>,
}

impl<W: Write> StickyWriter<W> {
    /// Wraps `inner`.
    pub fn new(inner: W) -> StickyWriter<W> {
        StickyWriter { inner, error: None }
    }

    /// Flushes the writer and gives the first error.
    ///
    /// # Errors
    ///
    /// Returns the first error of a write or of the flush.
    pub fn finish(mut self) -> io::Result<()> {
        // A flush after an error gives the latched error again. Thus, the
        // first error is the error that the caller gets.
        let flushed = self.flush();
        match self.error {
            Some(error) => Err(error),
            None => flushed,
        }
    }

    /// Returns `result`. The first error stays in the writer, and the caller
    /// gets a copy with the same kind and text, because `io::Error` has no
    /// `Clone`.
    ///
    /// An `Interrupted` error is not kept, because `write_all` retries it.
    fn latch<T>(&mut self, result: io::Result<T>) -> io::Result<T> {
        match result {
            Err(error) if error.kind() != io::ErrorKind::Interrupted => {
                let copy = copy_of(&error);
                self.error.get_or_insert(error);
                Err(copy)
            }
            other => other,
        }
    }
}

fn copy_of(error: &io::Error) -> io::Error {
    io::Error::new(error.kind(), error.to_string())
}

impl<W: Write> Write for StickyWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(error) = &self.error {
            return Err(copy_of(error));
        }
        let result = self.inner.write(buf);
        self.latch(result)
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(error) = &self.error {
            return Err(copy_of(error));
        }
        let result = self.inner.flush();
        self.latch(result)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    /// A writer that fails each write after the first `good` writes, and counts
    /// each call.
    struct FailAfter<'a> {
        good: usize,
        calls: &'a Cell<usize>,
        written: Vec<u8>,
    }

    impl Write for FailAfter<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.calls.set(self.calls.get() + 1);
            if self.calls.get() > self.good {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "first failure"));
            }
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn test_sticky_writer_passes_writes_through() {
        let calls = Cell::new(0);
        let mut sticky = StickyWriter::new(FailAfter {
            good: 2,
            calls: &calls,
            written: Vec::new(),
        });
        sticky.write_all(b"one\n").unwrap();
        sticky.write_all(b"two\n").unwrap();
        assert_eq!(sticky.inner.written, b"one\ntwo\n");
        assert!(sticky.finish().is_ok());
    }

    #[test]
    fn test_sticky_writer_latches_first_error_and_refuses_later_writes() {
        let calls = Cell::new(0);
        let mut sticky = StickyWriter::new(FailAfter {
            good: 1,
            calls: &calls,
            written: Vec::new(),
        });
        sticky.write_all(b"one\n").unwrap();
        assert!(sticky.write_all(b"two\n").is_err());
        assert_eq!(calls.get(), 2);
        // The later writes do not reach the inner writer.
        let later = sticky.write(b"three\n").unwrap_err();
        assert_eq!(later.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(calls.get(), 2);
        assert!(sticky.flush().is_err());
        let first = sticky.finish().unwrap_err();
        assert_eq!(first.to_string(), "first failure");
    }

    #[test]
    fn test_sticky_writer_keeps_the_original_os_error() {
        struct Epipe;
        impl Write for Epipe {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::from_raw_os_error(32))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut sticky = StickyWriter::new(Epipe);
        assert!(sticky.write_all(b"x").is_err());
        assert_eq!(sticky.finish().unwrap_err().raw_os_error(), Some(32));
    }

    #[test]
    fn test_sticky_writer_does_not_latch_interrupted() {
        struct InterruptOnce(bool, Vec<u8>);
        impl Write for InterruptOnce {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if !self.0 {
                    self.0 = true;
                    return Err(io::Error::from(io::ErrorKind::Interrupted));
                }
                self.1.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut sticky = StickyWriter::new(InterruptOnce(false, Vec::new()));
        sticky.write_all(b"line\n").unwrap();
        assert_eq!(sticky.inner.1, b"line\n");
        assert!(sticky.finish().is_ok());
    }

    #[test]
    fn test_sticky_writer_finish_reports_flush_error() {
        struct FailFlush;
        impl Write for FailFlush {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::other("flush failure"))
            }
        }
        let mut sticky = StickyWriter::new(FailFlush);
        sticky.write_all(b"buffered").unwrap();
        assert_eq!(sticky.finish().unwrap_err().to_string(), "flush failure");
    }
}
