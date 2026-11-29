//! The terminal of the user: `/dev/tty`.
//!
//! The Go source is `Open`, `Notify`, `ReadLine` and `Close` of
//! `internal/key/tty`. [`source`] opens `/dev/tty` read-write when the run
//! first needs the terminal. A failed open is the detection of a run with
//! no terminal: there is no other check, and no fall back to stdin, which
//! can be the payload. The prompts and the notices go to the same handle,
//! so they show also when stdout and stderr go to files.
//!
//! This first version has no echo control. Thus [`DevTty::read_line`]
//! refuses a secret, so a PIN can never show on the screen. Nothing writes
//! to stdout.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use envelope_pipeline::{Secret, Terminal, TerminalSource};

/// The path of the controlling terminal.
const DEV_TTY: &str = "/dev/tty";

/// Gives the source of the terminal of a run: `/dev/tty`, opened at the
/// first use.
pub(crate) fn source() -> TerminalSource {
    TerminalSource::new(|| open(Path::new(DEV_TTY)).map(|tty| Arc::new(tty) as Arc<dyn Terminal>))
}

/// Opens the terminal at `path` read-write. `None` tells that the open
/// failed: the run has no terminal.
fn open(path: &Path) -> Option<DevTty> {
    let file = OpenOptions::new().read(true).write(true).open(path).ok()?;
    Some(DevTty {
        file: Mutex::new(Some(file)),
    })
}

/// The terminal of the user on one open handle of `/dev/tty`. Go
/// `tty.Terminal`.
#[derive(Debug)]
pub(crate) struct DevTty {
    /// The handle, or `None` after the close.
    file: Mutex<Option<File>>,
}

impl DevTty {
    /// A copy of the handle, so that a read does not hold the lock. A
    /// notice of another thread can then write during a read.
    fn handle(&self) -> io::Result<File> {
        let guard = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        match guard.as_ref() {
            Some(file) => file.try_clone(),
            None => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "terminal is not available",
            )),
        }
    }
}

impl Terminal for DevTty {
    fn notify(&self, line: &str) {
        let mut guard = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(file) = guard.as_mut() {
            // Go ignores the error of the write.
            let _ = file.write_all(format!("{line}\n").as_bytes());
        }
    }

    fn read_line(&self, prompt: &str, secret: bool) -> io::Result<Secret<String>> {
        if secret {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "this terminal cannot turn echo off for a secret",
            ));
        }
        let mut file = self.handle()?;
        file.write_all(prompt.as_bytes())?;
        let line = read_line_from(&mut file)?;
        Ok(Secret::new(String::from_utf8_lossy(&line).into_owned()))
    }

    fn close(&self) -> io::Result<()> {
        let file = self
            .file
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop(file);
        Ok(())
    }
}

/// Reads one line of `reader`, one byte at a time, so that no byte after
/// the line is read. The line break and each `\r` and `\n` at the end are
/// removed, as Go `strings.TrimRight(line, "\r\n")` does.
///
/// # Errors
///
/// The error of the read. The end of the input before a byte gives
/// [`io::ErrorKind::UnexpectedEof`]. The end of the input after a byte ends
/// the line, as in Go.
fn read_line_from(reader: &mut dyn Read) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) if line.is_empty() => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the terminal gave no line",
                ));
            }
            Ok(0) => break,
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) => line.push(byte[0]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    while line.last().is_some_and(|b| *b == b'\r' || *b == b'\n') {
        line.pop();
    }
    Ok(line)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// A new path in the temporary directory. Drop removes the file.
    struct TempFile(PathBuf);

    impl TempFile {
        fn new() -> TempFile {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "envelope-terminal-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_file(&path);
            TempFile(path)
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    // A failed open is the run with no terminal.
    #[test]
    fn test_failed_open_is_no_terminal() {
        let missing = TempFile::new();
        assert!(open(&missing.0).is_none());
    }

    // The open is read-write: a file that cannot be written is no terminal.
    #[test]
    fn test_open_needs_read_and_write() {
        let file = TempFile::new();
        fs::write(&file.0, b"").expect("create");
        let mut mode = fs::metadata(&file.0).expect("stat").permissions();
        mode.set_readonly(true);
        fs::set_permissions(&file.0, mode).expect("chmod");
        assert!(open(&file.0).is_none());
    }

    // notify writes the line and a line break to the handle. After the
    // close, notify writes nothing, and a second close does nothing.
    #[test]
    fn test_notify_writes_one_line_until_the_close() {
        let file = TempFile::new();
        fs::write(&file.0, b"").expect("create");
        let tty = open(&file.0).expect("open");
        tty.notify("waiting on age-plugin-envtest...");
        tty.notify("touch the key");
        assert_eq!(
            fs::read_to_string(&file.0).expect("read"),
            "waiting on age-plugin-envtest...\ntouch the key\n"
        );
        tty.close().expect("close");
        tty.notify("after the close");
        tty.close().expect("a second close");
        assert_eq!(
            fs::read_to_string(&file.0).expect("read"),
            "waiting on age-plugin-envtest...\ntouch the key\n"
        );
        let error = tty.read_line("name: ", false).expect_err("closed");
        assert_eq!(error.kind(), io::ErrorKind::NotConnected);
    }

    // A secret read is refused before the prompt: this terminal cannot
    // turn echo off.
    #[test]
    fn test_secret_read_is_refused() {
        let file = TempFile::new();
        fs::write(&file.0, b"").expect("create");
        let tty = open(&file.0).expect("open");
        let error = tty.read_line("PIN: ", true).expect_err("a secret");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(
            fs::read(&file.0).expect("read").is_empty(),
            "a prompt was written"
        );
    }

    // A plain read writes the prompt, and gives the line with no line
    // break.
    #[test]
    fn test_plain_read_writes_the_prompt() {
        let file = TempFile::new();
        // The prompt overwrites the first bytes, and the read starts after
        // it.
        fs::write(&file.0, b"xxxxanswer\r\nnext\n").expect("create");
        let tty = open(&file.0).expect("open");
        let line = tty.read_line("ask:", false).expect("read");
        assert_eq!(line.expose(), "answer");
        assert!(fs::read(&file.0).expect("read").starts_with(b"ask:answer"));
    }

    // Go readDevLine: \r and \n at the end are removed, the end of the
    // input ends a line with text, and no byte after the line is read.
    #[test]
    fn test_read_line_from_is_the_go_line() {
        let mut input: &[u8] = b"a b\r\r\nnext";
        assert_eq!(read_line_from(&mut input).expect("read"), b"a b");
        assert_eq!(input, b"next");
        assert_eq!(read_line_from(&mut input).expect("read"), b"next");
        let error = read_line_from(&mut input).expect_err("the end");
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }
}
