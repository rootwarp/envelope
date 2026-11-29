//! The terminal of the user: `/dev/tty`.
//!
//! The Go source is `Open`, `Notify`, `ReadLine` and `Close` of
//! `internal/key/tty`. [`source`] opens `/dev/tty` read-write when the run
//! first needs the terminal. A failed open is the detection of a run with
//! no terminal: there is no other check, and no fall back to stdin, which
//! can be the payload. The prompts and the notices go to the same handle,
//! so they show also when stdout and stderr go to files. Nothing writes to
//! stdout.
//!
//! [`DevTty::read_line`] reads one line, for example a PIN:
//!
//! 1. It opens the prompt for the [`Signals`] of the run: it holds the
//!    [`Arming`], and the signal thread wakes it.
//! 2. It saves the terminal modes (termios) and writes the prompt.
//! 3. For a secret, it turns echo off. It clears `ECHO`, and it sets
//!    `ICANON`, `ISIG` and `ICRNL`, as Go `x/term` does.
//! 4. A reader thread reads the line on its own copy of the handle. The
//!    thread of the call waits for the line. While it waits, it is the
//!    watcher: it reads the cancel flag of the run at each signal, and
//!    each 50 ms.
//! 5. It restores the saved modes on each path. After a secret read, it
//!    writes a line break, because the Enter of the user did not show.
//! 6. It releases the [`Arming`], always after the restore.
//!
//! The first SIGINT or SIGTERM sets the cancel flag. A signal handler
//! cannot restore the modes without `unsafe`, so the watcher does it.
//! `main.rs` registers the signal handlers, and it gives them to the run in
//! [`Signals`]:
//!
//! - The handler of the cancel flag runs first. Then a pipe handler writes
//!   one byte. The signal thread reads the byte and wakes the watcher of
//!   the open prompt at once.
//! - Out of a prompt, the first signal also arms the default action, so a
//!   second signal stops the process. A prompt holds the [`Arming`] from
//!   before the save of the modes to after their restore. In the hold, a
//!   signal does not arm the default action.
//!
//! Thus a second signal cannot stop the process while echo is off. The
//! watcher restores the modes, then it closes the handle of the terminal,
//! and the call gives the error [`PromptInterrupted`]. Then the release
//! arms the default action. A second signal before the release does not
//! stop the process, but the cancel flag stops the run. No window stays.
//! The poll each 50 ms is the fall back if the pipe is not available.
//!
//! A close does not stop a blocked read of a terminal on Linux, and
//! signal-hook restarts the read after a signal (`SA_RESTART`). Thus the
//! call does not wait for the reader thread. The thread stops at the next
//! line of the user or with the process, and the drop of its line clears
//! the bytes. The reader thread never changes the modes.
//!
//! Each buffer of a line is a [`Secret`], so the drop clears it. A buffer
//! that grows moves to a new buffer, and the old buffer is cleared.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use envelope_pipeline::{Secret, Terminal, TerminalSource};
use rustix::termios::{self, InputModes, LocalModes, OptionalActions};

use crate::plugin_process::DebugStream;

/// The path of the controlling terminal.
const DEV_TTY: &str = "/dev/tty";

/// The longest time between two reads of the cancel flag while a prompt is
/// open. A signal wakes the watcher before this time (architecture section
/// 3).
const WATCH_INTERVAL: Duration = Duration::from_millis(50);

/// The first capacity of the buffer of a line. Go `readSecretLine`.
const LINE_CAPACITY: usize = 64;

/// The byte of the key Backspace in a secret line.
const BACKSPACE: u8 = 0x08;

/// Gives the source of the terminal of a run: `/dev/tty`, opened at the
/// first use. A prompt stops when the cancel flag of `signals` is set.
/// The source registers no signal handler: `main.rs` registers them and
/// makes `signals`.
pub(crate) fn source(signals: Signals) -> TerminalSource {
    TerminalSource::new(move || {
        let tty = open(Path::new(DEV_TTY), signals.clone())?;
        Some(Arc::new(tty) as Arc<dyn Terminal>)
    })
}

/// The control of the default action of SIGINT and SIGTERM. `main.rs`
/// gives it to the run in [`Signals`].
///
/// Out of a hold, the first signal arms the default action, so that a
/// second signal stops the process. A prompt holds the arming from before
/// the save of the terminal modes to after their restore. Thus no signal
/// can stop the process while echo is off.
pub trait Arming: fmt::Debug + Send + Sync {
    /// Starts a hold. After the return, a signal does not arm the default
    /// action. If a signal armed it before the return, that signal set the
    /// cancel flag before the return.
    fn hold(&self);

    /// Ends a hold. If a signal set the cancel flag, the call arms the
    /// default action.
    fn release(&self);
}

/// The [`Arming`] of a run with no signal handlers, for example a test.
#[derive(Debug, Clone, Copy, Default)]
struct NoArming;

impl Arming for NoArming {
    fn hold(&self) {}

    fn release(&self) {}
}

/// The signals of a run: the cancel flag, the wakeup of the open prompt and
/// the [`Arming`]. Also the debug copy of `AGEDEBUG=plugin`, which only
/// `main.rs` can make, because it names the process streams.
///
/// `main.rs` registers the signal handlers and makes this value. The
/// default value has a cancel flag that is not set, no wakeup, an arming
/// that does nothing and no debug copy. A caller with no signal handlers,
/// for example a test, uses it. The clones share the state.
#[derive(Debug, Clone)]
pub struct Signals {
    /// The cancel flag of the run.
    cancel: Arc<AtomicBool>,
    /// The sender of the open prompt, for the signal thread.
    wake: Arc<WakeSlot>,
    /// The control of the default action of the signals.
    arming: Arc<dyn Arming>,
    /// The debug copy of the plugin protocol, or `None`.
    plugin_debug: Option<DebugStream>,
}

impl Default for Signals {
    fn default() -> Signals {
        Signals::new(Arc::default())
    }
}

impl Signals {
    /// The signals of a run with the cancel flag `cancel`, no wakeup and an
    /// arming that does nothing.
    #[must_use]
    pub fn new(cancel: Arc<AtomicBool>) -> Signals {
        Signals {
            cancel,
            wake: Arc::default(),
            arming: Arc::new(NoArming),
            plugin_debug: None,
        }
    }

    /// The same signals with the control `arming` of the default action.
    #[must_use]
    pub fn with_arming(self, arming: Arc<dyn Arming>) -> Signals {
        Signals { arming, ..self }
    }

    /// The same signals with the debug copy `debug` of `AGEDEBUG=plugin`.
    /// The run then writes the warning of `AGEDEBUG=plugin` first on
    /// stderr, and each plugin of the run writes its protocol to `debug`.
    /// `main.rs` gives it only if
    /// [`debug_requested`](crate::plugin_process::debug_requested) is true.
    #[must_use]
    pub fn with_plugin_debug(self, debug: DebugStream) -> Signals {
        Signals {
            plugin_debug: Some(debug),
            ..self
        }
    }

    /// The debug copy of `AGEDEBUG=plugin`, or `None`.
    pub(crate) fn plugin_debug(&self) -> Option<&DebugStream> {
        self.plugin_debug.as_ref()
    }

    /// The cancel flag of the run.
    #[must_use]
    pub fn cancel(&self) -> &Arc<AtomicBool> {
        &self.cancel
    }

    /// Starts the signal thread: it wakes the watcher of the open prompt
    /// for each byte of `pipe`. `main.rs` registers a pipe handler for
    /// SIGINT and SIGTERM after the handler of the cancel flag, and it
    /// gives the read end. The thread stops at the end of the input.
    ///
    /// # Errors
    ///
    /// The error of the start of the thread.
    pub fn wake_on<R: Read + Send + 'static>(&self, pipe: R) -> io::Result<()> {
        let wake = Arc::clone(&self.wake);
        std::thread::Builder::new()
            .name("envelope-tty-signal".to_owned())
            .spawn(move || forward_signals(pipe, &wake))?;
        Ok(())
    }
}

/// A message to the watcher of a prompt.
enum Event {
    /// The line of the reader thread.
    Line(io::Result<Secret<String>>),
    /// A SIGINT or a SIGTERM came.
    Signal,
}

/// The sender of the open prompt, or a dangling reference. The reader
/// thread of the prompt holds the one strong reference. Thus the watcher
/// sees a disconnected channel when the reader thread stops with no line.
type WakeSlot = Mutex<Weak<mpsc::Sender<Event>>>;

/// Sends [`Event::Signal`] to the open prompt of `wake` for each byte of
/// `pipe`. Without an open prompt, the byte changes nothing: the next
/// prompt reads the cancel flag before it waits. Stops at the end of the
/// input and at an error of the read.
fn forward_signals(mut pipe: impl Read, wake: &WakeSlot) {
    let mut byte = [0u8; 1];
    loop {
        match pipe.read(&mut byte) {
            Ok(0) => return,
            Ok(_) => {
                let send = wake
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .upgrade();
                if let Some(send) = send {
                    let _ = send.send(Event::Signal);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

/// The open prompt for the [`Signals`] of the run. The open holds the
/// [`Arming`] and sets the sender of the prompt for the signal thread. The
/// drop clears the sender and releases the arming.
struct OpenPrompt<'a>(&'a Signals);

impl<'a> OpenPrompt<'a> {
    fn open(signals: &'a Signals, send: &Arc<mpsc::Sender<Event>>) -> OpenPrompt<'a> {
        signals.arming.hold();
        *signals.wake.lock().unwrap_or_else(PoisonError::into_inner) = Arc::downgrade(send);
        OpenPrompt(signals)
    }
}

impl Drop for OpenPrompt<'_> {
    fn drop(&mut self) {
        *self.0.wake.lock().unwrap_or_else(PoisonError::into_inner) = Weak::new();
        self.0.arming.release();
    }
}

/// Opens the terminal at `path` read-write. `None` tells that the open
/// failed: the run has no terminal.
fn open(path: &Path, signals: Signals) -> Option<DevTty> {
    let file = OpenOptions::new().read(true).write(true).open(path).ok()?;
    Some(DevTty::new(file, signals, TtyModes))
}

/// The termios calls of a prompt. [`TtyModes`] makes the system calls. The
/// tests replace it to count the calls on a handle that is not a terminal.
pub(crate) trait Modes: fmt::Debug + Send + Sync + 'static {
    /// The saved modes of a terminal.
    type Saved: Send;

    /// Gives the modes of the terminal of `fd`.
    ///
    /// # Errors
    ///
    /// The error of the system call, for example if `fd` is not a terminal.
    fn save(&self, fd: BorrowedFd<'_>) -> io::Result<Self::Saved>;

    /// Sets the modes `saved` on the terminal of `fd`.
    ///
    /// # Errors
    ///
    /// The error of the system call.
    fn restore(&self, fd: BorrowedFd<'_>, saved: &Self::Saved) -> io::Result<()>;

    /// Turns echo off on the terminal of `fd`, for a secret.
    ///
    /// # Errors
    ///
    /// The error of the system call.
    fn echo_off(&self, fd: BorrowedFd<'_>) -> io::Result<()>;
}

/// The termios calls of `rustix`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TtyModes;

impl Modes for TtyModes {
    type Saved = termios::Termios;

    fn save(&self, fd: BorrowedFd<'_>) -> io::Result<termios::Termios> {
        Ok(termios::tcgetattr(fd)?)
    }

    fn restore(&self, fd: BorrowedFd<'_>, saved: &termios::Termios) -> io::Result<()> {
        Ok(termios::tcsetattr(fd, OptionalActions::Now, saved)?)
    }

    /// The change of Go `disableEcho`, which is the change of `x/term`
    /// `ReadPassword`: no `ECHO`, and `ICANON`, `ISIG` and `ICRNL` on. With
    /// `ISIG`, Ctrl-C at the prompt sends SIGINT.
    fn echo_off(&self, fd: BorrowedFd<'_>) -> io::Result<()> {
        let mut modes = termios::tcgetattr(fd)?;
        modes.local_modes.remove(LocalModes::ECHO);
        modes
            .local_modes
            .insert(LocalModes::ICANON | LocalModes::ISIG);
        modes.input_modes.insert(InputModes::ICRNL);
        Ok(termios::tcsetattr(fd, OptionalActions::Now, &modes)?)
    }
}

/// The error of a prompt that the cancel flag stopped. Go `errInterrupted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PromptInterrupted;

impl fmt::Display for PromptInterrupted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("prompt interrupted")
    }
}

impl std::error::Error for PromptInterrupted {}

/// The [`io::Error`] of a stopped prompt. The kind is not
/// [`io::ErrorKind::Interrupted`], because a caller can read again on that
/// kind.
fn interrupted() -> io::Error {
    io::Error::other(PromptInterrupted)
}

/// The terminal of the user on one open handle of `/dev/tty`. Go
/// `tty.Terminal`.
#[derive(Debug)]
pub(crate) struct DevTty<M: Modes = TtyModes> {
    /// The handle, or `None` after the close.
    file: Mutex<Option<File>>,
    /// Held for the full time of a prompt, so that two prompts cannot mix
    /// their saved modes.
    prompt: Mutex<()>,
    /// The cancel flag, the wakeup and the arming of the run.
    signals: Signals,
    /// The termios calls.
    modes: M,
}

impl<M: Modes> DevTty<M> {
    /// The terminal on `file`.
    pub(crate) fn new(file: File, signals: Signals, modes: M) -> DevTty<M> {
        DevTty {
            file: Mutex::new(Some(file)),
            prompt: Mutex::new(()),
            signals,
            modes,
        }
    }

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

    /// Tells if the cancel flag of the run is set.
    fn canceled(&self) -> bool {
        self.signals.cancel.load(Ordering::SeqCst)
    }

    /// The body of [`Terminal::read_line`], with the prompt lock held.
    fn prompt_and_read(&self, prompt: &str, secret: bool) -> io::Result<Secret<String>> {
        let writer = self.handle()?;
        // A cancel before the prompt asks for nothing.
        if self.canceled() {
            return Err(interrupted());
        }
        // The reader gets its own copy before the prompt, as Go dups the
        // descriptor before anything can stop the prompt.
        let reader = writer.try_clone()?;
        let (send, receive) = mpsc::channel();
        let send = Arc::new(send);
        // The prompt opens before the save and the echo-off. From here, a
        // signal does not arm the default action, and it wakes the watcher.
        // A signal that armed it before the open set the cancel flag, and
        // the check before the echo-off reads the flag. `_open` comes
        // before `saved`, so its drop releases the arming after the drop of
        // `saved` restores the modes, on each path.
        let _open = OpenPrompt::open(&self.signals, &send);
        let mut saved = SavedModes::save(&self.modes, writer.as_fd())?;
        if let Err(error) = (&writer).write_all(prompt.as_bytes()) {
            if self.canceled() {
                return Err(interrupted());
            }
            return Err(error);
        }
        if secret {
            // The check is immediately before the echo-off: after a cancel,
            // echo is not turned off.
            if self.canceled() {
                return Err(interrupted());
            }
            self.modes.echo_off(writer.as_fd())?;
        }
        std::thread::Builder::new()
            .name("envelope-tty-read".to_owned())
            .spawn(move || {
                let mut reader = reader;
                let line = read_line_bytes(&mut reader, secret).and_then(into_text);
                // With no receiver, the drop of the line clears it.
                let _ = send.send(Event::Line(line));
            })?;
        let line = loop {
            if self.canceled() {
                // Echo goes on first. The arming is held until the drop of
                // `_open`, so no second signal can stop the process before
                // this restore. Then the close stops each later prompt and
                // notice. Go `abort`.
                saved.restore();
                let _ = self.close();
                return Err(interrupted());
            }
            match receive.recv_timeout(WATCH_INTERVAL) {
                Ok(Event::Line(line)) => break line,
                Ok(Event::Signal) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    break Err(io::Error::other("the terminal reader stopped"));
                }
            }
        };
        saved.restore();
        if secret {
            // The Enter of the user did not show.
            let _ = (&writer).write_all(b"\n");
        }
        line
    }
}

impl<M: Modes> Terminal for DevTty<M> {
    fn notify(&self, line: &str) {
        let mut guard = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(file) = guard.as_mut() {
            // Go ignores the error of the write.
            let _ = file.write_all(format!("{line}\n").as_bytes());
        }
    }

    fn read_line(&self, prompt: &str, secret: bool) -> io::Result<Secret<String>> {
        let _prompt = self.prompt.lock().unwrap_or_else(PoisonError::into_inner);
        self.prompt_and_read(prompt, secret)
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

/// The saved modes of one prompt. The first call of
/// [`SavedModes::restore`], or the drop, restores them one time.
struct SavedModes<'a, M: Modes> {
    modes: &'a M,
    fd: BorrowedFd<'a>,
    saved: Option<M::Saved>,
}

impl<'a, M: Modes> SavedModes<'a, M> {
    /// Saves the modes of the terminal of `fd`.
    fn save(modes: &'a M, fd: BorrowedFd<'a>) -> io::Result<SavedModes<'a, M>> {
        let saved = modes.save(fd)?;
        Ok(SavedModes {
            modes,
            fd,
            saved: Some(saved),
        })
    }

    /// Restores the saved modes, if no call restored them before. The
    /// error of the restore changes nothing, as in Go.
    fn restore(&mut self) {
        if let Some(saved) = self.saved.take() {
            let _ = self.modes.restore(self.fd, &saved);
        }
    }
}

impl<M: Modes> Drop for SavedModes<'_, M> {
    fn drop(&mut self) {
        self.restore();
    }
}

/// Reads one line of `reader`: a secret line, as [`read_secret_line`]
/// reads it, or a plain line, as [`read_plain_line`] reads it.
fn read_line_bytes(reader: &mut dyn Read, secret: bool) -> io::Result<Secret<Vec<u8>>> {
    if secret {
        read_secret_line(reader)
    } else {
        read_plain_line(reader)
    }
}

/// Gives the text of `line`. A line that is not UTF-8 is an error, so that
/// no changed value goes to the plugin. A wrong PIN can use one of the
/// tries of a key.
///
/// # Errors
///
/// [`io::ErrorKind::InvalidData`] if the line is not UTF-8. The bytes are
/// cleared.
fn into_text(mut line: Secret<Vec<u8>>) -> io::Result<Secret<String>> {
    match String::from_utf8(std::mem::take(line.expose_mut())) {
        Ok(text) => Ok(Secret::new(text)),
        Err(error) => {
            drop(Secret::new(error.into_bytes()));
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the line of the terminal is not UTF-8",
            ))
        }
    }
}

/// Appends `byte` to `line`. If `line` has no room, the bytes move to a
/// buffer of two times the capacity, and the drop of the old buffer clears
/// it.
fn push_cleared(line: &mut Secret<Vec<u8>>, byte: u8) {
    let buf = line.expose();
    if buf.len() == buf.capacity() {
        let mut grown = Vec::with_capacity(
            buf.capacity()
                .saturating_add(buf.capacity())
                .max(LINE_CAPACITY),
        );
        grown.extend_from_slice(buf);
        drop(std::mem::replace(line, Secret::new(grown)));
    }
    line.expose_mut().push(byte);
}

/// Reads one secret line of `reader`, one byte at a time. Go
/// `readSecretLine`, which is the `readPasswordLine` of `x/term` for a
/// Unix terminal:
///
/// - Backspace (`\b`) deletes the last byte.
/// - Each `\r` is dropped.
/// - `\n` ends the line. No byte after the line is read.
/// - The end of the input ends a line with a byte.
///
/// # Errors
///
/// The error of the read. The end of the input before a byte gives
/// [`io::ErrorKind::UnexpectedEof`]. The bytes are cleared.
fn read_secret_line(reader: &mut dyn Read) -> io::Result<Secret<Vec<u8>>> {
    let mut line = Secret::new(Vec::with_capacity(LINE_CAPACITY));
    let mut byte = Secret::new([0u8; 1]);
    loop {
        match reader.read(byte.expose_mut()) {
            Ok(0) if line.expose().is_empty() => return Err(no_line()),
            Ok(0) => return Ok(line),
            Ok(_) => match byte.expose()[0] {
                BACKSPACE => {
                    let buf = line.expose_mut();
                    if let Some(last) = buf.last_mut() {
                        *last = 0;
                        buf.pop();
                    }
                }
                b'\n' => return Ok(line),
                b'\r' => {}
                other => push_cleared(&mut line, other),
            },
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

/// Reads one plain line of `reader`, one byte at a time, so that no byte
/// after the line is read. The line break and each `\r` and `\n` at the end
/// are removed, as Go `strings.TrimRight(line, "\r\n")` does.
///
/// # Errors
///
/// The error of the read. The end of the input ends a line that has text
/// after the trim, as in Go. Before a byte, or after only `\r`, the end of
/// the input gives [`io::ErrorKind::UnexpectedEof`].
fn read_plain_line(reader: &mut dyn Read) -> io::Result<Secret<Vec<u8>>> {
    let mut line = Secret::new(Vec::with_capacity(LINE_CAPACITY));
    let mut byte = [0u8; 1];
    let end_of_input = loop {
        match reader.read(&mut byte) {
            Ok(0) => break true,
            Ok(_) if byte[0] == b'\n' => break false,
            Ok(_) => push_cleared(&mut line, byte[0]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    };
    let buf = line.expose_mut();
    while buf.last().is_some_and(|b| *b == b'\r' || *b == b'\n') {
        buf.pop();
    }
    // Go trims first, then refuses an empty line at the end of the input.
    if end_of_input && buf.is_empty() {
        return Err(no_line());
    }
    Ok(line)
}

/// The error of an input that ends before a byte of the line.
fn no_line() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "the terminal gave no line")
}

#[cfg(test)]
mod tests {
    // The tests of the terminal. The Go sources are the tests of
    // `internal/key/tty` and `TestOpenTerminalNoControllingTerminal` of
    // `internal/key/terminal_test.go`.
    //
    // Two kinds of handle stand in for `/dev/tty`:
    //
    // - A Unix socket pair with [`Probe`] modes. The test reads the prompts
    //   and writes the lines at the other end, and [`Probe`] counts the
    //   termios calls. These tests are the Go tests with the stubbed hooks.
    // - A pseudo-terminal (pty) with the real modes [`TtyModes`]. The test is
    //   the user at the master end, and a second handle of the slave end reads
    //   the modes. Only a real line discipline proves that echo-off never
    //   stays after a prompt.

    use std::fs;
    use std::io::ErrorKind;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicUsize;
    use std::time::Instant;

    use rustix::fs::{Mode, OFlags};
    use rustix::io::FdFlags;
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};

    use super::*;

    /// The secret of the tests.
    const HIDDEN: &str = "s3cret-value";

    /// The deadline of each wait of a test.
    const DEADLINE: Duration = Duration::from_secs(2);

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

    /// The counts of the termios calls of [`Probe`].
    #[derive(Debug, Default)]
    struct Calls {
        saves: AtomicUsize,
        restores: AtomicUsize,
        echo_offs: AtomicUsize,
        /// A restore with another value than the value of the save.
        wrong_state: AtomicBool,
        /// If set, the save sets this flag: the signal comes in the prompt
        /// write.
        cancel_on_save: Mutex<Option<Arc<AtomicBool>>>,
        /// Each termios call and each call of the arming, in the sequence of
        /// the calls.
        log: Mutex<Vec<&'static str>>,
    }

    impl Calls {
        fn record(&self, call: &'static str) {
            self.log.lock().expect("the lock").push(call);
        }

        fn log(&self) -> Vec<&'static str> {
            self.log.lock().expect("the lock").clone()
        }

        fn saves(&self) -> usize {
            self.saves.load(Ordering::SeqCst)
        }

        fn restores(&self) -> usize {
            self.restores.load(Ordering::SeqCst)
        }

        fn echo_offs(&self) -> usize {
            self.echo_offs.load(Ordering::SeqCst)
        }
    }

    /// The saved value of [`Probe`].
    const STATE: u32 = 0x5eed;

    /// Modes that count the calls and make no system call. Go replaces
    /// `getState`, `restoreState` and `noEcho`.
    #[derive(Debug, Clone, Default)]
    struct Probe(Arc<Calls>);

    impl Modes for Probe {
        type Saved = u32;

        fn save(&self, _fd: BorrowedFd<'_>) -> io::Result<u32> {
            self.0.record("save");
            self.0.saves.fetch_add(1, Ordering::SeqCst);
            if let Some(cancel) = self.0.cancel_on_save.lock().expect("the lock").as_ref() {
                cancel.store(true, Ordering::SeqCst);
            }
            Ok(STATE)
        }

        fn restore(&self, _fd: BorrowedFd<'_>, saved: &u32) -> io::Result<()> {
            if *saved != STATE {
                self.0.wrong_state.store(true, Ordering::SeqCst);
            }
            self.0.record("restore");
            self.0.restores.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn echo_off(&self, _fd: BorrowedFd<'_>) -> io::Result<()> {
            self.0.record("echo_off");
            self.0.echo_offs.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    /// An arming that records each hold and each release in the log of the
    /// [`Probe`] modes.
    #[derive(Debug)]
    struct RecordedArming(Arc<Calls>);

    impl Arming for RecordedArming {
        fn hold(&self) {
            self.0.record("hold");
        }

        fn release(&self) {
            self.0.record("release");
        }
    }

    /// A terminal on one end of a socket pair, with [`Probe`] modes. Gives the
    /// terminal, the other end, the counts and the cancel flag.
    fn socket_tty() -> (Arc<DevTty<Probe>>, UnixStream, Arc<Calls>, Arc<AtomicBool>) {
        let (tty, peer) = UnixStream::pair().expect("a socket pair");
        peer.set_read_timeout(Some(DEADLINE)).expect("a timeout");
        let probe = Probe::default();
        let calls = Arc::clone(&probe.0);
        let cancel = Arc::new(AtomicBool::new(false));
        let signals = Signals::new(Arc::clone(&cancel))
            .with_arming(Arc::new(RecordedArming(Arc::clone(&calls))));
        let file = File::from(OwnedFd::from(tty));
        (
            Arc::new(DevTty::new(file, signals, probe)),
            peer,
            calls,
            cancel,
        )
    }

    /// Reads `peer` until its text holds `want`, and gives the text.
    #[track_caller]
    fn read_until(peer: &mut dyn Read, want: &str) -> String {
        let start = Instant::now();
        let mut text = Vec::new();
        let mut buf = [0u8; 256];
        while !String::from_utf8_lossy(&text).contains(want) {
            match peer.read(&mut buf) {
                Ok(0) => panic!("the end of the input before {want:?}: {text:?}"),
                Ok(n) => text.extend_from_slice(&buf[..n]),
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("a read for {want:?}: {error} ({text:?})"),
            }
            assert!(
                start.elapsed() < DEADLINE,
                "no {want:?} after {DEADLINE:?}: {text:?}"
            );
        }
        String::from_utf8(text).expect("UTF-8")
    }

    /// Gives the bytes that `peer` can read in 100 ms. macOS refuses a new
    /// timeout after the other end closed, and then the read ends at once.
    fn read_for_a_while(peer: &UnixStream) -> Vec<u8> {
        let _ = peer.set_read_timeout(Some(Duration::from_millis(100)));
        let mut text = Vec::new();
        let mut buf = [0u8; 256];
        while let Ok(n) = (&*peer).read(&mut buf) {
            if n == 0 {
                break;
            }
            text.extend_from_slice(&buf[..n]);
        }
        let _ = peer.set_read_timeout(Some(DEADLINE));
        text
    }

    /// Tells if `error` is the error of a stopped prompt.
    fn is_interrupted(error: &io::Error) -> bool {
        error
            .get_ref()
            .is_some_and(|inner| inner.is::<PromptInterrupted>())
    }

    /// Runs `read_line` of `tty` on a thread. Gives the receiver of the result.
    fn read_async<M: Modes>(
        tty: &Arc<DevTty<M>>,
        prompt: &'static str,
        secret: bool,
    ) -> mpsc::Receiver<io::Result<Secret<String>>> {
        let (send, receive) = mpsc::channel();
        let tty = Arc::clone(tty);
        std::thread::spawn(move || {
            let _ = send.send(tty.read_line(prompt, secret));
        });
        receive
    }

    /// Waits for the result of [`read_async`].
    #[track_caller]
    fn result(receive: &mpsc::Receiver<io::Result<Secret<String>>>) -> io::Result<Secret<String>> {
        receive
            .recv_timeout(DEADLINE)
            .expect("read_line stayed blocked")
    }

    // A failed open is the run with no terminal.
    #[test]
    fn test_failed_open_is_no_terminal() {
        let missing = TempFile::new();
        assert!(open(&missing.0, Signals::default()).is_none());
    }

    // The open is read-write: a file that cannot be written is no terminal.
    #[test]
    fn test_open_needs_read_and_write() {
        let file = TempFile::new();
        fs::write(&file.0, b"").expect("create");
        let mut mode = fs::metadata(&file.0).expect("stat").permissions();
        mode.set_readonly(true);
        fs::set_permissions(&file.0, mode).expect("chmod");
        assert!(open(&file.0, Signals::default()).is_none());
    }

    // Go TestOpenTerminalNoControllingTerminal: the open of /dev/tty does not
    // block. With no controlling terminal, the source has no terminal. A run
    // in a terminal of the user has one, so the test then stops, as the Go test
    // skips. The test test_no_terminal_stops_before_any_plugin runs the binary
    // in a new session, with no controlling terminal in each run.
    #[test]
    fn test_open_terminal_no_controlling_terminal() {
        let (send, receive) = mpsc::channel();
        std::thread::spawn(move || {
            let tty = open(Path::new(DEV_TTY), Signals::default());
            let _ = send.send(tty.is_some());
        });
        let opened = receive
            .recv_timeout(Duration::from_secs(1))
            .expect("the open of /dev/tty blocked");
        if !opened {
            return;
        }
        // A controlling terminal is present: the open gave a terminal.
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(DEV_TTY)
            .expect("/dev/tty");
        assert!(termios::isatty(&file));
    }

    // notify writes the line and a line break to the handle. After the
    // close, notify writes nothing, and a second close does nothing.
    #[test]
    fn test_notify_writes_one_line_until_the_close() {
        let file = TempFile::new();
        fs::write(&file.0, b"").expect("create");
        let tty = open(&file.0, Signals::default()).expect("open");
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
        for secret in [false, true] {
            let error = tty.read_line("name: ", secret).expect_err("closed");
            assert_eq!(error.kind(), io::ErrorKind::NotConnected);
        }
    }

    // A plain read writes the prompt and gives the line with no line break.
    // It does not turn echo off and it writes no line break, but it saves and
    // restores the modes, as Go does.
    #[test]
    fn test_plain_read_writes_the_prompt() {
        let (tty, mut peer, calls, _) = socket_tty();
        peer.write_all(b"answer\r\nnext\n").expect("write");
        let line = tty.read_line("ask:", false).expect("read");
        assert_eq!(line.expose(), "answer");
        assert_eq!(read_until(&mut peer, "ask:"), "ask:");
        assert!(read_for_a_while(&peer).is_empty(), "more than the prompt");
        assert_eq!(
            (calls.saves(), calls.echo_offs(), calls.restores()),
            (1, 0, 1)
        );
        // The read took no byte after the line.
        let line = tty.read_line("ask:", false).expect("read");
        assert_eq!(line.expose(), "next");
    }

    // Go TestRestoreOnSuccessAndError: the modes are saved and restored on
    // each path, with the saved value. A failed read gives no line, and its
    // error holds no part of the secret. A line that is not UTF-8 is an error,
    // so no changed PIN goes to the plugin.
    #[test]
    fn test_restore_on_success_and_error() {
        let (tty, mut peer, calls, _) = socket_tty();
        peer.write_all(format!("{HIDDEN}\n").as_bytes())
            .expect("write");
        let line = tty.read_line("PIN: ", true).expect("read");
        assert_eq!(line.expose(), HIDDEN);
        assert_eq!((calls.saves(), calls.restores()), (1, 1));

        let mut bad = HIDDEN.as_bytes().to_vec();
        bad.extend_from_slice(b"\xff\n");
        peer.write_all(&bad).expect("write");
        let error = tty.read_line("PIN: ", true).expect_err("not UTF-8");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(!error.to_string().contains(HIDDEN), "{error}");
        assert!(!format!("{error:?}").contains(HIDDEN), "{error:?}");
        assert_eq!((calls.saves(), calls.restores()), (2, 2));

        // The end of the input before a byte.
        peer.shutdown(std::net::Shutdown::Write).expect("shutdown");
        let error = tty.read_line("PIN: ", true).expect_err("the end");
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!((calls.saves(), calls.restores()), (3, 3));
        assert!(!calls.wrong_state.load(Ordering::SeqCst));
    }

    // Go TestSecretNotWritten: the terminal gets the prompt, the line break
    // after the secret, and the notice. The secret is not in the output.
    #[test]
    fn test_secret_not_written() {
        let (tty, mut peer, calls, _) = socket_tty();
        peer.write_all(format!("{HIDDEN}\n").as_bytes())
            .expect("write");
        let line = tty.read_line("PIN: ", true).expect("read");
        assert_eq!(line.expose(), HIDDEN);
        tty.notify("waiting");
        let text = read_until(&mut peer, "waiting\n");
        assert_eq!(text, "PIN: \nwaiting\n");
        assert_eq!(calls.echo_offs(), 1);
    }

    // Go TestRestoreBeforeEchoOffSkipsIt: the signal comes after the save and
    // before the echo-off. Echo is not turned off, the modes are restored one
    // time, and no read starts.
    #[test]
    fn test_restore_before_echo_off_skips_it() {
        let (tty, mut peer, calls, cancel) = socket_tty();
        *calls.cancel_on_save.lock().expect("the lock") = Some(Arc::clone(&cancel));
        let error = tty.read_line("PIN: ", true).expect_err("interrupted");
        assert!(is_interrupted(&error), "{error}");
        assert_eq!(error.to_string(), "prompt interrupted");
        assert_eq!(
            calls.echo_offs(),
            0,
            "echo was turned off after the restore"
        );
        assert_eq!(calls.restores(), 1);
        assert_eq!(read_until(&mut peer, "PIN: "), "PIN: ");
        // A reader would take this line. The line stays in the socket, so no
        // read started.
        peer.write_all(b"late\n").expect("write");
        std::thread::sleep(Duration::from_millis(100));
        let mut rest = Vec::new();
        let file = tty.handle().expect("the handle is open");
        let stream = UnixStream::from(OwnedFd::from(file));
        stream
            .set_read_timeout(Some(Duration::from_millis(100)))
            .expect("a timeout");
        let mut buf = [0u8; 16];
        if let Ok(n) = (&stream).read(&mut buf) {
            rest.extend_from_slice(&buf[..n]);
        }
        assert_eq!(rest, b"late\n", "a read started");
    }

    // Go TestAbortBeforePromptIsInterrupted: a cancel before the prompt asks
    // for nothing. A prompt write that fails after a cancel is the stopped
    // prompt, not the error of the write.
    #[test]
    fn test_abort_before_prompt_is_interrupted() {
        let (tty, peer, calls, cancel) = socket_tty();
        cancel.store(true, Ordering::SeqCst);
        let error = tty.read_line("PIN: ", true).expect_err("interrupted");
        assert!(is_interrupted(&error), "{error}");
        assert!(read_for_a_while(&peer).is_empty(), "a prompt was written");
        assert_eq!(
            (calls.saves(), calls.echo_offs(), calls.restores()),
            (0, 0, 0)
        );

        // The other end is closed, so the prompt write fails.
        drop(peer);
        cancel.store(false, Ordering::SeqCst);
        let error = tty.read_line("PIN: ", true).expect_err("a closed peer");
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe, "{error}");
        *calls.cancel_on_save.lock().expect("the lock") = Some(Arc::clone(&cancel));
        let error = tty.read_line("PIN: ", true).expect_err("interrupted");
        assert!(is_interrupted(&error), "{error}");
        assert_eq!(calls.echo_offs(), 0);
        assert_eq!(calls.saves(), calls.restores());
    }

    // Go TestReadLineSignalRestoresAbortsAndStops: the read blocks, and the
    // cancel flag stops the prompt, for a secret and for a plain read. The
    // call returns on the cancel, not on the read. The modes are restored one
    // time, the terminal is closed, and the error holds no secret. After the
    // return, nothing watches the flag: a line that comes late reaches only
    // the dropped reader, and nothing restores again.
    #[test]
    fn test_cancel_restores_aborts_and_stops() {
        for secret in [true, false] {
            let (tty, mut peer, calls, cancel) = socket_tty();
            let receive = read_async(&tty, "PIN: ", secret);
            read_until(&mut peer, "PIN: ");
            let start = Instant::now();
            while calls.echo_offs() != usize::from(secret) {
                assert!(start.elapsed() < DEADLINE, "no echo-off");
                std::thread::sleep(Duration::from_millis(5));
            }
            std::thread::sleep(Duration::from_millis(120));
            assert_eq!(calls.restores(), 0, "a restore before the cancel");
            cancel.store(true, Ordering::SeqCst);
            let error = result(&receive).expect_err("interrupted");
            assert!(is_interrupted(&error), "secret {secret}: {error}");
            assert!(!error.to_string().contains(HIDDEN));
            assert_eq!(calls.restores(), 1, "secret {secret}");
            let closed = tty.handle().expect_err("the terminal is closed");
            assert_eq!(closed.kind(), io::ErrorKind::NotConnected);
            tty.notify("after the cancel");

            peer.write_all(format!("{HIDDEN}\n").as_bytes())
                .expect("write");
            cancel.store(false, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(150));
            cancel.store(true, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(150));
            assert_eq!(calls.restores(), 1, "a second restore");
            // No line break after a stopped secret, and no notice after the
            // close.
            assert!(read_for_a_while(&peer).is_empty(), "secret {secret}");
        }
    }

    // The signal thread sends a wakeup to the open prompt for each byte of
    // the pipe. With no open prompt, a byte changes nothing. The end of the
    // pipe stops the thread.
    #[test]
    fn test_signal_thread_wakes_the_open_prompt() {
        let (read, mut write) = UnixStream::pair().expect("a socket pair");
        let signals = Signals::default();
        let thread = {
            let wake = Arc::clone(&signals.wake);
            std::thread::spawn(move || forward_signals(read, &wake))
        };
        let (send, receive) = mpsc::channel();
        let send = Arc::new(send);
        let open = OpenPrompt::open(&signals, &send);
        write.write_all(b"X").expect("write");
        let event = receive.recv_timeout(DEADLINE).expect("a wakeup");
        assert!(matches!(event, Event::Signal), "not a wakeup");
        drop(open);
        write.write_all(b"X").expect("write");
        std::thread::sleep(Duration::from_millis(50));
        assert!(receive.try_recv().is_err(), "a wakeup with no open prompt");
        drop(write);
        let start = Instant::now();
        while !thread.is_finished() {
            assert!(start.elapsed() < DEADLINE, "the thread did not stop");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    // wake_on starts the signal thread of the signals: a byte of the pipe
    // wakes the open prompt. main.rs gives the read end of its pipe.
    #[test]
    fn test_wake_on_starts_the_signal_thread() {
        let (read, mut write) = UnixStream::pair().expect("a socket pair");
        let signals = Signals::default();
        signals.wake_on(read).expect("the signal thread");
        let (send, receive) = mpsc::channel();
        let send = Arc::new(send);
        let _open = OpenPrompt::open(&signals, &send);
        write.write_all(b"X").expect("write");
        assert!(
            matches!(receive.recv_timeout(DEADLINE), Ok(Event::Signal)),
            "no wakeup"
        );
    }

    /// Tells if `tty` has an open prompt for the signal thread.
    fn has_open_prompt<M: Modes>(tty: &DevTty<M>) -> bool {
        let wake = tty.signals.wake.lock().expect("the lock");
        wake.upgrade().is_some()
    }

    /// Waits until `tty` has an open prompt for the signal thread.
    #[track_caller]
    fn wait_open_prompt<M: Modes>(tty: &DevTty<M>) {
        let start = Instant::now();
        while !has_open_prompt(tty) {
            assert!(start.elapsed() < DEADLINE, "no open prompt");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    // A prompt is the open prompt of the signal thread while it waits for
    // the line, and not after the return. After a cancel, the reader thread
    // stays blocked, but the stopped prompt is not open.
    #[test]
    fn test_prompt_is_open_for_the_signal_thread_only_while_it_waits() {
        let (tty, mut peer, _, cancel) = socket_tty();
        let receive = read_async(&tty, "PIN: ", true);
        read_until(&mut peer, "PIN: ");
        wait_open_prompt(&tty);
        peer.write_all(b"1234\n").expect("write");
        assert_eq!(result(&receive).expect("the line").expose(), "1234");
        assert!(
            !has_open_prompt(&tty),
            "the prompt stays open after the line"
        );

        let receive = read_async(&tty, "PIN: ", true);
        read_until(&mut peer, "PIN: ");
        wait_open_prompt(&tty);
        cancel.store(true, Ordering::SeqCst);
        let error = result(&receive).expect_err("interrupted");
        assert!(is_interrupted(&error), "{error}");
        assert!(
            !has_open_prompt(&tty),
            "the prompt stays open after the cancel"
        );
    }

    // FR-RY-04: a second signal cannot stop the process while echo is off.
    // The prompt holds the arming of the default action before the save and
    // the echo-off, and it releases the arming only after the restore. The
    // order is the same on each path: a line, a cancel in the read, a cancel
    // before the echo-off and a plain read. A cancel before the prompt holds
    // nothing and changes no mode.
    #[test]
    fn test_arming_waits_for_the_restore() {
        const SECRET: [&str; 5] = ["hold", "save", "echo_off", "restore", "release"];
        const NO_ECHO_OFF: [&str; 4] = ["hold", "save", "restore", "release"];

        let (tty, mut peer, calls, _) = socket_tty();
        peer.write_all(b"1234\n").expect("write");
        assert_eq!(tty.read_line("PIN: ", true).expect("read").expose(), "1234");
        assert_eq!(calls.log(), SECRET, "a line");

        let (tty, mut peer, calls, cancel) = socket_tty();
        let receive = read_async(&tty, "PIN: ", true);
        read_until(&mut peer, "PIN: ");
        wait_open_prompt(&tty);
        let start = Instant::now();
        while calls.echo_offs() == 0 {
            assert!(start.elapsed() < DEADLINE, "no echo-off");
            std::thread::sleep(Duration::from_millis(5));
        }
        cancel.store(true, Ordering::SeqCst);
        let error = result(&receive).expect_err("interrupted");
        assert!(is_interrupted(&error), "{error}");
        assert_eq!(calls.log(), SECRET, "a cancel in the read");

        let (tty, _peer, calls, cancel) = socket_tty();
        *calls.cancel_on_save.lock().expect("the lock") = Some(Arc::clone(&cancel));
        let error = tty.read_line("PIN: ", true).expect_err("interrupted");
        assert!(is_interrupted(&error), "{error}");
        assert_eq!(calls.log(), NO_ECHO_OFF, "a cancel before the echo-off");

        let (tty, mut peer, calls, _) = socket_tty();
        peer.write_all(b"name\n").expect("write");
        assert_eq!(tty.read_line("ask:", false).expect("read").expose(), "name");
        assert_eq!(calls.log(), NO_ECHO_OFF, "a plain read");

        let (tty, _peer, calls, cancel) = socket_tty();
        cancel.store(true, Ordering::SeqCst);
        let error = tty.read_line("PIN: ", true).expect_err("interrupted");
        assert!(is_interrupted(&error), "{error}");
        assert!(calls.log().is_empty(), "{:?}", calls.log());
    }

    /// An arming that reads the echo mode of a terminal at each call.
    #[derive(Debug)]
    struct EchoAtArming {
        probe: File,
        /// The echo mode at each hold and at each release.
        seen: Mutex<Vec<(&'static str, bool)>>,
    }

    impl Arming for EchoAtArming {
        fn hold(&self) {
            let echo = echo_on(&self.probe);
            self.seen.lock().expect("the lock").push(("hold", echo));
        }

        fn release(&self) {
            let echo = echo_on(&self.probe);
            self.seen.lock().expect("the lock").push(("release", echo));
        }
    }

    // FR-RY-04 on a real line discipline: echo is on when the prompt holds
    // the arming and when it releases the arming, after a line and after a
    // cancel.
    #[test]
    fn test_pty_echo_is_on_at_the_release_of_the_arming() {
        let pty = open_pty();
        let probe = pty.slave();
        let arming = Arc::new(EchoAtArming {
            probe: pty.slave(),
            seen: Mutex::default(),
        });
        let cancel = Arc::new(AtomicBool::new(false));
        let signals = Signals::new(Arc::clone(&cancel)).with_arming(Arc::clone(&arming) as _);
        let tty = Arc::new(DevTty::new(pty.slave(), signals, TtyModes));
        let receive = read_async(&tty, "PIN: ", true);
        pty.read_until("PIN: ");
        wait_echo(&probe, false);
        pty.type_text("1234\n");
        assert_eq!(result(&receive).expect("the line").expose(), "1234");
        let receive = read_async(&tty, "PIN: ", true);
        pty.read_until("PIN: ");
        wait_echo(&probe, false);
        cancel.store(true, Ordering::SeqCst);
        let error = result(&receive).expect_err("interrupted");
        assert!(is_interrupted(&error), "{error}");
        let on = [("hold", true), ("release", true)];
        assert_eq!(
            *arming.seen.lock().expect("the lock"),
            [on, on].concat(),
            "echo at the hold and at the release"
        );
    }

    // Two prompts do not overlap: the second prompt waits for the end of the
    // first, so the modes of one prompt are never the saved modes of the other.
    #[test]
    fn test_prompts_do_not_overlap() {
        let (tty, mut peer, calls, _) = socket_tty();
        let first = read_async(&tty, "first: ", true);
        read_until(&mut peer, "first: ");
        let second = read_async(&tty, "second: ", true);
        std::thread::sleep(Duration::from_millis(150));
        assert_eq!(calls.saves(), 1, "the second prompt started");
        peer.write_all(b"one\n").expect("write");
        assert_eq!(result(&first).expect("read").expose(), "one");
        let text = read_until(&mut peer, "second: ");
        assert_eq!(text, "\nsecond: ");
        peer.write_all(b"two\n").expect("write");
        assert_eq!(result(&second).expect("read").expose(), "two");
        assert_eq!((calls.saves(), calls.restores()), (2, 2));
    }

    // Go TestReadSecretLine: the secret reader of x/term on a Unix terminal.
    #[test]
    fn test_read_secret_line() {
        let long = "7".repeat(200);
        let long_line = format!("{long}\n");
        let cases: [(&str, &[u8], Option<&str>); 8] = [
            ("line", b"1234\n", Some("1234")),
            ("crlf", b"1234\r\n", Some("1234")),
            ("backspace", b"12x\x0834\n", Some("1234")),
            ("backspace past start", b"\x08\x0812\n", Some("12")),
            ("grows", long_line.as_bytes(), Some(&long)),
            ("eof ends a partial line", b"1234", Some("1234")),
            ("eof on empty", b"", None),
            ("only the first line", b"12\n34\n", Some("12")),
        ];
        for (name, input, want) in cases {
            let mut reader = input;
            match (read_secret_line(&mut reader), want) {
                (Ok(line), Some(want)) => assert_eq!(line.expose(), want.as_bytes(), "{name}"),
                (Err(error), None) => {
                    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "{name}");
                }
                (got, want) => panic!("{name}: {got:?}, want {want:?}"),
            }
        }
        let mut reader: &[u8] = b"12\n34\n";
        read_secret_line(&mut reader).expect("a line");
        assert_eq!(reader, b"34\n", "a byte after the line was read");
    }

    // A read error stops the secret line, also after some bytes.
    #[test]
    fn test_read_secret_line_gives_the_read_error() {
        struct Broken(usize);
        impl Read for Broken {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.0 == 0 {
                    return Err(io::Error::other("the device is gone"));
                }
                self.0 -= 1;
                buf[0] = b'7';
                Ok(1)
            }
        }
        let error = read_secret_line(&mut Broken(3)).expect_err("an error");
        assert_eq!(error.to_string(), "the device is gone");
    }

    // A line longer than the first capacity keeps each byte, for each reader.
    #[test]
    fn test_long_lines_keep_each_byte() {
        let text: Vec<u8> = (0..1000).map(|i| b'a' + (i % 26) as u8).collect();
        for secret in [true, false] {
            let mut input = text.clone();
            input.push(b'\n');
            let mut reader: &[u8] = &input;
            let line = read_line_bytes(&mut reader, secret).expect("a line");
            assert_eq!(line.expose(), &text, "secret {secret}");
        }
    }

    // Go readDevLine: \r and \n at the end are removed, the end of the input
    // ends a line with text, and no byte after the line is read. A backspace
    // stays in a plain line.
    #[test]
    fn test_read_plain_line_is_the_go_line() {
        let mut input: &[u8] = b"a b\r\r\nnext";
        assert_eq!(read_plain_line(&mut input).expect("read").expose(), b"a b");
        assert_eq!(input, b"next");
        assert_eq!(read_plain_line(&mut input).expect("read").expose(), b"next");
        let error = read_plain_line(&mut input).expect_err("the end");
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        let mut input: &[u8] = b"a\x08b\n";
        assert_eq!(
            read_plain_line(&mut input).expect("read").expose(),
            b"a\x08b"
        );
        // Go trims first: the end of the input after only \r gives no line,
        // as Enter and Ctrl-D with -icrnl. An empty line with \n is a line.
        for input in [&b"\r"[..], b"\r\r"] {
            let mut reader = input;
            let error = read_plain_line(&mut reader).expect_err("no line");
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "{input:?}");
        }
        for input in [&b"\n"[..], b"\r\n"] {
            let mut reader = input;
            let line = read_plain_line(&mut reader).expect("an empty line");
            assert_eq!(line.expose(), b"", "{input:?}");
        }
    }

    // A line that is UTF-8 keeps its text. A line that is not UTF-8 is an
    // error with no part of the line.
    #[test]
    fn test_into_text_refuses_a_line_that_is_not_utf8() {
        let text = into_text(Secret::new("PIN \u{e9}".as_bytes().to_vec())).expect("UTF-8");
        assert_eq!(text.expose(), "PIN \u{e9}");
        let error = into_text(Secret::new(b"4242\xe9".to_vec())).expect_err("Latin-1");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(!error.to_string().contains("4242"));
    }

    /// A pseudo-terminal: the master end, in non-blocking mode, and the path
    /// of the slave end.
    struct Pty {
        master: File,
        path: PathBuf,
    }

    /// Opens a pty. Go `openPTY`.
    fn open_pty() -> Pty {
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).expect("openpt");
        rustix::io::fcntl_setfd(&master, FdFlags::CLOEXEC).expect("close-on-exec");
        grantpt(&master).expect("grantpt");
        unlockpt(&master).expect("unlockpt");
        let path = ptsname(&master, Vec::new()).expect("ptsname");
        let flags = rustix::fs::fcntl_getfl(&master).expect("the flags");
        rustix::fs::fcntl_setfl(&master, flags | OFlags::NONBLOCK).expect("non-blocking");
        Pty {
            master: File::from(master),
            path: PathBuf::from(path.into_string().expect("a UTF-8 path")),
        }
    }

    impl Pty {
        /// A new handle of the slave end. It does not become the controlling
        /// terminal of the test process.
        fn slave(&self) -> File {
            let fd = rustix::fs::open(
                &self.path,
                OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .expect("open the slave");
            File::from(fd)
        }

        /// Writes `text` as the user types it.
        fn type_text(&self, text: &str) {
            (&self.master).write_all(text.as_bytes()).expect("type");
        }

        /// Reads the output of the terminal until it holds `want`.
        #[track_caller]
        fn read_until(&self, want: &str) -> String {
            read_until(&mut &self.master, want)
        }
    }

    /// Tells if echo is on for the terminal of `probe`.
    fn echo_on(probe: &File) -> bool {
        termios::tcgetattr(probe)
            .expect("tcgetattr")
            .local_modes
            .contains(LocalModes::ECHO)
    }

    /// Waits until echo is `on` for the terminal of `probe`.
    #[track_caller]
    fn wait_echo(probe: &File, on: bool) {
        let start = Instant::now();
        while echo_on(probe) != on {
            assert!(start.elapsed() < DEADLINE, "echo never became {on}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A terminal on the slave end of `pty`, with the real modes.
    fn pty_tty(pty: &Pty) -> (Arc<DevTty>, Arc<AtomicBool>) {
        let cancel = Arc::new(AtomicBool::new(false));
        (
            Arc::new(DevTty::new(
                pty.slave(),
                Signals::new(Arc::clone(&cancel)),
                TtyModes,
            )),
            cancel,
        )
    }

    /// Tells if the terminal of `probe` has `ICANON`, `ISIG` and `ICRNL`.
    fn line_modes(probe: &File) -> [bool; 3] {
        let modes = termios::tcgetattr(probe).expect("tcgetattr");
        [
            modes.local_modes.contains(LocalModes::ICANON),
            modes.local_modes.contains(LocalModes::ISIG),
            modes.input_modes.contains(InputModes::ICRNL),
        ]
    }

    // Go TestPTYSecretReadHidesAndRestoresEcho: echo is off while the user
    // types the secret, the line is the typed text, echo is on after the read,
    // and the terminal shows a line break in place of the secret. The
    // terminal starts with -icanon -isig -icrnl: the echo-off sets the three
    // modes, and the restore clears them again.
    #[test]
    fn test_pty_secret_read_hides_and_restores_echo() {
        let pty = open_pty();
        let probe = pty.slave();
        assert!(echo_on(&probe), "the pty starts with echo off");
        let mut modes = termios::tcgetattr(&probe).expect("tcgetattr");
        modes
            .local_modes
            .remove(LocalModes::ICANON | LocalModes::ISIG);
        modes.input_modes.remove(InputModes::ICRNL);
        termios::tcsetattr(&probe, OptionalActions::Now, &modes).expect("tcsetattr");
        let (tty, _) = pty_tty(&pty);
        let receive = read_async(&tty, "PIN: ", true);
        pty.read_until("PIN: ");
        wait_echo(&probe, false);
        assert_eq!(
            line_modes(&probe),
            [true; 3],
            "icanon, isig and icrnl with echo off"
        );
        pty.type_text("1234\n");
        let line = result(&receive).expect("the line");
        assert_eq!(line.expose(), "1234");
        assert!(echo_on(&probe), "echo stays off after a read");
        let rest = pty.read_until("\n");
        assert!(!rest.contains("1234"), "the secret was echoed: {rest:?}");
        assert_eq!(line_modes(&probe), [false; 3], "the saved modes");
    }

    // Go TestPTYInterruptRestoresEcho: a cancel at the prompt restores echo.
    // A line that comes after the cancel reaches only the dropped reader,
    // which does not change the modes.
    #[test]
    fn test_pty_interrupt_restores_echo() {
        let pty = open_pty();
        let probe = pty.slave();
        let (tty, cancel) = pty_tty(&pty);
        let receive = read_async(&tty, "PIN: ", true);
        pty.read_until("PIN: ");
        wait_echo(&probe, false);
        cancel.store(true, Ordering::SeqCst);
        let error = result(&receive).expect_err("interrupted");
        assert!(is_interrupted(&error), "{error}");
        assert!(echo_on(&probe), "echo stays off after the cancel");
        pty.type_text("late\n");
        std::thread::sleep(Duration::from_millis(50));
        assert!(echo_on(&probe), "echo went off after the cancel");
    }

    // A plain read keeps echo on, so the user sees the typed value.
    #[test]
    fn test_pty_plain_read_keeps_echo() {
        let pty = open_pty();
        let probe = pty.slave();
        let (tty, _) = pty_tty(&pty);
        let receive = read_async(&tty, "name: ", false);
        pty.read_until("name: ");
        pty.type_text("alice\n");
        assert_eq!(result(&receive).expect("the line").expose(), "alice");
        assert!(pty.read_until("\n").contains("alice"), "no echo");
        assert!(echo_on(&probe));
    }
}
