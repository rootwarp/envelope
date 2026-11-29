//! The process transport of the age plugin protocol.
//!
//! The Go source is `openClientConnection` and `clientConnection.Close` of
//! `plugin/client.go` of `filippo.io/age` v1.3.1, with the `os/exec` lookup
//! of Go 1.26. [`ProcessTransport`] starts the plugin `age-plugin-<name>`:
//!
//! - **Lookup.** The binary comes from an entry of `PATH`, as Go
//!   `exec.LookPath` finds it. The first entry with an executable file of
//!   that name wins. The path of the file is the entry and the name, cleaned
//!   as Go `filepath.Join` cleans it. The kernel tells if the user can
//!   execute the file at that path, as in Go. If that entry is a relative
//!   path, the transport refuses the hit, as Go `execabs` does, and the
//!   error has the class [`PluginClass::Protocol`]: Go `exec.ErrDot` is not
//!   a `plugin.NotFoundError`, so the Go diagnosis is a protocol error. An
//!   empty entry is the current directory, so it is a relative entry.
//! - **Spawn.** The argument is `--age-plugin=<phase>`. The working directory
//!   is [`std::env::temp_dir`], or `/tmp` if `TMPDIR` is empty, as Go
//!   `os.TempDir` gives. The stdin and the stdout of the plugin are
//!   pipes. Its stderr goes to `/dev/null`. The transport reads the cancel
//!   token immediately before the start, and starts no plugin after a
//!   cancel.
//! - **Process group.** The plugin stays in the process group of Envelope.
//!   Thus a Ctrl-C in the terminal also goes to the plugin.
//! - **Close.** [`Connection::close`] closes the stdin of the plugin and then
//!   its stdout. Then the transport sends SIGINT to the plugin and waits for
//!   it. A drop of the connection does the same steps. If the plugin does
//!   not stop in [`KILL_AFTER`] after the SIGINT, the transport sends
//!   SIGKILL. Go waits with no limit. The limit is also there with no
//!   cancel, so a plugin that ignores SIGINT cannot stop a run.
//! - **Cancel.** A signal sets the cancel token, but a read that blocks on
//!   the plugin does not return on a signal (`SA_RESTART`). Thus each read
//!   of the stdout waits in `poll` and reads the token each
//!   [`WATCH_INTERVAL`]. After a cancel, the read gives the end of the
//!   stream, also if a second process, for example a job of a wrapper,
//!   holds the stdout open. A watcher thread also reads the token each
//!   [`WATCH_INTERVAL`] while the plugin runs. On a cancel, it closes the
//!   stdin of the plugin and sends SIGINT, in the order of Go `Close`. The
//!   watcher cannot close the stdout, because the client reads it. After a
//!   cancel, the stdin sends no byte to the plugin, so the error of the
//!   exchange is the end of the stream of the plugin.
//! - **One teardown.** The watcher and the close share the [`Teardown`] of
//!   the plugin. Only its first SIGINT goes to the plugin, and its deadline
//!   is [`KILL_AFTER`] after that SIGINT. Thus a plugin gets at most one
//!   SIGINT from the transport. The close sends SIGKILL at that deadline,
//!   or the watcher does if the client does not close the plugin.
//! - **`AGEDEBUG=plugin`.** As in Go, the plugin gets the stderr of
//!   Envelope, and the transport copies each byte that the client reads
//!   from the plugin and writes to the plugin to a [`DebugStream`], the
//!   stderr of the process. The copy holds the PIN and the file key. Only
//!   `main` makes the stream, and only if [`debug_requested`] is true.
//!
//! This module is the only module of the workspace that starts a process
//! (AD-13). `clippy.toml` and rule R5 of `scripts/check-rust-discipline.sh`
//! name it as the one exception.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError, TryLockError, Weak};
use std::thread;
use std::time::{Duration, Instant};

use envelope_pipeline::plugin::{
    Connection, Phase, PluginClass, PluginError, Shutdown, Transport, valid_plugin_name,
};
use envelope_pipeline::{Cancel, Session};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{Access, AtFlags, CWD, accessat};
use rustix::io::Errno;
use rustix::process::{Pid, Signal, kill_process};

/// The time that the transport waits for a plugin after its one SIGINT.
/// Then it sends SIGKILL.
///
/// A plugin that stops on SIGINT, as the plugins of age do, stops in some
/// milliseconds. Two seconds give a plugin the time to end a transaction
/// with a card. The time is short, so the user does not press Ctrl-C a
/// second time while Envelope waits. Go has no limit.
pub const KILL_AFTER: Duration = Duration::from_millis(2000);

/// The longest time between two reads of the cancel token by the watcher
/// of a plugin: the interval of the watcher of a prompt.
pub const WATCH_INTERVAL: Duration = Duration::from_millis(50);

/// The longest pause between two checks of a plugin that did not stop.
const WAIT_POLL_MAX: Duration = Duration::from_millis(20);

/// Tells if the value `value` of the environment variable `AGEDEBUG` turns
/// on the debug copy of the plugin protocol. Go compares
/// `os.Getenv("AGEDEBUG")` with `plugin`, so only that exact value counts.
pub fn debug_requested(value: Option<&OsStr>) -> bool {
    value == Some(OsStr::new("plugin"))
}

/// The stream of the debug copy of `AGEDEBUG=plugin`: the stderr of the
/// process, that `main` gives. The clones share the stream.
///
/// The copy holds each byte of the plugin protocol, also the PIN and the
/// file key. Go writes the same copy. The warning of `AGEDEBUG=plugin`
/// tells the user before any plugin starts.
#[derive(Clone)]
pub struct DebugStream(Arc<Mutex<Box<dyn Write + Send>>>);

impl DebugStream {
    /// The debug copy into `stream`.
    pub fn new(stream: Box<dyn Write + Send>) -> DebugStream {
        DebugStream(Arc::new(Mutex::new(stream)))
    }

    /// Writes `bytes` to the stream.
    ///
    /// # Errors
    ///
    /// The error of the write. Go `io.TeeReader` and `io.MultiWriter` give
    /// it to the client.
    fn copy(&self, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let mut stream = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        stream.write_all(bytes)?;
        stream.flush()
    }
}

impl fmt::Debug for DebugStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DebugStream")
    }
}

/// Starts each plugin as a child process of Envelope.
#[derive(Debug, Default)]
pub struct ProcessTransport {
    /// The `PATH` of the lookup. `None` reads the `PATH` of the process at
    /// each spawn, as Go does.
    search_path: Option<OsString>,
    /// The cancel token and the debug copy of each plugin.
    controls: Controls,
}

/// The cancel token, the debug copy and the variables of the plugins of one
/// transport.
#[derive(Debug, Clone, Default)]
struct Controls {
    /// The cancel token of the run. `None` is a transport with no watcher.
    cancel: Option<Arc<AtomicBool>>,
    /// The debug copy of `AGEDEBUG=plugin`, or `None`.
    debug: Option<DebugStream>,
    /// The variables that each plugin gets in addition to the environment
    /// of the process. The transport of the binary has none.
    env: Vec<(OsString, OsString)>,
}

impl Controls {
    /// Tells if the cancel token is set.
    fn canceled(&self) -> bool {
        is_set(self.cancel.as_ref())
    }
}

/// Tells if the token `cancel` is set. No token is never set.
fn is_set(cancel: Option<&Arc<AtomicBool>>) -> bool {
    cancel.is_some_and(|flag| flag.load(Ordering::SeqCst))
}

impl ProcessTransport {
    /// The transport of the binary. It finds each plugin on the `PATH` of
    /// the process.
    pub fn new() -> ProcessTransport {
        ProcessTransport::default()
    }

    /// A transport that finds each plugin on `path` in place of the `PATH`
    /// of the process. The child gets the environment of the process, with
    /// its own `PATH`.
    pub fn with_search_path(path: &OsStr) -> ProcessTransport {
        ProcessTransport {
            search_path: Some(path.to_owned()),
            controls: Controls::default(),
        }
    }

    /// The same transport with the cancel token `cancel`. The transport
    /// starts no plugin after a cancel, and it stops a running plugin at a
    /// cancel.
    #[must_use]
    pub fn with_cancel(mut self, cancel: Arc<AtomicBool>) -> ProcessTransport {
        self.controls.cancel = Some(cancel);
        self
    }

    /// The same transport with the debug copy `debug` of `AGEDEBUG=plugin`.
    /// Each plugin gets the stderr of the process.
    #[must_use]
    pub fn with_debug(mut self, debug: DebugStream) -> ProcessTransport {
        self.controls.debug = Some(debug);
        self
    }

    /// The same transport, and each plugin also gets the variables `env`. A
    /// test gives the log files of its fake plugin, because a test cannot
    /// change the environment of the test process.
    #[must_use]
    pub fn with_env(mut self, env: Vec<(OsString, OsString)>) -> ProcessTransport {
        self.controls.env = env;
        self
    }
}

impl Transport for ProcessTransport {
    fn spawn(&self, name: &str, phase: Phase) -> Result<Connection, PluginError> {
        // Go refuses a name with a path separator. The name check of the
        // plugin keys is stricter, and it also refuses a separator.
        if !valid_plugin_name(name) {
            return Err(start_error(
                PluginClass::Protocol,
                name,
                "invalid plugin name",
            ));
        }
        let file = format!("age-plugin-{name}");
        let path = find_plugin(&file, self.search_path().as_deref()).map_err(|reason| {
            // Go wraps exec.ErrNotFound in plugin.NotFoundError, which adds
            // the quoted name. exec.ErrDot has no such wrap, so the Go
            // diagnosis of it is a protocol error (diagnose.go:111-114).
            let (class, found) = match reason {
                LookupError::NotFound => (
                    PluginClass::NotFound,
                    format!("\"{name}\" plugin not found: "),
                ),
                LookupError::Relative => (PluginClass::Protocol, String::new()),
            };
            start_error(class, name, &format!("{found}exec: \"{file}\": {reason}"))
        })?;
        let dir = plugin_dir(std::env::temp_dir());
        start_plugin(name, &path, phase, &dir, &self.controls)
    }

    /// Gives the path that [`ProcessTransport::spawn`] starts for `name`,
    /// with the same lookup, and starts nothing. Go `key.ResolvePlugin`. A
    /// hit in a relative entry of `PATH` gives `None`, as the error of Go
    /// `exec.LookPath`.
    fn resolve(&self, name: &str) -> Option<PathBuf> {
        if !valid_plugin_name(name) {
            return None;
        }
        find_plugin(&format!("age-plugin-{name}"), self.search_path().as_deref()).ok()
    }
}

impl ProcessTransport {
    /// The search path of the lookup: the path of the transport, or the
    /// `PATH` of the process at this call, as Go reads it at each lookup.
    fn search_path(&self) -> Option<OsString> {
        match &self.search_path {
            Some(path) => Some(path.clone()),
            None => std::env::var_os("PATH"),
        }
    }
}

/// Starts the binary at `path` as the plugin `name`, with the working
/// directory `dir`. A failure to start has the class
/// [`PluginClass::Protocol`], as the Go diagnosis of `couldn't start plugin`
/// gives. The error text also names `dir`, because a missing working
/// directory and a missing binary give the same error. A set cancel token
/// gives `couldn't start plugin: context canceled`.
fn start_plugin(
    name: &str,
    path: &Path,
    phase: Phase,
    dir: &Path,
    controls: &Controls,
) -> Result<Connection, PluginError> {
    start(path, phase, dir, controls).map_err(|error| {
        let reason = if error.get_ref().is_some_and(|inner| inner.is::<Canceled>()) {
            Canceled.to_string()
        } else {
            format!("{error}, in the working directory {}", dir.display())
        };
        start_error(PluginClass::Protocol, name, &reason)
    })
}

/// The error of a start after a cancel. The text is the text of Go
/// `context.Canceled`.
#[derive(Debug, Clone, Copy)]
struct Canceled;

impl fmt::Display for Canceled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("context canceled")
    }
}

impl std::error::Error for Canceled {}

/// The working directory of a plugin, from the value `temp_dir` of
/// [`std::env::temp_dir`]. Go `os.TempDir` gives `/tmp` if `TMPDIR` is
/// empty, but Rust gives the empty path. Thus an empty `temp_dir` gives
/// `/tmp`.
fn plugin_dir(temp_dir: PathBuf) -> PathBuf {
    if temp_dir.as_os_str().is_empty() {
        PathBuf::from("/tmp")
    } else {
        temp_dir
    }
}

/// Starts the session of a command that can start a plugin: `bind`,
/// `split`, `restore` and `verify`. The session gets the process transport
/// and the terminal `/dev/tty`, which the run opens only if it needs it.
///
/// The transport gets the cancel token of `signals`, and the debug copy of
/// `signals` if `main` gave one.
pub(crate) fn session(signals: &crate::terminal::Signals) -> Session {
    let mut transport = ProcessTransport::new().with_cancel(Arc::clone(signals.cancel()));
    if let Some(debug) = signals.plugin_debug() {
        transport = transport.with_debug(debug.clone());
    }
    Session::new(Cancel::new(Arc::clone(signals.cancel())))
        .with_transport(Arc::new(transport))
        .with_terminal(crate::terminal::source(signals.clone()))
}

/// The error of a plugin that did not start. Go adds the same prefix.
fn start_error(class: PluginClass, name: &str, reason: &str) -> PluginError {
    PluginError::new(class, name, &format!("couldn't start plugin: {reason}"))
}

/// The reason that the lookup found no plugin binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LookupError {
    /// No entry of `PATH` has an executable file of the name.
    NotFound,
    /// The first hit is in a relative entry of `PATH`.
    Relative,
}

impl fmt::Display for LookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The texts of Go exec.ErrNotFound and exec.ErrDot.
        f.write_str(match self {
            LookupError::NotFound => "executable file not found in $PATH",
            LookupError::Relative => "cannot run executable found relative to current directory",
        })
    }
}

/// Finds `file` on the search path `path`, as Go `exec.LookPath` does for a
/// name with no slash. A hit in a relative entry is
/// [`LookupError::Relative`], also if a later entry has a hit.
///
/// The path of each candidate is the entry and `file`, cleaned as Go
/// `filepath.Join` cleans it. The check uses that path, and a hit gives it.
/// Thus [`ProcessTransport::spawn`] and [`ProcessTransport::resolve`] give
/// the Go path for an entry such as `/opt/p/.` or `/opt/p//`.
fn find_plugin(file: &str, path: Option<&OsStr>) -> Result<PathBuf, LookupError> {
    for dir in search_entries(path.unwrap_or_default()) {
        let candidate = envelope_filetxn::join(&dir, file);
        if is_executable(&candidate) {
            if candidate.is_relative() {
                return Err(LookupError::Relative);
            }
            return Ok(candidate);
        }
    }
    Err(LookupError::NotFound)
}

/// Gives the entries of the search path `path`, as Go `filepath.SplitList`
/// gives them. An empty `path` has no entry. An empty entry is `.`, as in a
/// Unix shell.
fn search_entries(path: &OsStr) -> impl Iterator<Item = PathBuf> + '_ {
    let entries = if path.is_empty() {
        None
    } else {
        Some(std::env::split_paths(path))
    };
    entries.into_iter().flatten().map(|dir| {
        if dir.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            dir
        }
    })
}

/// Tells if `path` is a file that the user can execute, after each symbolic
/// link, as Go `findExecutable` tells. The kernel answers through
/// `faccessat` with `AT_EACCESS`. Thus the file mode, the owner and a
/// `noexec` mount all count.
fn is_executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if meta.is_dir() {
        return false;
    }
    let access = accessat(CWD, path, Access::EXEC_OK, AtFlags::EACCESS);
    access_allows_exec(access, meta.permissions().mode())
}

/// Tells if the answer `access` of `faccessat` lets the user execute a file
/// of the mode `mode`. ENOSYS tells that the call is not available. A
/// seccomp filter of a Linux container can give EPERM. Only for these two
/// errors does Go use the mode, and then any execute bit is enough.
fn access_allows_exec(access: rustix::io::Result<()>, mode: u32) -> bool {
    match access {
        Ok(()) => true,
        Err(Errno::NOSYS | Errno::PERM) => mode & 0o111 != 0,
        Err(_) => false,
    }
}

/// Starts the plugin binary at `path` for `phase` in the working directory
/// `dir`, with the cancel token and the debug copy of `controls`.
#[expect(
    clippy::disallowed_types,
    reason = "the one module that starts a process (AD-13)"
)]
fn start(path: &Path, phase: Phase, dir: &Path, controls: &Controls) -> io::Result<Connection> {
    let mut command = std::process::Command::new(path);
    command
        .arg(format!("--age-plugin={}", phase.as_str()))
        // The plugin must not use the working directory of Envelope, as in Go.
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(plugin_stderr(controls.debug.is_some()))
        .envs(controls.env.iter().map(|(key, value)| (key, value)));
    // The check is immediately before the start. A cancel after it sets
    // the token before the watcher starts, so the watcher stops the plugin.
    if controls.canceled() {
        return Err(io::Error::other(Canceled));
    }
    let child = command.spawn()?;
    let teardown = Arc::new(Teardown::of(Pid::from_child(&child)));
    // From here, a drop of the plugin sends SIGINT and waits.
    let mut plugin = PluginChild {
        child: Some(child),
        watcher: None,
        teardown: Arc::clone(&teardown),
    };
    let pipes = plugin
        .child
        .as_mut()
        .and_then(|child| Some((child.stdin.take()?, child.stdout.take()?)));
    let Some((stdin, stdout)) = pipes else {
        return Err(io::Error::other(
            "the plugin has no stdin or no stdout pipe",
        ));
    };
    let stdin = Arc::new(Mutex::new(Some(stdin)));
    if let Some(cancel) = &controls.cancel {
        // With no thread, a cancel still closes the stdin at the next
        // write, and a Ctrl-C of the terminal still stops the plugin.
        plugin.watcher = Watcher::start(Arc::clone(cancel), Arc::downgrade(&stdin), teardown);
    }
    let to_plugin = PluginStdin {
        pipe: stdin,
        cancel: controls.cancel.clone(),
        debug: controls.debug.clone(),
    };
    let stdout = PluginStdout {
        pipe: stdout,
        cancel: controls.cancel.clone(),
    };
    let from_plugin: Box<dyn Read + Send> = match &controls.debug {
        Some(debug) => Box::new(DebugReader {
            inner: stdout,
            debug: debug.clone(),
        }),
        None => Box::new(stdout),
    };
    Ok(Connection::new(
        Box::new(to_plugin),
        from_plugin,
        Box::new(plugin),
    ))
}

/// The stderr of the plugin. With no `AGEDEBUG=plugin` (`debug` false) it
/// is `/dev/null`, as in Go. With it, the plugin gets the stderr of
/// Envelope, as Go sets `cmd.Stderr = os.Stderr`.
fn plugin_stderr(debug: bool) -> Stdio {
    if debug {
        Stdio::inherit()
    } else {
        Stdio::null()
    }
}

/// The stdin of one plugin. The pipe is shared with the watcher of the
/// plugin, so a cancel can close it.
///
/// Each write goes to the pipe, and then to the debug copy if there is
/// one, as Go `io.MultiWriter` does. After a cancel, the write closes the
/// pipe and drops the bytes. The plugin then reads the end of its input,
/// and the client reads the end of the stream of the plugin. A Ctrl-C of
/// the terminal stops the plugin at the same time, and Go also writes its
/// answer before it reads that end. Thus the error of the exchange is the
/// Go protocol error, and not the text of a broken pipe.
struct PluginStdin<W> {
    /// The pipe. `None` after a cancel.
    pipe: Arc<Mutex<Option<W>>>,
    /// The cancel token of the run, or `None`.
    cancel: Option<Arc<AtomicBool>>,
    /// The debug copy of `AGEDEBUG=plugin`, or `None`.
    debug: Option<DebugStream>,
}

impl<W> PluginStdin<W> {
    fn canceled(&self) -> bool {
        is_set(self.cancel.as_ref())
    }
}

impl<W: Write> Write for PluginStdin<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut pipe = self.pipe.lock().unwrap_or_else(PoisonError::into_inner);
        // The check is immediately before the write.
        if self.canceled() {
            *pipe = None;
        }
        let Some(stdin) = pipe.as_mut() else {
            return Ok(buf.len());
        };
        let written = match stdin.write(buf) {
            Ok(written) => written,
            // The plugin stopped in the write, after the cancel.
            Err(_) if self.canceled() => {
                *pipe = None;
                return Ok(buf.len());
            }
            Err(error) => return Err(error),
        };
        drop(pipe);
        if let Some(debug) = &self.debug {
            debug.copy(&buf[..written])?;
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut pipe = self.pipe.lock().unwrap_or_else(PoisonError::into_inner);
        match pipe.as_mut() {
            Some(stdin) => stdin.flush(),
            None => Ok(()),
        }
    }
}

/// The stdout of one plugin. With a cancel token, each read ends at a
/// cancel, also if another process holds the pipe open.
///
/// A plugin can be a wrapper with no `exec`, or have a background job. Then
/// a second process holds the stdout, and the stdout does not end when the
/// plugin stops. Thus each read first waits in `poll` until the pipe has a
/// byte or its end, and reads the token each [`WATCH_INTERVAL`]. After a
/// cancel, each read gives the end of the stream, as the exit of the
/// plugin does. The client then fails with the same error as at the end of
/// the stream, the Go protocol error.
struct PluginStdout<R> {
    pipe: R,
    /// The cancel token of the run, or `None`.
    cancel: Option<Arc<AtomicBool>>,
}

impl<R: Read + AsFd> Read for PluginStdout<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if let Some(cancel) = &self.cancel
            && !readable_before_cancel(&self.pipe, cancel)?
        {
            return Ok(0);
        }
        self.pipe.read(buf)
    }
}

/// Waits until `pipe` has a byte or its end. Reads the token `cancel`
/// before each wait of at most [`WATCH_INTERVAL`]. Gives false if the token
/// is set.
///
/// # Errors
///
/// The error of `poll`. A signal in the wait is no error.
fn readable_before_cancel(pipe: &impl AsFd, cancel: &AtomicBool) -> io::Result<bool> {
    let interval = Timespec::try_from(WATCH_INTERVAL).map_err(io::Error::other)?;
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Ok(false);
        }
        let mut fds = [PollFd::new(pipe, PollFlags::IN)];
        match poll(&mut fds, Some(&interval)) {
            Ok(0) | Err(Errno::INTR) => {}
            Ok(_) => return Ok(true),
            Err(error) => return Err(error.into()),
        }
    }
}

/// The stdout of one plugin with the debug copy of `AGEDEBUG=plugin`. Each
/// read also goes to the copy, as Go `io.TeeReader` does.
struct DebugReader<R> {
    inner: R,
    debug: DebugStream,
}

impl<R: Read> Read for DebugReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(buf)?;
        self.debug.copy(&buf[..read])?;
        Ok(read)
    }
}

/// The watcher thread of one plugin. See the module.
#[derive(Debug)]
struct Watcher {
    /// The drop of the sender stops the thread.
    stop: mpsc::Sender<()>,
    thread: thread::JoinHandle<()>,
}

impl Watcher {
    /// Starts the watcher of a plugin with the cancel token `cancel`, the
    /// stdin pipe `stdin` and the teardown `teardown` of the plugin. `None`
    /// tells that the system cannot start the thread.
    fn start<W: Send + 'static>(
        cancel: Arc<AtomicBool>,
        stdin: Weak<Mutex<Option<W>>>,
        teardown: Arc<Teardown>,
    ) -> Option<Watcher> {
        let (stop, stopped) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("envelope-plugin-watch".to_owned())
            .spawn(move || watch(&cancel, &stopped, &stdin, &teardown))
            .ok()?;
        Some(Watcher { stop, thread })
    }

    /// Stops the thread and waits for it. After the return, the thread
    /// sends no signal.
    fn stop(self) {
        let Watcher { stop, thread } = self;
        drop(stop);
        let _ = thread.join();
    }
}

/// The body of the watcher of a plugin. It returns when the receiver
/// `stopped` disconnects, or after it stopped the plugin.
///
/// The thread sends a signal only before [`Watcher::stop`] returns, and
/// [`PluginChild::end`] waits for the child only after that return. Thus
/// the PID cannot go to another process before a signal of the thread.
fn watch<W>(
    cancel: &AtomicBool,
    stopped: &mpsc::Receiver<()>,
    stdin: &Weak<Mutex<Option<W>>>,
    teardown: &Teardown,
) {
    while !cancel.load(Ordering::SeqCst) {
        if stopped.recv_timeout(WATCH_INTERVAL) != Err(RecvTimeoutError::Timeout) {
            return;
        }
    }
    // The order of Go Close: the stdin first, then SIGINT. A write that
    // holds the lock waits on a full pipe, and the exit of the plugin ends
    // it. The next write after the cancel closes the pipe.
    if let Some(pipe) = stdin.upgrade() {
        match pipe.try_lock() {
            Ok(mut pipe) => *pipe = None,
            Err(TryLockError::Poisoned(poisoned)) => *poisoned.into_inner() = None,
            Err(TryLockError::WouldBlock) => {}
        }
    }
    let deadline = teardown.interrupt();
    let left = deadline.saturating_duration_since(Instant::now());
    if stopped.recv_timeout(left) == Err(RecvTimeoutError::Timeout) {
        teardown.kill();
    }
}

/// The one owner of the end of one plugin process: its SIGINT and the
/// deadline of its SIGKILL. The watcher and [`PluginChild::end`] share it.
///
/// The first call of [`Teardown::interrupt`] sends SIGINT and starts the
/// deadline. Each later call sends nothing and gives the same deadline.
/// Thus a plugin gets at most one SIGINT from the transport, and SIGKILL
/// comes [`KILL_AFTER`] after that SIGINT. Go ignores the error of the
/// signal, and so does the teardown.
struct Teardown {
    /// Sends a signal to the plugin.
    send: Box<dyn Fn(Signal) + Send + Sync>,
    /// The time of the SIGINT, or `None` before it.
    interrupted: Mutex<Option<Instant>>,
}

impl Teardown {
    /// The teardown of the plugin `pid`.
    fn of(pid: Pid) -> Teardown {
        Teardown::with_sender(Box::new(move |signal| {
            let _ = kill_process(pid, signal);
        }))
    }

    /// The teardown that sends each signal with `send`.
    fn with_sender(send: Box<dyn Fn(Signal) + Send + Sync>) -> Teardown {
        Teardown {
            send,
            interrupted: Mutex::new(None),
        }
    }

    /// Sends SIGINT if no SIGINT went to the plugin before. Gives the
    /// deadline of SIGKILL: [`KILL_AFTER`] after the first SIGINT.
    fn interrupt(&self) -> Instant {
        let mut interrupted = self
            .interrupted
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let at = *interrupted.get_or_insert_with(|| {
            (self.send)(Signal::INT);
            Instant::now()
        });
        at + KILL_AFTER
    }

    /// Sends SIGKILL.
    fn kill(&self) {
        (self.send)(Signal::KILL);
    }
}

impl fmt::Debug for Teardown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Teardown").finish_non_exhaustive()
    }
}

/// The child process of one plugin. It ends the plugin one time: on
/// [`Shutdown::shutdown`], or on drop.
#[derive(Debug)]
struct PluginChild {
    /// The child. `None` after the wait.
    child: Option<Child>,
    /// The watcher of the plugin, or `None`.
    watcher: Option<Watcher>,
    /// The SIGINT and the deadline of the plugin, shared with the watcher.
    teardown: Arc<Teardown>,
}

impl PluginChild {
    /// Sends SIGINT to the plugin if the watcher did not, and waits for it.
    /// If the plugin does not stop [`KILL_AFTER`] after the SIGINT, the
    /// function sends SIGKILL and waits again. The caller closed the stdin
    /// and the stdout of the plugin before.
    ///
    /// The PID cannot go to another process before the wait, because only
    /// this function waits for the child, and it stops the watcher first.
    /// The exit status is not an error.
    fn end(&mut self) -> io::Result<()> {
        if let Some(watcher) = self.watcher.take() {
            watcher.stop();
        }
        let Some(mut child) = self.child.take() else {
            return Ok(());
        };
        let deadline = self.teardown.interrupt();
        wait_until(&mut child, deadline)
    }
}

/// Waits for `child` until `deadline`. Then it sends SIGKILL, which the
/// child cannot catch, and waits again.
///
/// # Errors
///
/// The error of a wait or of the kill.
fn wait_until(child: &mut Child, deadline: Instant) -> io::Result<()> {
    let mut pause = Duration::from_millis(1);
    loop {
        if child.try_wait()?.is_some() {
            return Ok(());
        }
        let now = Instant::now();
        if now >= deadline {
            child.kill()?;
            return child.wait().map(drop);
        }
        thread::sleep(pause.min(deadline - now));
        pause = (pause + pause).min(WAIT_POLL_MAX);
    }
}

impl Shutdown for PluginChild {
    fn shutdown(mut self: Box<Self>) -> io::Result<()> {
        self.end()
    }
}

impl Drop for PluginChild {
    fn drop(&mut self) {
        let _ = self.end();
    }
}

#[cfg(test)]
mod tests {
    //! The tests of the process transport.
    //!
    //! A test child is a shell script that the test writes into a new
    //! directory. The script logs what it sees into the file `log` of its own
    //! directory. Only [`CHILD_WITH_A_JOB`] starts a process that lives after
    //! the child, and its test stops that process by its PID. Each test that
    //! starts a child also checks that the child is gone after the close.

    use std::fs;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Component, Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard, Once};
    use std::time::{Duration, Instant};

    use envelope_pipeline::plugin::{Connection, PluginClass, PluginError};
    use rustix::process::{Pid, getpgid, getpgrp, test_kill_process};

    use super::*;

    /// Writes of a test child and spawns of this file take this lock. Linux
    /// refuses to execute a file that another process has open for writing
    /// (ETXTBSY). A child of a spawn on another thread can hold the write fd of
    /// a script for a short time, so a write and a spawn never run at the same
    /// time.
    static SPAWN_LOCK: Mutex<()> = Mutex::new(());

    fn spawn_lock() -> MutexGuard<'static, ()> {
        SPAWN_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Gives the test process a SIGINT handler, as `main` does. A child then
    /// starts with the default action of SIGINT, also if the test runner
    /// ignores SIGINT. The handler restores the default action and raises the
    /// signal again, so a SIGINT still stops the test process.
    fn handle_sigint_as_main_does() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            signal_hook::flag::register_conditional_default(
                signal_hook::consts::SIGINT,
                Arc::new(AtomicBool::new(true)),
            )
            .expect("SIGINT accepts a handler");
        });
    }

    /// A new empty directory under the temporary directory. Drop removes it.
    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> TestDir {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "envelope-plugin-process-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create the test directory");
            TestDir(
                path.canonicalize()
                    .expect("canonicalize the test directory"),
            )
        }

        fn path(&self) -> &Path {
            &self.0
        }

        /// Writes the file `name` with `body` and `mode`.
        fn write(&self, name: &str, body: &str, mode: u32) -> PathBuf {
            let _lock = spawn_lock();
            let path = self.0.join(name);
            fs::write(&path, body).expect("write the file");
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("set the mode");
            path
        }

        /// Writes the plugin `age-plugin-<name>`, a test child, with mode 0755.
        fn install(&self, name: &str) -> PathBuf {
            self.write(&format!("age-plugin-{name}"), CHILD, 0o755)
        }

        /// The lines of the log of the test child.
        fn log(&self) -> Vec<String> {
            fs::read_to_string(self.0.join("log"))
                .expect("read the log of the test child")
                .lines()
                .map(str::to_owned)
                .collect()
        }

        /// The PID that the test child logged.
        fn child_pid(&self) -> Pid {
            self.logged_pid("pid=")
        }

        /// The PID that the test child logged after `prefix`.
        fn logged_pid(&self, prefix: &str) -> Pid {
            let line = self
                .log()
                .into_iter()
                .find_map(|line| line.strip_prefix(prefix).map(str::to_owned))
                .expect("the child logged the PID");
            Pid::from_raw(line.parse().expect("a PID")).expect("a PID that is not 0")
        }

        /// Waits at most 10 s for a line of the log that starts with
        /// `prefix`, and gives the first such line.
        fn wait_for_line(&self, prefix: &str) -> String {
            let start = Instant::now();
            loop {
                if let Some(line) = self.log().into_iter().find(|l| l.starts_with(prefix)) {
                    return line;
                }
                assert!(
                    start.elapsed() < Duration::from_secs(10),
                    "no {prefix:?} line in {:?}",
                    self.log()
                );
                thread::sleep(Duration::from_millis(5));
            }
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// The test child. It logs its PID, its arguments, its working directory,
    /// the path that started it and the file of its stderr. It writes
    /// `ready` and logs the first line of its stdin. Then it waits at most
    /// 5 s for SIGINT, and it does not read its stdin in that wait. On
    /// SIGINT, it logs the state of its two pipes:
    ///
    /// - The stdout is closed if a write to it fails.
    /// - The stdin is closed if the first read after SIGINT gives the end of
    ///   the file. Envelope closes the stdin before SIGINT, so that read
    ///   ends immediately. If the stdin is still open, the read waits, and
    ///   the log gets no `sigint` line before Envelope closes the stdin or
    ///   sends SIGKILL.
    ///
    /// A shell cannot tell if the close came some microseconds before or
    /// after SIGINT. `test_watcher_closes_the_stdin_before_sigint` records
    /// the signals of the watcher, and it checks that order.
    ///
    /// The script ignores SIGPIPE, so a write to a closed pipe fails with EPIPE
    /// and does not stop the script. The background `sleep` is the wait. The
    /// trap stops it. The `sleep` holds no handle of the stdout, so a read of
    /// the stdout to its end does not wait for it.
    const CHILD: &str = r#"#!/bin/sh
    dir="$(dirname "$0")"
    log="$dir/log"
    trap '' PIPE
    got_int=
    sleeper=
    trap 'got_int=1; if [ -n "$sleeper" ]; then kill "$sleeper" 2>/dev/null; fi' INT
    {
        echo "pid=$$"
        echo "args=$*"
        echo "cwd=$(pwd -P)"
        echo "argv0=$0"
        if [ /dev/fd/2 -ef /dev/null ]; then echo "stderr=null"; else echo "stderr=other"; fi
    } >>"$log"
    echo ready
    read -r line
    echo "stdin=$line" >>"$log"
    if [ -z "$got_int" ]; then
        sleep 5 </dev/null >/dev/null 2>&1 &
        sleeper=$!
        if [ -n "$got_int" ]; then kill "$sleeper" 2>/dev/null; fi
        wait "$sleeper"
    fi
    if [ -z "$got_int" ]; then
        echo "no sigint" >>"$log"
        exit 0
    fi
    if /bin/echo probe 2>/dev/null; then stdout=open; else stdout=closed; fi
    if read -r more; then stdin="open:$more"; else stdin=closed; fi
    echo "sigint stdin=$stdin stdout=$stdout" >>"$log"
    "#;

    /// A test child that is a wrapper with no `exec`: a background job of the
    /// wrapper holds the stdout of the wrapper for at most 10 s. The wrapper
    /// ignores SIGINT, so only SIGKILL stops it. It logs its PID and the PID
    /// of the job, and writes `ready`. Then it waits for the job.
    const CHILD_WITH_A_JOB: &str = r#"#!/bin/sh
    dir="$(dirname "$0")"
    trap '' INT
    sleep 10 &
    echo "pid=$$" >"$dir/log"
    echo "job=$!" >>"$dir/log"
    echo ready
    wait
    "#;

    /// A test child that logs a `sigint` line for each SIGINT and does not
    /// stop on it. It logs its PID and writes `ready`. Then it waits at most
    /// 30 s. Only SIGKILL stops it before that time.
    const CHILD_THAT_LOGS_EACH_SIGINT: &str = r#"#!/bin/sh
    log="$(dirname "$0")/log"
    trap 'echo sigint >>"$log"' INT
    echo "pid=$$" >"$log"
    echo ready
    i=0
    while [ "$i" -lt 600 ]; do sleep 0.05; i=$((i + 1)); done
    "#;

    /// A test child with no trap of SIGINT. SIGINT stops it, so its exit
    /// status is not 0. It logs its PID and writes `ready`. Then it waits at
    /// most 30 s.
    const CHILD_WITH_NO_TRAP: &str = r#"#!/bin/sh
    echo "pid=$$" >"$(dirname "$0")/log"
    echo ready
    exec sleep 30
    "#;

    /// A test child that ignores SIGINT. It logs its PID and writes
    /// `ready`. Then it waits at most 30 s, with its stdout open. Only
    /// SIGKILL stops it before that time.
    const CHILD_THAT_IGNORES_SIGINT: &str = r#"#!/bin/sh
    trap '' INT
    echo "pid=$$" >"$(dirname "$0")/log"
    echo ready
    exec sleep 30
    "#;

    /// Starts the plugin `name` with the search path `path`.
    fn spawn(path: &Path, name: &str, phase: Phase) -> Result<Connection, PluginError> {
        spawn_with(
            &ProcessTransport::with_search_path(path.as_os_str()),
            name,
            phase,
        )
    }

    /// Starts the plugin `name` with `transport`.
    fn spawn_with(
        transport: &ProcessTransport,
        name: &str,
        phase: Phase,
    ) -> Result<Connection, PluginError> {
        handle_sigint_as_main_does();
        let _lock = spawn_lock();
        transport.spawn(name, phase)
    }

    /// The transport of the plugins in `dir` with the cancel flag `cancel`.
    fn canceling(dir: &TestDir, cancel: &Arc<AtomicBool>) -> ProcessTransport {
        ProcessTransport::with_search_path(dir.path().as_os_str()).with_cancel(Arc::clone(cancel))
    }

    /// Reads the `ready` line of a test child, and no byte after it.
    fn read_ready(connection: &mut Connection) {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        let from_plugin = connection.streams().0;
        while line.last() != Some(&b'\n') {
            from_plugin.read_exact(&mut byte).expect("read the child");
            line.push(byte[0]);
        }
        assert_eq!(line, b"ready\n");
    }

    /// A writer into a shared buffer.
    #[derive(Clone, Default)]
    struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

    impl SharedBuffer {
        fn bytes(&self) -> Vec<u8> {
            self.0.lock().expect("the lock").clone()
        }
    }

    impl io::Write for SharedBuffer {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().expect("the lock").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Reads the `ready` line of the test child, and writes `hello` to it.
    fn talk(connection: &mut Connection) {
        let (from_plugin, to_plugin) = connection.streams();
        let mut line = String::new();
        BufReader::new(from_plugin)
            .read_line(&mut line)
            .expect("read the first line of the child");
        assert_eq!(line, "ready\n");
        to_plugin.write_all(b"hello\n").expect("write to the child");
    }

    /// Asserts that the process `pid` does not exist: the transport waited for
    /// it, so it is not a zombie.
    fn assert_gone(pid: Pid) {
        assert_eq!(
            test_kill_process(pid),
            Err(Errno::SRCH),
            "{pid:?} still exists"
        );
    }

    /// Makes the path of `dir` relative to the current directory. The path goes
    /// up to the root, then down to `dir`.
    fn relative_to_current_dir(dir: &Path) -> PathBuf {
        let current = std::env::current_dir()
            .expect("the current directory")
            .canonicalize()
            .expect("canonicalize the current directory");
        let mut relative = PathBuf::new();
        for _ in current
            .components()
            .filter(|c| matches!(c, Component::Normal(_)))
        {
            relative.push("..");
        }
        relative.push(dir.strip_prefix("/").expect("an absolute path"));
        assert!(relative.is_relative());
        relative
    }

    fn joined(paths: &[&Path]) -> OsString {
        std::env::join_paths(paths).expect("join the paths")
    }

    #[test]
    fn test_find_plugin_gives_the_absolute_path_of_the_first_hit() {
        let (empty, first, second) = (TestDir::new(), TestDir::new(), TestDir::new());
        let want = first.install("x");
        second.install("x");
        let path = joined(&[empty.path(), first.path(), second.path()]);
        assert_eq!(find_plugin("age-plugin-x", Some(&path)), Ok(want));
    }

    #[test]
    fn test_find_plugin_skips_a_directory_and_a_file_with_no_execute_bit() {
        let (dir, file, hit) = (TestDir::new(), TestDir::new(), TestDir::new());
        fs::create_dir(dir.path().join("age-plugin-x")).expect("create the directory");
        file.write("age-plugin-x", CHILD, 0o644);
        let want = hit.install("x");
        let path = joined(&[dir.path(), file.path(), hit.path()]);
        assert_eq!(find_plugin("age-plugin-x", Some(&path)), Ok(want));
    }

    #[test]
    fn test_spawn_skips_a_file_that_the_user_cannot_execute() {
        // Go asks the kernel with eaccess. The mode 0641 has an execute bit
        // for the others only, and the user is the owner. The kernel gives
        // root the execute right for each execute bit, so root has no such
        // file.
        if rustix::process::geteuid().is_root() {
            return;
        }
        let (refused, usable) = (TestDir::new(), TestDir::new());
        refused.write("age-plugin-x", CHILD, 0o641);
        let want = usable.install("x");
        let path = joined(&[refused.path(), usable.path()]);
        assert_eq!(find_plugin("age-plugin-x", Some(&path)), Ok(want));
        let mut connection = spawn(Path::new(&path), "x", Phase::Recipient)
            .unwrap_or_else(|error| panic!("the spawn took the first file: {}", error.line()));
        talk(&mut connection);
        let pid = usable.child_pid();
        connection.close().expect("close");
        assert_gone(pid);
        assert!(
            !refused.path().join("log").exists(),
            "the first file started"
        );
    }

    #[test]
    fn test_access_allows_exec_uses_the_mode_only_if_the_kernel_cannot_answer() {
        assert!(access_allows_exec(Ok(()), 0o644));
        assert!(!access_allows_exec(Err(Errno::ACCESS), 0o755));
        assert!(!access_allows_exec(Err(Errno::NOENT), 0o755));
        for errno in [Errno::NOSYS, Errno::PERM] {
            assert!(access_allows_exec(Err(errno), 0o001), "{errno:?}");
            assert!(access_allows_exec(Err(errno), 0o100), "{errno:?}");
            assert!(!access_allows_exec(Err(errno), 0o666), "{errno:?}");
        }
    }

    #[test]
    fn test_find_plugin_refuses_a_hit_in_a_relative_entry() {
        let (relative, absolute) = (TestDir::new(), TestDir::new());
        relative.install("x");
        absolute.install("x");
        let entry = relative_to_current_dir(relative.path());
        assert!(entry.join("age-plugin-x").is_file(), "{entry:?}");
        let path = joined(&[&entry, absolute.path()]);
        assert_eq!(
            find_plugin("age-plugin-x", Some(&path)),
            Err(LookupError::Relative)
        );
    }

    #[test]
    fn test_find_plugin_skips_a_relative_entry_with_no_hit() {
        let (relative, absolute) = (TestDir::new(), TestDir::new());
        let want = absolute.install("x");
        let path = joined(&[&relative_to_current_dir(relative.path()), absolute.path()]);
        assert_eq!(find_plugin("age-plugin-x", Some(&path)), Ok(want));
    }

    #[test]
    fn test_find_plugin_with_no_hit_gives_not_found() {
        let dir = TestDir::new();
        dir.install("y");
        let path = joined(&[dir.path()]);
        assert_eq!(
            find_plugin("age-plugin-x", Some(&path)),
            Err(LookupError::NotFound)
        );
        assert_eq!(
            find_plugin("age-plugin-x", Some(OsStr::new(""))),
            Err(LookupError::NotFound)
        );
        assert_eq!(
            find_plugin("age-plugin-x", None),
            Err(LookupError::NotFound)
        );
    }

    #[test]
    fn test_search_entries_give_the_current_directory_for_an_empty_entry() {
        // Go: the path element "" means ".", as in a Unix shell. A PATH that is
        // empty has no element.
        let entries = |path: &str| search_entries(OsStr::new(path)).collect::<Vec<_>>();
        assert_eq!(entries(""), Vec::<PathBuf>::new());
        assert_eq!(entries(":/a"), [PathBuf::from("."), PathBuf::from("/a")]);
        assert_eq!(entries("/a::/b"), ["/a", ".", "/b"].map(PathBuf::from));
        assert_eq!(entries("/a:"), [PathBuf::from("/a"), PathBuf::from(".")]);
    }

    #[test]
    fn test_spawn_of_a_missing_plugin_gives_not_found() {
        let dir = TestDir::new();
        let error = spawn(dir.path(), "x", Phase::Recipient).expect_err("no plugin");
        assert_eq!(error.class(), PluginClass::NotFound);
        assert_eq!(error.name(), "x");
        assert_eq!(
            error.line(),
            "x plugin: couldn't start plugin: \"x\" plugin not found: exec: \"age-plugin-x\": \
             executable file not found in $PATH"
        );
    }

    #[test]
    fn test_spawn_of_a_plugin_in_a_relative_entry_gives_a_protocol_error() {
        let dir = TestDir::new();
        dir.install("x");
        let entry = relative_to_current_dir(dir.path());
        let error = spawn(&entry, "x", Phase::Recipient).expect_err("a relative hit");
        assert_eq!(error.class(), PluginClass::Protocol);
        assert_eq!(
            error.line(),
            "x plugin: couldn't start plugin: exec: \"age-plugin-x\": \
             cannot run executable found relative to current directory"
        );
        assert!(!dir.path().join("log").exists(), "the plugin started");
    }

    #[test]
    fn test_spawn_refuses_an_invalid_plugin_name() {
        let dir = TestDir::new();
        let error = spawn(dir.path(), "../x", Phase::Recipient).expect_err("a bad name");
        assert_eq!(error.class(), PluginClass::Protocol);
        assert_eq!(
            error.line(),
            "../x plugin: couldn't start plugin: invalid plugin name"
        );
    }

    #[test]
    fn test_start_failure_after_the_lookup_gives_protocol() {
        // The file can go away between the lookup and the start.
        let dir = TestDir::new();
        let path = dir.path().join("age-plugin-x");
        let error = {
            let _lock = spawn_lock();
            start_plugin(
                "x",
                &path,
                Phase::Recipient,
                dir.path(),
                &Controls::default(),
            )
            .expect_err("no file")
        };
        assert_eq!(error.class(), PluginClass::Protocol);
        assert_eq!(error.name(), "x");
        let line = error.line();
        assert!(
            line.starts_with("x plugin: couldn't start plugin: No such file or directory"),
            "{line}"
        );
        let want = format!(", in the working directory {}", dir.path().display());
        assert!(line.ends_with(&want), "{line}");
    }

    #[test]
    fn test_start_failure_names_a_missing_working_directory() {
        let dir = TestDir::new();
        let path = dir.install("x");
        let missing = dir.path().join("missing");
        let error = {
            let _lock = spawn_lock();
            start_plugin("x", &path, Phase::Recipient, &missing, &Controls::default())
                .expect_err("no directory")
        };
        assert_eq!(error.class(), PluginClass::Protocol);
        let want = format!(", in the working directory {}", missing.display());
        assert!(error.line().ends_with(&want), "{}", error.line());
        assert!(!dir.path().join("log").exists(), "the plugin started");
    }

    #[test]
    fn test_plugin_dir_is_tmp_if_the_temp_dir_is_empty() {
        // Go os.TempDir gives /tmp if TMPDIR is empty. Rust gives "".
        assert_eq!(plugin_dir(PathBuf::new()), Path::new("/tmp"));
        assert_eq!(plugin_dir(PathBuf::from("/var/x")), Path::new("/var/x"));
    }

    #[test]
    fn test_start_in_the_plugin_dir_of_an_empty_temp_dir_runs_in_tmp() {
        handle_sigint_as_main_does();
        let dir = TestDir::new();
        let path = dir.install("x");
        let mut connection = {
            let _lock = spawn_lock();
            start_plugin(
                "x",
                &path,
                Phase::Recipient,
                &plugin_dir(PathBuf::new()),
                &Controls::default(),
            )
            .expect("start")
        };
        talk(&mut connection);
        let pid = dir.child_pid();
        connection.close().expect("close");
        assert_gone(pid);
        assert!(dir.log().contains(&tmp_cwd()), "{:?}", dir.log());
    }

    /// The log line of a test child that runs in `/tmp`.
    fn tmp_cwd() -> String {
        let tmp = Path::new("/tmp").canonicalize().expect("canonicalize /tmp");
        format!("cwd={}", tmp.display())
    }

    /// Starts the test child for `phase`, talks to it and closes it. Gives the
    /// log of the child after the check that the child is gone.
    fn run_child(phase: Phase) -> Vec<String> {
        let dir = TestDir::new();
        dir.install("x");
        let mut connection = spawn(dir.path(), "x", phase).expect("spawn");
        talk(&mut connection);
        let pid = dir.child_pid();
        connection.close().expect("close");
        assert_gone(pid);
        dir.log()
    }

    #[test]
    fn test_spawn_gives_the_phase_argument() {
        for (phase, want) in [
            (Phase::Recipient, "args=--age-plugin=recipient-v1"),
            (Phase::Identity, "args=--age-plugin=identity-v1"),
        ] {
            let log = run_child(phase);
            assert!(log.iter().any(|l| l == want), "{log:?}");
        }
    }

    #[test]
    fn test_spawn_runs_the_plugin_in_the_temp_dir() {
        let log = run_child(Phase::Recipient);
        let temp = std::env::temp_dir()
            .canonicalize()
            .expect("canonicalize the temp dir");
        let want = format!("cwd={}", temp.display());
        assert!(log.contains(&want), "{log:?}");
    }

    #[test]
    fn test_spawn_does_not_give_the_plugin_the_stderr_of_envelope() {
        let log = run_child(Phase::Recipient);
        assert!(log.iter().any(|l| l == "stderr=null"), "{log:?}");
    }

    #[test]
    fn test_spawn_keeps_the_plugin_in_the_process_group_of_envelope() {
        let dir = TestDir::new();
        dir.install("x");
        let mut connection = spawn(dir.path(), "x", Phase::Identity).expect("spawn");
        talk(&mut connection);
        let pid = dir.child_pid();
        assert_eq!(getpgid(Some(pid)), Ok(getpgrp()));
        connection.close().expect("close");
        assert_gone(pid);
    }

    #[test]
    fn test_streams_are_the_stdout_and_the_stdin_of_the_plugin() {
        let log = run_child(Phase::Recipient);
        assert!(log.iter().any(|l| l == "stdin=hello"), "{log:?}");
    }

    #[test]
    fn test_close_closes_the_streams_then_sends_sigint_then_waits() {
        let dir = TestDir::new();
        dir.install("x");
        let mut connection = spawn(dir.path(), "x", Phase::Recipient).expect("spawn");
        talk(&mut connection);
        let pid = dir.child_pid();
        connection.close().expect("close");
        // When SIGINT arrived, the stdin and the stdout of the child were
        // closed. With an open stdin, the child waits in its read, the close
        // sends SIGKILL after KILL_AFTER, and the log has no sigint line.
        let log = dir.log();
        assert_eq!(
            log.last().map(String::as_str),
            Some("sigint stdin=closed stdout=closed"),
            "{log:?}"
        );
        assert_gone(pid);
    }

    #[test]
    fn test_drop_ends_the_plugin_as_close_does() {
        let dir = TestDir::new();
        dir.install("x");
        let mut connection = spawn(dir.path(), "x", Phase::Recipient).expect("spawn");
        talk(&mut connection);
        let pid = dir.child_pid();
        drop(connection);
        let log = dir.log();
        assert_eq!(
            log.last().map(String::as_str),
            Some("sigint stdin=closed stdout=closed"),
            "{log:?}"
        );
        assert_gone(pid);
    }

    #[test]
    fn test_close_of_a_plugin_that_exited_waits_for_it() {
        let dir = TestDir::new();
        dir.write(
            "age-plugin-x",
            "#!/bin/sh\necho \"pid=$$\" >\"$(dirname \"$0\")/log\"\n",
            0o755,
        );
        let mut connection = spawn(dir.path(), "x", Phase::Recipient).expect("spawn");
        let mut rest = Vec::new();
        connection
            .streams()
            .0
            .read_to_end(&mut rest)
            .expect("read to the end");
        assert!(rest.is_empty());
        let pid = dir.child_pid();
        connection.close().expect("close");
        assert_gone(pid);
    }

    #[test]
    fn test_close_of_a_plugin_that_sigint_stops_is_not_an_error() {
        let dir = TestDir::new();
        dir.write("age-plugin-x", CHILD_WITH_NO_TRAP, 0o755);
        let mut connection = spawn(dir.path(), "x", Phase::Recipient).expect("spawn");
        talk(&mut connection);
        let pid = dir.child_pid();
        let started = std::time::Instant::now();
        let result = connection.close();
        assert!(result.is_ok(), "the close gave {result:?}");
        // SIGINT stopped the child: it did not wait its 30 s.
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "{:?}",
            started.elapsed()
        );
        assert_gone(pid);
    }

    // A plugin that ignores SIGINT stops with SIGKILL after KILL_AFTER, so a
    // close does not wait for it with no limit. The close waits the full
    // limit first.
    #[test]
    fn test_close_kills_a_plugin_that_ignores_sigint_after_the_limit() {
        let dir = TestDir::new();
        dir.write("age-plugin-x", CHILD_THAT_IGNORES_SIGINT, 0o755);
        let mut connection = spawn(dir.path(), "x", Phase::Recipient).expect("spawn");
        read_ready(&mut connection);
        let pid = dir.child_pid();
        let started = Instant::now();
        connection.close().expect("close");
        let waited = started.elapsed();
        assert!(waited >= KILL_AFTER, "{waited:?}");
        assert!(waited < KILL_AFTER + Duration::from_secs(5), "{waited:?}");
        assert_gone(pid);
    }

    // A set token starts no plugin: the check is immediately before the
    // start.
    #[test]
    fn test_spawn_with_a_set_token_starts_no_plugin() {
        let dir = TestDir::new();
        dir.install("x");
        let cancel = Arc::new(AtomicBool::new(true));
        let error =
            spawn_with(&canceling(&dir, &cancel), "x", Phase::Identity).expect_err("a set token");
        assert_eq!(error.class(), PluginClass::Protocol);
        assert_eq!(
            error.line(),
            "x plugin: couldn't start plugin: context canceled"
        );
        assert!(!dir.path().join("log").exists(), "the plugin started");
    }

    /// Reads the stdout of `connection` to its end. Gives the bytes and the
    /// time of the read.
    fn read_rest(connection: &mut Connection) -> (Vec<u8>, Duration) {
        let started = Instant::now();
        let mut rest = Vec::new();
        connection
            .streams()
            .0
            .read_to_end(&mut rest)
            .expect("read to the end");
        (rest, started.elapsed())
    }

    // A cancel while the client reads a plugin that does not answer, as at
    // a touch: the watcher closes the stdin of the plugin, then sends
    // SIGINT, while the client still holds the stdout. The child waits 5 s
    // for SIGINT, so with no watcher the log has `no sigint`. After the
    // cancel, the read of the client gives the end of the stream at once:
    // the line that the child writes on SIGINT stays unread.
    #[test]
    fn test_cancel_closes_the_stdin_then_sends_sigint_to_a_blocked_plugin() {
        let dir = TestDir::new();
        dir.install("x");
        let cancel = Arc::new(AtomicBool::new(false));
        let mut connection =
            spawn_with(&canceling(&dir, &cancel), "x", Phase::Identity).expect("spawn");
        talk(&mut connection);
        let pid = dir.child_pid();
        cancel.store(true, Ordering::SeqCst);
        let line = dir.wait_for_line("sigint ");
        assert_eq!(line, "sigint stdin=closed stdout=open");
        let (rest, _) = read_rest(&mut connection);
        assert!(rest.is_empty(), "{rest:?}");
        connection.close().expect("close");
        assert_gone(pid);
    }

    // A cancel while the client reads a plugin that ignores SIGINT: the
    // read ends at the cancel, and the close sends SIGKILL KILL_AFTER after
    // the SIGINT of the watcher.
    #[test]
    fn test_cancel_kills_a_blocked_plugin_that_ignores_sigint() {
        let dir = TestDir::new();
        dir.write("age-plugin-x", CHILD_THAT_IGNORES_SIGINT, 0o755);
        let cancel = Arc::new(AtomicBool::new(false));
        let mut connection =
            spawn_with(&canceling(&dir, &cancel), "x", Phase::Identity).expect("spawn");
        read_ready(&mut connection);
        let pid = dir.child_pid();
        let started = Instant::now();
        cancel.store(true, Ordering::SeqCst);
        let (rest, read) = read_rest(&mut connection);
        assert!(rest.is_empty(), "{rest:?}");
        assert!(read < Duration::from_secs(1), "{read:?}");
        connection.close().expect("close");
        let waited = started.elapsed();
        assert!(waited >= KILL_AFTER, "{waited:?}");
        assert!(waited < KILL_AFTER + Duration::from_secs(5), "{waited:?}");
        assert_gone(pid);
    }

    // A wrapper with no exec: a job of the wrapper holds the stdout for 10
    // s, so the end of the stream comes only after 10 s. The read ends at
    // the cancel, not at the end of the stream. The wrapper ignores SIGINT,
    // so the close sends SIGKILL KILL_AFTER after the SIGINT, and returns.
    #[test]
    fn test_cancel_ends_the_read_while_a_job_of_the_plugin_holds_the_stdout() {
        let dir = TestDir::new();
        dir.write("age-plugin-x", CHILD_WITH_A_JOB, 0o755);
        let cancel = Arc::new(AtomicBool::new(false));
        let mut connection =
            spawn_with(&canceling(&dir, &cancel), "x", Phase::Identity).expect("spawn");
        read_ready(&mut connection);
        let pid = dir.child_pid();
        let job = dir.logged_pid("job=");
        let started = Instant::now();
        cancel.store(true, Ordering::SeqCst);
        let (rest, read) = read_rest(&mut connection);
        let closed = connection.close();
        let waited = started.elapsed();
        // The job is a child of the wrapper, not of the test. The test
        // stops it before an assertion can fail.
        let _ = rustix::process::kill_process(job, Signal::KILL);
        closed.expect("close");
        assert!(rest.is_empty(), "{rest:?}");
        assert!(read < Duration::from_secs(1), "{read:?}");
        assert!(waited >= KILL_AFTER, "{waited:?}");
        assert!(waited < KILL_AFTER + Duration::from_secs(3), "{waited:?}");
        assert_gone(pid);
    }

    // After the SIGINT of the watcher, the close sends no second SIGINT,
    // and it keeps the deadline of that SIGINT: it sends SIGKILL
    // KILL_AFTER after it, not KILL_AFTER after the close. The test closes
    // 1.5 s after the SIGINT. A second deadline would end the close 3.5 s
    // after the SIGINT.
    #[test]
    fn test_cancel_then_close_sends_one_sigint_and_kills_at_its_deadline() {
        let dir = TestDir::new();
        dir.write("age-plugin-x", CHILD_THAT_LOGS_EACH_SIGINT, 0o755);
        let cancel = Arc::new(AtomicBool::new(false));
        let mut connection =
            spawn_with(&canceling(&dir, &cancel), "x", Phase::Identity).expect("spawn");
        read_ready(&mut connection);
        let pid = dir.child_pid();
        let canceled = Instant::now();
        cancel.store(true, Ordering::SeqCst);
        dir.wait_for_line("sigint");
        let seen = Instant::now();
        thread::sleep(Duration::from_millis(1500));
        let (rest, _) = read_rest(&mut connection);
        assert!(rest.is_empty(), "{rest:?}");
        connection.close().expect("close");
        let after_sigint = seen.elapsed();
        let after_cancel = canceled.elapsed();
        assert_gone(pid);
        let sigints = dir.log().iter().filter(|l| *l == "sigint").count();
        assert_eq!(sigints, 1, "{:?}", dir.log());
        assert!(after_cancel >= KILL_AFTER, "{after_cancel:?}");
        assert!(
            after_sigint < KILL_AFTER + Duration::from_millis(900),
            "{after_sigint:?}"
        );
    }

    /// A [`Teardown`] that records each signal, and if the pipe `stdin` was
    /// closed at the signal.
    fn recording(stdin: &Arc<Mutex<Option<SharedBuffer>>>) -> (Teardown, SignalLog) {
        let log = SignalLog::default();
        let teardown = {
            let (stdin, log) = (Arc::clone(stdin), log.clone());
            Teardown::with_sender(Box::new(move |signal| {
                let closed = stdin.lock().expect("the lock").is_none();
                log.0.lock().expect("the lock").push((signal, closed));
            }))
        };
        (teardown, log)
    }

    /// The signals of a [`recording`] teardown, each with the state of the
    /// stdin: true for a closed stdin.
    #[derive(Clone, Default)]
    struct SignalLog(Arc<Mutex<Vec<(Signal, bool)>>>);

    impl SignalLog {
        fn signals(&self) -> Vec<(Signal, bool)> {
            self.0.lock().expect("the lock").clone()
        }
    }

    // The order of Go Close: the watcher closes the stdin before it sends
    // SIGINT. The stop of the watcher ends its wait before the deadline, so
    // it sends no SIGKILL.
    #[test]
    fn test_watcher_closes_the_stdin_before_sigint() {
        let stdin = Arc::new(Mutex::new(Some(SharedBuffer::default())));
        let (teardown, log) = recording(&stdin);
        let cancel = AtomicBool::new(true);
        let (stop, stopped) = mpsc::channel::<()>();
        drop(stop);
        watch(&cancel, &stopped, &Arc::downgrade(&stdin), &teardown);
        assert_eq!(log.signals(), [(Signal::INT, true)]);
    }

    // A watcher that nobody stops sends SIGKILL at the deadline of its
    // SIGINT.
    #[test]
    fn test_watcher_sends_sigkill_at_the_deadline_of_its_sigint() {
        let stdin = Arc::new(Mutex::new(Some(SharedBuffer::default())));
        let (teardown, log) = recording(&stdin);
        let cancel = AtomicBool::new(true);
        let (_stop, stopped) = mpsc::channel::<()>();
        let started = Instant::now();
        watch(&cancel, &stopped, &Arc::downgrade(&stdin), &teardown);
        let waited = started.elapsed();
        assert_eq!(log.signals(), [(Signal::INT, true), (Signal::KILL, true)]);
        assert!(waited >= KILL_AFTER, "{waited:?}");
    }

    // Only the first interrupt sends SIGINT. Each later interrupt gives the
    // deadline of the first one.
    #[test]
    fn test_teardown_sends_sigint_one_time_and_keeps_its_deadline() {
        let stdin = Arc::new(Mutex::new(None));
        let (teardown, log) = recording(&stdin);
        let first = teardown.interrupt();
        thread::sleep(Duration::from_millis(20));
        let second = teardown.interrupt();
        assert_eq!(first, second);
        assert_eq!(log.signals(), [(Signal::INT, true)]);
    }

    // With a token, a read waits until the pipe has a byte or the token is
    // set. A byte before the cancel is read. After the cancel, the read
    // gives the end of the stream, also while the writer holds the pipe
    // open.
    #[test]
    fn test_stdout_read_ends_at_a_cancel_while_the_pipe_stays_open() {
        let (pipe, mut writer) = io::pipe().expect("a pipe");
        let cancel = Arc::new(AtomicBool::new(false));
        let mut stdout = PluginStdout {
            pipe,
            cancel: Some(Arc::clone(&cancel)),
        };
        writer.write_all(b"ok\n").expect("write the pipe");
        let mut buf = [0u8; 8];
        assert_eq!(stdout.read(&mut buf).expect("a read"), 3);
        assert_eq!(&buf[..3], b"ok\n");
        let (done, result) = mpsc::channel();
        let reader = thread::spawn(move || {
            let mut buf = [0u8; 8];
            let _ = done.send(stdout.read(&mut buf).map_err(|error| error.kind()));
        });
        thread::sleep(Duration::from_millis(100));
        cancel.store(true, Ordering::SeqCst);
        let read = result.recv_timeout(Duration::from_secs(5));
        assert_eq!(read, Ok(Ok(0)));
        drop(writer);
        reader.join().expect("the reader");
    }

    // With no token, a read is the read of the pipe.
    #[test]
    fn test_stdout_read_with_no_token_reads_the_pipe() {
        let (pipe, mut writer) = io::pipe().expect("a pipe");
        let mut stdout = PluginStdout { pipe, cancel: None };
        writer.write_all(b"ok\n").expect("write the pipe");
        drop(writer);
        let mut rest = Vec::new();
        stdout.read_to_end(&mut rest).expect("read to the end");
        assert_eq!(rest, b"ok\n");
    }

    // Before a cancel, the stdin gives each byte to the pipe and to the
    // debug copy. After a cancel, it closes the pipe, and it drops each
    // byte. A failed write after a cancel is also no error.
    #[test]
    fn test_stdin_after_a_cancel_sends_nothing_and_closes_the_pipe() {
        let cancel = Arc::new(AtomicBool::new(false));
        let (pipe, copy) = (SharedBuffer::default(), SharedBuffer::default());
        let slot = Arc::new(Mutex::new(Some(pipe.clone())));
        let mut stdin = PluginStdin {
            pipe: Arc::clone(&slot),
            cancel: Some(Arc::clone(&cancel)),
            debug: Some(DebugStream::new(Box::new(copy.clone()))),
        };
        assert_eq!(stdin.write(b"ok\n").expect("a write"), 3);
        cancel.store(true, Ordering::SeqCst);
        assert_eq!(stdin.write(b"fail\n").expect("a dropped write"), 5);
        stdin.flush().expect("a flush");
        assert_eq!(pipe.bytes(), b"ok\n");
        assert_eq!(copy.bytes(), b"ok\n");
        assert!(slot.lock().expect("the lock").is_none(), "the pipe is open");
    }

    /// A pipe that sets the cancel flag `cancel` in each write, if it has
    /// one, and then fails with EPIPE: a plugin that stops in the write.
    struct BrokenPipe(Option<Arc<AtomicBool>>);

    impl io::Write for BrokenPipe {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            if let Some(cancel) = &self.0 {
                cancel.store(true, Ordering::SeqCst);
            }
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn test_stdin_error_is_the_error_only_with_no_cancel() {
        let cancel = Arc::new(AtomicBool::new(false));
        let slot = Arc::new(Mutex::new(Some(BrokenPipe(Some(Arc::clone(&cancel))))));
        let mut stdin = PluginStdin {
            pipe: Arc::clone(&slot),
            cancel: Some(cancel),
            debug: None,
        };
        assert_eq!(stdin.write(b"fail\n").expect("a dropped write"), 5);
        assert!(slot.lock().expect("the lock").is_none(), "the pipe is open");
        let mut stdin = PluginStdin {
            pipe: Arc::new(Mutex::new(Some(BrokenPipe(None)))),
            cancel: Some(Arc::new(AtomicBool::new(false))),
            debug: None,
        };
        let error = stdin.write(b"ok\n").expect_err("a broken pipe");
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }

    // AGEDEBUG=plugin: the plugin gets the stderr of Envelope, and the
    // debug copy gets each byte that the client reads and writes, in
    // order.
    #[test]
    fn test_debug_copies_the_two_streams_and_gives_the_stderr() {
        let dir = TestDir::new();
        dir.install("x");
        let copy = SharedBuffer::default();
        let transport = ProcessTransport::with_search_path(dir.path().as_os_str())
            .with_debug(DebugStream::new(Box::new(copy.clone())));
        let mut connection = spawn_with(&transport, "x", Phase::Recipient).expect("spawn");
        talk(&mut connection);
        let pid = dir.child_pid();
        connection.close().expect("close");
        assert_gone(pid);
        assert_eq!(copy.bytes(), b"ready\nhello\n");
        let log = dir.log();
        assert!(log.iter().any(|l| l == "stderr=other"), "{log:?}");
    }

    // with_env gives the child more variables, and keeps the environment of
    // the process for each other variable.
    #[test]
    fn test_with_env_gives_the_child_the_variables() {
        let dir = TestDir::new();
        dir.write(
            "age-plugin-x",
            "#!/bin/sh\necho \"probe=$ENVELOPE_TEST_PROBE home=${HOME:+set}\" \
             >\"$(dirname \"$0\")/log\"\n",
            0o755,
        );
        let transport = ProcessTransport::with_search_path(dir.path().as_os_str())
            .with_env(vec![("ENVELOPE_TEST_PROBE".into(), "on".into())]);
        let mut connection = spawn_with(&transport, "x", Phase::Recipient).expect("spawn");
        let mut rest = Vec::new();
        connection
            .streams()
            .0
            .read_to_end(&mut rest)
            .expect("read to the end");
        connection.close().expect("close");
        let home = if std::env::var_os("HOME").is_some_and(|home| !home.is_empty()) {
            "set"
        } else {
            ""
        };
        assert_eq!(dir.log(), [format!("probe=on home={home}")]);
    }

    // Only the exact value `plugin` turns on the debug copy, as Go
    // `os.Getenv("AGEDEBUG") == "plugin"`.
    #[test]
    fn test_debug_requested_only_for_plugin() {
        assert!(debug_requested(Some(OsStr::new("plugin"))));
        for value in ["", "1", "Plugin", "plugin ", " plugin", "plugin,x"] {
            assert!(!debug_requested(Some(OsStr::new(value))), "{value:?}");
        }
        assert!(!debug_requested(None));
    }

    /// The variable that tells
    /// [`in_child_new_starts_the_plugin_on_the_path_of_the_process`] that it
    /// runs in the child process of
    /// [`test_new_finds_the_plugin_on_the_path_of_the_process`].
    const IN_CHILD: &str = "ENVELOPE_PLUGIN_PROCESS_TEST_CHILD";

    /// The half of [`test_new_finds_the_plugin_on_the_path_of_the_process`]
    /// in the child process. Outside of that child, it does nothing.
    #[test]
    fn in_child_new_starts_the_plugin_on_the_path_of_the_process() {
        if std::env::var_os(IN_CHILD).is_none() {
            return;
        }
        handle_sigint_as_main_does();
        let mut connection = ProcessTransport::new()
            .spawn("x", Phase::Recipient)
            .expect("spawn");
        talk(&mut connection);
        connection.close().expect("close");
    }

    /// A test cannot change the environment of the test process, because
    /// other threads read it. Thus the test runs the test binary again, with
    /// its own `PATH` and with `TMPDIR` empty.
    #[test]
    #[expect(
        clippy::disallowed_types,
        reason = "the test runs the test binary with its own environment"
    )]
    fn test_new_finds_the_plugin_on_the_path_of_the_process() {
        let dir = TestDir::new();
        dir.install("x");
        let process_path = std::env::var_os("PATH").unwrap_or_default();
        let mut entries = vec![dir.path().to_owned()];
        entries.extend(std::env::split_paths(&process_path));
        let path = std::env::join_paths(entries).expect("join the paths");
        let test_binary = std::env::current_exe().expect("the test binary");
        let child = {
            let _lock = spawn_lock();
            std::process::Command::new(test_binary)
                .args([
                    "--exact",
                    "plugin_process::tests::in_child_new_starts_the_plugin_on_the_path_of_the_process",
                    "--test-threads=1",
                ])
                .env("PATH", path)
                .env("TMPDIR", "")
                .env(IN_CHILD, "1")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("start the test binary")
        };
        let output = child.wait_with_output().expect("wait for the test binary");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(stdout.contains("1 passed"), "{stdout}");
        let log = dir.log();
        assert!(log.iter().any(|l| l == "stdin=hello"), "{log:?}");
        assert!(log.contains(&tmp_cwd()), "{log:?}");
        assert_gone(dir.child_pid());
    }

    #[test]
    fn test_session_has_the_process_transport() {
        let flag = Arc::new(AtomicBool::new(true));
        let text = format!("{:?}", session(&crate::terminal::Signals::new(flag)));
        assert!(text.contains("cancel: Cancel { flag: true }"), "{text}");
        assert!(
            text.ends_with("transport: true, terminal: true } }"),
            "{text}"
        );
    }

    // resolve gives the path that spawn starts, with the same lookup, and
    // starts nothing. A missing plugin, a hit in a relative entry and an
    // invalid name give no path.
    #[test]
    fn test_resolve_gives_the_path_that_spawn_starts() {
        let dir = TestDir::new();
        let want = dir.install("x");
        let transport = ProcessTransport::with_search_path(dir.path().as_os_str());
        assert_eq!(transport.resolve("x"), Some(want));
        assert!(!dir.path().join("log").exists(), "the plugin started");
        assert_eq!(transport.resolve("y"), None);
        assert_eq!(transport.resolve("../x"), None);
        let entry = relative_to_current_dir(dir.path());
        let relative = ProcessTransport::with_search_path(entry.as_os_str());
        assert_eq!(relative.resolve("x"), None);
    }

    // Go exec.LookPath joins each entry and the name with filepath.Join,
    // which cleans the path, and checks that path. An entry with `.`, `//`,
    // `..` or a slash at the end gives the clean path from resolve, and spawn
    // starts that path. `..` is lexical, as in Go: after a symbolic link, the
    // kernel goes to the parent of the target, but Go does not, and an entry
    // with a directory that does not exist can still give a hit.
    #[test]
    fn test_resolve_and_spawn_give_the_clean_path_of_a_non_canonical_entry() {
        let (dir, other) = (TestDir::new(), TestDir::new());
        let want = dir.install("x");
        fs::create_dir(dir.path().join("sub")).expect("create the directory");
        fs::create_dir(other.path().join("inner")).expect("create the directory");
        std::os::unix::fs::symlink(other.path().join("inner"), dir.path().join("link"))
            .expect("create the link");
        let base = dir.path().as_os_str().to_owned();
        for suffix in [
            "/.",
            "//",
            "/sub/..",
            "/",
            "/missing/..",
            "/link/..",
            "//./sub//../",
        ] {
            let mut entry = base.clone();
            entry.push(suffix);
            let transport = ProcessTransport::with_search_path(&entry);
            // Path compares components, so the test compares the bytes.
            assert_eq!(
                transport.resolve("x").map(PathBuf::into_os_string),
                Some(want.clone().into_os_string()),
                "{entry:?}"
            );
            let _ = fs::remove_file(dir.path().join("log"));
            let mut connection = spawn(Path::new(&entry), "x", Phase::Recipient)
                .unwrap_or_else(|error| panic!("{entry:?}: {}", error.line()));
            talk(&mut connection);
            let pid = dir.child_pid();
            connection.close().expect("close");
            assert_gone(pid);
            let started = format!("argv0={}", want.display());
            assert!(dir.log().contains(&started), "{entry:?}: {:?}", dir.log());
        }
    }

    // The clean path of a relative entry is still relative, so the hit is
    // refused, as Go exec.ErrDot.
    #[test]
    fn test_find_plugin_refuses_a_hit_in_a_relative_entry_after_the_clean() {
        let dir = TestDir::new();
        dir.install("x");
        let mut entry = relative_to_current_dir(dir.path()).into_os_string();
        entry.push("/./");
        assert_eq!(
            find_plugin("age-plugin-x", Some(&entry)),
            Err(LookupError::Relative)
        );
    }
}
