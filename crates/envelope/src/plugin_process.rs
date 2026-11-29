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
//!   pipes. Its stderr goes to `/dev/null`.
//! - **Process group.** The plugin stays in the process group of Envelope.
//!   Thus a Ctrl-C in the terminal also goes to the plugin.
//! - **Close.** [`Connection::close`] closes the stdin of the plugin and then
//!   its stdout. Then the transport sends SIGINT to the plugin and waits for
//!   it. A drop of the connection does the same steps.
//!
//! This module is the only module of the workspace that starts a process
//! (AD-13). `clippy.toml` and rule R5 of `scripts/check-rust-discipline.sh`
//! name it as the one exception.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::Arc;

use envelope_pipeline::plugin::{
    Connection, Phase, PluginClass, PluginError, Shutdown, Transport, valid_plugin_name,
};
use envelope_pipeline::{Cancel, Session};
use rustix::fs::{Access, AtFlags, CWD, accessat};
use rustix::io::Errno;
use rustix::process::{Pid, Signal, kill_process};

/// Starts each plugin as a child process of Envelope.
#[derive(Debug, Default)]
pub struct ProcessTransport {
    /// The `PATH` of the lookup. `None` reads the `PATH` of the process at
    /// each spawn, as Go does.
    search_path: Option<OsString>,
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
        }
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
        start_plugin(name, &path, phase, &plugin_dir(std::env::temp_dir()))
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
/// directory and a missing binary give the same error.
fn start_plugin(
    name: &str,
    path: &Path,
    phase: Phase,
    dir: &Path,
) -> Result<Connection, PluginError> {
    start(path, phase, dir).map_err(|error| {
        start_error(
            PluginClass::Protocol,
            name,
            &format!("{error}, in the working directory {}", dir.display()),
        )
    })
}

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
pub(crate) fn session(signals: &crate::terminal::Signals) -> Session {
    Session::new(Cancel::new(Arc::clone(signals.cancel())))
        .with_transport(Arc::new(ProcessTransport::new()))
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
/// `dir`.
#[expect(
    clippy::disallowed_types,
    reason = "the one module that starts a process (AD-13)"
)]
fn start(path: &Path, phase: Phase, dir: &Path) -> io::Result<Connection> {
    let child = std::process::Command::new(path)
        .arg(format!("--age-plugin={}", phase.as_str()))
        // The plugin must not use the working directory of Envelope, as in Go.
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(plugin_stderr())
        .spawn()?;
    // From here, a drop of the plugin sends SIGINT and waits.
    let mut plugin = PluginChild { child: Some(child) };
    let pipes = plugin
        .child
        .as_mut()
        .and_then(|child| Some((child.stdin.take()?, child.stdout.take()?)));
    let Some((stdin, stdout)) = pipes else {
        return Err(io::Error::other(
            "the plugin has no stdin or no stdout pipe",
        ));
    };
    Ok(Connection::new(
        Box::new(stdin),
        Box::new(stdout),
        Box::new(plugin),
    ))
}

/// The stderr of the plugin: `/dev/null`, as in Go with no `AGEDEBUG`.
///
/// Go `AGEDEBUG=plugin` gives the plugin the stderr of the process, and
/// copies the two streams to it. That debug mode is not in this transport.
/// It changes this function and the two streams of [`start`].
fn plugin_stderr() -> Stdio {
    Stdio::null()
}

/// The child process of one plugin. It ends the plugin one time: on
/// [`Shutdown::shutdown`], or on drop.
#[derive(Debug)]
struct PluginChild {
    /// The child. `None` after the wait.
    child: Option<Child>,
}

impl PluginChild {
    /// Sends SIGINT to the plugin and waits for it. The caller closed the
    /// stdin and the stdout of the plugin before.
    ///
    /// The PID cannot go to another process before the wait, because only
    /// this function waits for the child. Go ignores the error of the
    /// signal, and so does this function. The exit status is not an error.
    fn end(&mut self) -> io::Result<()> {
        let Some(mut child) = self.child.take() else {
            return Ok(());
        };
        let _ = kill_process(Pid::from_child(&child), Signal::INT);
        child.wait().map(drop)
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
    //! directory. A child starts no other process that lives after the child.
    //! Each test that starts a child also checks that the child is gone after
    //! the close.

    use std::fs;
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Component, Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard, Once};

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
            let line = self
                .log()
                .into_iter()
                .find_map(|line| line.strip_prefix("pid=").map(str::to_owned))
                .expect("the child logged its PID");
            Pid::from_raw(line.parse().expect("a PID")).expect("a PID that is not 0")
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
    /// - The stdin is closed if a read gives the end of the file in at most
    ///   2 s. Envelope closes the stdin before SIGINT, so the read ends
    ///   immediately. If the stdin is still open, no read ends before the
    ///   wait of Envelope ends. Thus the limit stops a hang.
    ///
    /// The script ignores SIGPIPE, so a write to a closed pipe fails with EPIPE
    /// and does not stop the script. The background `sleep` is the wait. The
    /// trap stops it. Only if the stdin stays open does a reader of the stdin
    /// live after the script, until Envelope closes the stdin.
    ///
    /// A background command of `sh` reads `/dev/null`, so the reader gets the
    /// stdin through the descriptor 3.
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
    exec 3<&0
    ( cat >/dev/null; : >"$dir/eof" ) <&3 3<&- &
    reader=$!
    exec 3<&-
    stdin=open
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        if [ -e "$dir/eof" ]; then stdin=closed; break; fi
        sleep 0.1
    done
    if [ "$stdin" = closed ]; then wait "$reader"; fi
    echo "sigint stdin=$stdin stdout=$stdout" >>"$log"
    "#;

    /// A test child with no trap of SIGINT. SIGINT stops it, so its exit
    /// status is not 0. It logs its PID and writes `ready`. Then it waits at
    /// most 30 s.
    const CHILD_WITH_NO_TRAP: &str = r#"#!/bin/sh
    echo "pid=$$" >"$(dirname "$0")/log"
    echo ready
    exec sleep 30
    "#;

    /// Starts the plugin `name` with the search path `path`.
    fn spawn(path: &Path, name: &str, phase: Phase) -> Result<Connection, PluginError> {
        handle_sigint_as_main_does();
        let _lock = spawn_lock();
        ProcessTransport::with_search_path(path.as_os_str()).spawn(name, phase)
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
            start_plugin("x", &path, Phase::Recipient, dir.path()).expect_err("no file")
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
            start_plugin("x", &path, Phase::Recipient, &missing).expect_err("no directory")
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
            start_plugin("x", &path, Phase::Recipient, &plugin_dir(PathBuf::new())).expect("start")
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
        // closed. The child gives up the check of its stdin after 2 s, so a
        // wrong order fails this assertion and does not hang.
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
