//! Runs a program in a new session, with no controlling terminal or with a
//! pseudo-terminal (pty) of the test as its controlling terminal.
//!
//! A test that needs a run with no terminal cannot rely on the test runner:
//! `make ci` in a terminal gives each child the controlling terminal. A
//! child in a new session has no controlling terminal, so its open of
//! `/dev/tty` fails, also when the test runs in a terminal.
//!
//! A test that needs a terminal gives [`start_on_terminal`] the slave path
//! of a pty. The helper makes the slave the controlling terminal of the new
//! session, so `/dev/tty` of the program is the pty, and a Ctrl-C at the
//! master end sends SIGINT to the program. The helper is in the same
//! process group, so it catches SIGINT and continues.
//!
//! The workspace has no `unsafe`, so a test cannot call `setsid` between
//! the fork and the exec of a child. The test binary runs itself again in
//! place of a helper binary:
//!
//! 1. [`run_in_new_session`] starts the test binary with the filter
//!    `new_session_helper` and the variables of the run.
//! 2. The test `new_session_helper` of that test binary calls
//!    [`helper`]. With the variables, the helper calls `setsid` (a safe
//!    function of `rustix`), then runs the program and writes its exit
//!    code, its stdout and its stderr to files. With no variables, the
//!    helper does nothing, so the test passes in a normal run. With a pty,
//!    the helper calls `TIOCSCTTY` (also a safe function of `rustix`)
//!    before it runs the program.
//!
//! Each test binary that includes this module must have this test:
//!
//! ```ignore
//! #[test]
//! fn new_session_helper() {
//!     new_session::helper();
//! }
//! ```

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

/// The variable with the program to run in the new session.
const PROGRAM_ENV: &str = "ENVELOPE_TEST_NEW_SESSION_PROGRAM";

/// The variable with the arguments, each followed by the separator byte.
const ARGS_ENV: &str = "ENVELOPE_TEST_NEW_SESSION_ARGS";

/// The variable with the prefix of the paths of the result files.
const OUT_ENV: &str = "ENVELOPE_TEST_NEW_SESSION_OUT";

/// The variable with the path of the controlling terminal of the new
/// session. With no variable, the session has no controlling terminal.
const TTY_ENV: &str = "ENVELOPE_TEST_NEW_SESSION_TTY";

/// The separator of the arguments. No argument of a test holds it.
const SEPARATOR: u8 = 0x1f;

/// The name of the helper test.
const HELPER_TEST: &str = "new_session_helper";

/// Runs `program` with `args` in `dir`, in a new session with no
/// controlling terminal, with the environment `env` and stdin from
/// `/dev/null`. The program gets no `AGEDEBUG` of the test process, only a
/// value of `env`. Gives the exit code, the stdout and the stderr of the
/// program. The status of the output is the status of the helper.
pub fn run_in_new_session(
    program: &Path,
    args: &[&str],
    dir: &Path,
    env: &[(&str, OsString)],
) -> (Option<i32>, Output) {
    start(program, args, dir, env, None).finish(Duration::from_secs(120))
}

/// Starts `program` as [`run_in_new_session`] does, with the slave `tty`
/// of a pty as the controlling terminal of the new session. stdin stays
/// `/dev/null`. The call does not wait: the test is the user at the master
/// end while the program runs.
pub fn start_on_terminal(
    program: &Path,
    args: &[&str],
    dir: &Path,
    env: &[(&str, OsString)],
    tty: &Path,
) -> Running {
    start(program, args, dir, env, Some(tty))
}

/// A helper that runs a program in a new session.
pub struct Running {
    child: Child,
    prefix: PathBuf,
}

/// Starts the helper.
#[expect(
    clippy::disallowed_types,
    reason = "a test runs the binary in a new session"
)]
fn start(
    program: &Path,
    args: &[&str],
    dir: &Path,
    env: &[(&str, OsString)],
    tty: Option<&Path>,
) -> Running {
    let mut joined = Vec::new();
    for arg in args {
        assert!(!arg.as_bytes().contains(&SEPARATOR), "{arg:?}");
        joined.extend_from_slice(arg.as_bytes());
        joined.push(SEPARATOR);
    }
    let prefix = dir.join(".new-session");
    let mut command = std::process::Command::new(std::env::current_exe().expect("the test binary"));
    // The removal of AGEDEBUG comes first, so only a value of `env` gives
    // it to the program.
    command
        .args(["--exact", HELPER_TEST, "--test-threads=1"])
        .env_remove("AGEDEBUG")
        .envs(env.iter().map(|(key, value)| (key, value)))
        .env_remove(TTY_ENV)
        .env(PROGRAM_ENV, program)
        .env(ARGS_ENV, OsString::from_vec(joined))
        .env(OUT_ENV, &prefix)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(tty) = tty {
        command.env(TTY_ENV, tty);
    }
    let child = command.spawn().expect("start the helper");
    Running { child, prefix }
}

impl Running {
    /// The process ID of the program. The call waits until the helper
    /// started it.
    pub fn program_pid(&mut self) -> u32 {
        let start = Instant::now();
        loop {
            if let Ok(text) = fs::read_to_string(path_with(&self.prefix, "pid")) {
                return text.trim().parse().expect("a PID");
            }
            assert!(
                !self.exited(),
                "the helper stopped before the program started"
            );
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "the program did not start"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Tells if the helper stopped.
    pub fn exited(&mut self) -> bool {
        self.child
            .try_wait()
            .expect("wait for the helper")
            .is_some()
    }

    /// Waits for the helper, at most `timeout`, and gives the exit code,
    /// the stdout and the stderr of the program. The status of the output
    /// is the status of the helper.
    pub fn finish(self, timeout: Duration) -> (Option<i32>, Output) {
        let (code, output, _) = self.finish_with_modes(timeout);
        (code, output)
    }

    /// Waits as [`Running::finish`] does. Also gives the output of
    /// `stty -a` on the terminal after the program, for a run on a
    /// terminal.
    pub fn finish_with_modes(mut self, timeout: Duration) -> (Option<i32>, Output, Option<String>) {
        let start = Instant::now();
        while !self.exited() {
            if start.elapsed() > timeout {
                let _ = self.child.kill();
                let _ = self.child.wait();
                panic!("no exit of the helper after {timeout:?}");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let helper = self.child.wait_with_output().expect("the helper output");
        assert!(
            helper.status.success(),
            "the helper failed: {}{}",
            String::from_utf8_lossy(&helper.stdout),
            String::from_utf8_lossy(&helper.stderr)
        );
        assert!(
            String::from_utf8_lossy(&helper.stdout).contains("1 passed"),
            "the helper did not run: {}",
            String::from_utf8_lossy(&helper.stdout)
        );
        let prefix = &self.prefix;
        let read = |suffix: &str| fs::read(path_with(prefix, suffix)).expect("a result file");
        let code = String::from_utf8(read("code")).expect("UTF-8");
        let output = Output {
            status: helper.status,
            stdout: read("out"),
            stderr: read("err"),
        };
        let stty = fs::read_to_string(path_with(prefix, "stty")).ok();
        for suffix in ["code", "out", "err", "stty", "pid"] {
            let _ = fs::remove_file(path_with(prefix, suffix));
        }
        (code.trim().parse().ok(), output, stty)
    }
}

/// `<prefix>.<suffix>`.
fn path_with(prefix: &Path, suffix: &str) -> PathBuf {
    let mut path = prefix.as_os_str().to_owned();
    path.push(".");
    path.push(suffix);
    PathBuf::from(path)
}

/// The body of the test `new_session_helper`. See the module.
#[expect(
    clippy::disallowed_types,
    reason = "the helper runs the binary in a new session"
)]
pub fn helper() {
    let Some(program) = std::env::var_os(PROGRAM_ENV) else {
        return;
    };
    let args = std::env::var_os(ARGS_ENV).expect("the arguments");
    let prefix = PathBuf::from(std::env::var_os(OUT_ENV).expect("the output prefix"));
    // The test binary is not a process group leader, so setsid succeeds.
    rustix::process::setsid().expect("setsid");
    // The handle stays open until the program stops.
    let terminal = match std::env::var_os(TTY_ENV) {
        Some(tty) => {
            let file = File::options()
                .read(true)
                .write(true)
                .open(tty)
                .expect("open the terminal");
            rustix::process::ioctl_tiocsctty(&file).expect("TIOCSCTTY");
            // A Ctrl-C goes to the process group of the session, and the
            // helper is in it. The handler is reset in the program.
            signal_hook::flag::register(
                signal_hook::consts::SIGINT,
                Arc::new(AtomicBool::new(false)),
            )
            .expect("SIGINT accepts a handler");
            Some(file)
        }
        None => {
            assert!(
                File::options()
                    .read(true)
                    .write(true)
                    .open("/dev/tty")
                    .is_err(),
                "the new session has a controlling terminal"
            );
            None
        }
    };
    // Each argument ends with the separator.
    let args: Vec<&OsStr> = match args.as_bytes().strip_suffix(&[SEPARATOR]) {
        Some(joined) => joined
            .split(|byte| *byte == SEPARATOR)
            .map(OsStr::from_bytes)
            .collect(),
        None => Vec::new(),
    };
    let mut child = std::process::Command::new(program)
        .args(args)
        .env_remove(PROGRAM_ENV)
        .env_remove(ARGS_ENV)
        .env_remove(OUT_ENV)
        .env_remove(TTY_ENV)
        .stdin(Stdio::null())
        .stdout(File::create(path_with(&prefix, "out")).expect("create the stdout file"))
        .stderr(File::create(path_with(&prefix, "err")).expect("create the stderr file"))
        .spawn()
        .expect("start the program");
    // The test can send a signal to the program.
    let pid = path_with(&prefix, "pid");
    fs::write(path_with(&prefix, "pid.new"), child.id().to_string()).expect("write the PID");
    fs::rename(path_with(&prefix, "pid.new"), &pid).expect("publish the PID");
    let status = child.wait().expect("wait for the program");
    let code = status
        .code()
        .map(|code| code.to_string())
        .unwrap_or_default();
    fs::write(path_with(&prefix, "code"), code).expect("write the exit code");
    // The modes of the terminal after the program, while the session
    // exists. macOS revokes each handle of the terminal when the helper,
    // the leader of the session, stops.
    if let Some(terminal) = terminal {
        // The PATH of the run can be the plugin directory only.
        let binary = ["/bin/stty", "/usr/bin/stty"]
            .into_iter()
            .find(|path| Path::new(path).exists())
            .expect("stty(1) is installed");
        let stty = std::process::Command::new(binary)
            .arg("-a")
            .stdin(terminal)
            .stderr(Stdio::inherit())
            .output()
            .expect("run stty");
        assert!(stty.status.success(), "stty -a failed");
        fs::write(path_with(&prefix, "stty"), stty.stdout).expect("write the modes");
    }
}
