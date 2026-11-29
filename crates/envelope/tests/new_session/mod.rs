//! Runs a program in a new session, with no controlling terminal.
//!
//! A test that needs a run with no terminal cannot rely on the test runner:
//! `make ci` in a terminal gives each child the controlling terminal. A
//! child in a new session has no controlling terminal, so its open of
//! `/dev/tty` fails, also when the test runs in a terminal.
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
//!    helper does nothing, so the test passes in a normal run.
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
use std::process::{Output, Stdio};

/// The variable with the program to run in the new session.
const PROGRAM_ENV: &str = "ENVELOPE_TEST_NEW_SESSION_PROGRAM";

/// The variable with the arguments, each followed by the separator byte.
const ARGS_ENV: &str = "ENVELOPE_TEST_NEW_SESSION_ARGS";

/// The variable with the prefix of the paths of the three result files.
const OUT_ENV: &str = "ENVELOPE_TEST_NEW_SESSION_OUT";

/// The separator of the arguments. No argument of a test holds it.
const SEPARATOR: u8 = 0x1f;

/// The name of the helper test.
const HELPER_TEST: &str = "new_session_helper";

/// Runs `program` with `args` in `dir`, in a new session with no
/// controlling terminal, with the environment `env` and stdin from
/// `/dev/null`. Gives the exit code, the stdout and the stderr of the
/// program. The status of the output is the status of the helper.
#[expect(
    clippy::disallowed_types,
    reason = "a test runs the binary in a new session"
)]
pub fn run_in_new_session(
    program: &Path,
    args: &[&str],
    dir: &Path,
    env: &[(&str, OsString)],
) -> (Option<i32>, Output) {
    let mut joined = Vec::new();
    for arg in args {
        assert!(!arg.as_bytes().contains(&SEPARATOR), "{arg:?}");
        joined.extend_from_slice(arg.as_bytes());
        joined.push(SEPARATOR);
    }
    let prefix = dir.join(".new-session");
    let helper = std::process::Command::new(std::env::current_exe().expect("the test binary"))
        .args(["--exact", HELPER_TEST, "--test-threads=1"])
        .envs(env.iter().map(|(key, value)| (key, value)))
        .env_remove("AGEDEBUG")
        .env(PROGRAM_ENV, program)
        .env(ARGS_ENV, OsString::from_vec(joined))
        .env(OUT_ENV, &prefix)
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .expect("run the helper");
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
    let read = |suffix: &str| fs::read(path_with(&prefix, suffix)).expect("a result file");
    let code = String::from_utf8(read("code")).expect("UTF-8");
    let output = Output {
        status: helper.status,
        stdout: read("out"),
        stderr: read("err"),
    };
    for suffix in ["code", "out", "err"] {
        let _ = fs::remove_file(path_with(&prefix, suffix));
    }
    (code.trim().parse().ok(), output)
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
    assert!(
        File::options()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .is_err(),
        "the new session has a controlling terminal"
    );
    // Each argument ends with the separator.
    let args: Vec<&OsStr> = match args.as_bytes().strip_suffix(&[SEPARATOR]) {
        Some(joined) => joined
            .split(|byte| *byte == SEPARATOR)
            .map(OsStr::from_bytes)
            .collect(),
        None => Vec::new(),
    };
    let status = std::process::Command::new(program)
        .args(args)
        .env_remove(PROGRAM_ENV)
        .env_remove(ARGS_ENV)
        .env_remove(OUT_ENV)
        .stdin(Stdio::null())
        .stdout(File::create(path_with(&prefix, "out")).expect("create the stdout file"))
        .stderr(File::create(path_with(&prefix, "err")).expect("create the stderr file"))
        .status()
        .expect("run the program");
    let code = status
        .code()
        .map(|code| code.to_string())
        .unwrap_or_default();
    fs::write(path_with(&prefix, "code"), code).expect("write the exit code");
}
