//! Process tests: the built binary, its streams and its exit codes.

#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod closed_stream;

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// The signal number of SIGPIPE on Linux and on macOS.
const SIGPIPE: i32 = 13;

/// A synthetic argument: never a path and never a usage substring.
const USAGE_MARK: &str = "MARKERxyzzy";

/// The usage text of the production table: the Go constant `usageAll`.
const PRODUCTION_USAGE: &str = "\
envelope keygen  -out identity.txt
envelope bind    -identity stub.txt -recipient age1... -out bundle.txt
envelope bind    -bundle bundle.txt -add-recipient age1...
envelope bind    -bundle bundle.txt -replace-identity stub.txt
envelope split   -identity identity.txt -in secret.bin -out shards/ [-k 3] [-n 5]
envelope restore -identity identity.txt -in shards/ -out secret.bin
envelope verify -identity identity.txt -in shards/
envelope recipient -identity identity.txt
envelope help [command]
envelope completion bash|zsh|fish
envelope -version
";

#[expect(
    clippy::disallowed_types,
    reason = "a process test runs the built binary"
)]
fn envelope(args: &[&str]) -> Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_envelope"))
        .args(args)
        .output()
        .expect("run the envelope binary")
}

#[test]
fn test_binary_with_no_argument_gives_usage_and_exit_code_2() {
    let out = envelope(&[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, PRODUCTION_USAGE.as_bytes());
}

#[test]
fn test_binary_version_gives_exit_code_0() {
    let out = envelope(&["-version"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(
        out.stdout.starts_with(b"envelope 0.2.0\n"),
        "{:?}",
        out.stdout
    );
    assert!(out.stderr.is_empty());
}

/// The demo of the walking skeleton: the version, the usage text and help.
#[test]
fn test_phase_demo() {
    let version = envelope(&["-version"]);
    assert_eq!(version.status.code(), Some(0));
    assert!(version.stdout.starts_with(b"envelope 0.2.0\n"));
    assert!(version.stderr.is_empty());

    let bare = envelope(&[]);
    assert_eq!(bare.status.code(), Some(2));
    assert!(bare.stdout.is_empty());
    assert_eq!(bare.stderr, PRODUCTION_USAGE.as_bytes());

    let help = envelope(&["help"]);
    assert_eq!(help.status.code(), Some(0));
    assert!(
        help.stdout.starts_with(b"NAME:\n   envelope - "),
        "{:?}",
        help.stdout
    );
    assert!(
        help.stdout
            .windows(b"   envelope help [command]\n".len())
            .any(|w| w == b"   envelope help [command]\n"),
        "{:?}",
        help.stdout
    );
    assert!(help.stderr.is_empty(), "{:?}", help.stderr);
}

// Ported from cmd/envelope/streams_test.go: the cases that need no command,
// the cases "split -h" and "split missing flags", and new cases of keygen,
// bind, recipient, split, restore and verify.
#[test]
fn test_subprocess_streams_match_run() {
    let cases: &[(&str, &[&str])] = &[
        ("unknown command", &[USAGE_MARK]),
        ("bare", &[]),
        ("version", &["-version"]),
        ("help", &["help"]),
        ("help -h", &["help", "-h"]),
        ("-h", &["-h"]),
        ("help unknown", &["help", USAGE_MARK]),
        ("completion", &["completion"]),
        ("completion unknown", &["completion", USAGE_MARK]),
        ("completion bash", &["completion", "bash"]),
        ("completion zsh", &["completion", "zsh"]),
        ("completion fish", &["completion", "fish"]),
        ("completion -h", &["completion", "-h"]),
        ("keygen missing flags", &["keygen"]),
        ("keygen -h", &["keygen", "-h"]),
        ("bind missing flags", &["bind"]),
        ("bind -h", &["bind", "-h"]),
        (
            "bind of absent paths",
            &[
                "bind",
                "-bundle",
                "absent-bundle",
                "-add-recipient",
                "age1x",
            ],
        ),
        ("recipient missing flags", &["recipient"]),
        ("recipient -h", &["recipient", "-h"]),
        ("restore missing flags", &["restore"]),
        ("restore -h", &["restore", "-h"]),
        ("split missing flags", &["split"]),
        ("split -h", &["split", "-h"]),
        (
            "split -k 5 -n 3",
            &[
                "split",
                "-identity",
                "absent-id",
                "-in",
                "absent-in",
                "-out",
                "absent-shards",
                "-k",
                "5",
                "-n",
                "3",
            ],
        ),
        (
            "split of absent paths",
            &[
                "split",
                "-identity",
                "absent-id",
                "-in",
                "absent-in",
                "-out",
                "absent-shards",
            ],
        ),
        ("verify missing flags", &["verify"]),
        ("verify -h", &["verify", "-h"]),
        (
            "verify stray (marker)",
            &["verify", "-identity", "i", "-in", "d", USAGE_MARK],
        ),
        (
            "verify of absent paths",
            &["verify", "-identity", "i", "-in", "absent-shards"],
        ),
        (
            "restore stray (marker)",
            &[
                "restore",
                "-identity",
                "i",
                "-in",
                "d",
                "-out",
                "o",
                USAGE_MARK,
            ],
        ),
    ];
    for (name, args) in cases {
        let child = envelope(args);
        let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let code = envelope::run(
            &os_args,
            &mut stdout,
            &mut stderr,
            envelope::Signals::default(),
        );

        assert_eq!(child.status.code(), Some(code), "{name}: exit");
        assert_eq!(child.stdout, stdout, "{name}: stdout");
        assert_eq!(child.stderr, stderr, "{name}: stderr");
        let mark = USAGE_MARK.as_bytes();
        assert!(
            !child.stdout.windows(mark.len()).any(|w| w == mark)
                && !child.stderr.windows(mark.len()).any(|w| w == mark),
            "{name}: marker in child streams"
        );
    }
}

#[expect(
    clippy::disallowed_types,
    reason = "a process test runs the built binary"
)]
fn envelope_with_stdout(args: &[&str], stdout: Stdio) -> Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_envelope"))
        .args(args)
        .stdout(stdout)
        .output()
        .expect("run the envelope binary")
}

#[expect(
    clippy::disallowed_types,
    reason = "a process test runs the built binary in a shell"
)]
fn shell(script: &str, stdout: Stdio) -> Output {
    std::process::Command::new("/bin/sh")
        .args(["-c", script, "sh", env!("CARGO_BIN_EXE_envelope")])
        .stdout(stdout)
        .output()
        .expect("run the shell")
}

// Ported from cmd/envelope/stdout_test.go. SIGXFSZ must not stop the
// process, so the write gives EFBIG and the run gives exit code 1.
#[test]
fn test_version_under_file_size_limit_exits_failure() {
    let dir = private_dir("envelope-fsize");
    let out_path = dir.join("version.txt");
    let out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&out_path)
        .expect("create the stdout file");
    let child = shell("ulimit -f 0; exec \"$1\" -version", Stdio::from(out));
    let size = fs::metadata(&out_path).map(|m| m.len());
    // The cleanup comes before the assertions, so a failure leaves no file.
    fs::remove_dir_all(&dir).expect("remove the private directory");

    assert_eq!(
        child.status.code(),
        Some(1),
        "status {:?}, stderr {:?}",
        child.status,
        String::from_utf8_lossy(&child.stderr)
    );
    let stderr = String::from_utf8_lossy(&child.stderr);
    assert!(
        stderr.contains("write /dev/stdout: file too large"),
        "stderr = {stderr:?}, want write /dev/stdout: file too large"
    );
    assert_eq!(size.expect("stat the stdout file"), 0, "stdout file size");
}

/// Makes a new directory with a name that no other process can know first.
/// `create_dir` refuses a path that exists, also a planted symbolic link, so
/// the test never writes through a path that it did not make.
fn private_dir(prefix: &str) -> PathBuf {
    // Tests run in parallel, and two of them can read the same clock value.
    // The counter makes each name in this process different.
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let count = NEXT.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}-{count}", std::process::id()));
    fs::create_dir(&dir).expect("create a new private directory");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
        .expect("make the directory private");
    dir
}

// A stdout that cannot take a write (fd 1 is open read-only) gives exit code 1
// and the text of the Go binary. Rust std hides EBADF on its own stdout.
#[test]
fn test_read_only_stdout_exits_failure() {
    let read_only = File::open("/dev/null").expect("open /dev/null");
    let child = envelope_with_stdout(&["-version"], Stdio::from(read_only));
    assert_eq!(child.status.code(), Some(1), "{:?}", child.status);
    assert_eq!(child.stderr, b"write /dev/stdout: bad file descriptor\n");
}

// A closed fd 1 is opened on /dev/null at the start of the process, by the Go
// runtime and by the Rust runtime. Thus, the run succeeds.
#[test]
fn test_closed_stdout_exits_ok() {
    let child = shell("exec \"$1\" -version >&-", Stdio::null());
    assert_eq!(child.status.code(), Some(0), "{:?}", child.status);
    assert!(child.stderr.is_empty());
}

/// Runs `args` with fd 1 on a FIFO that has no reader in any process (see
/// the module `closed_stream`).
fn envelope_with_closed_stdout(args: &[&str]) -> Output {
    let dir = private_dir("envelope-closed-stdout");
    let child = closed_stream::command(
        &dir.join("stdout.fifo"),
        closed_stream::Stream::Stdout,
        Path::new(env!("CARGO_BIN_EXE_envelope")),
    )
    .args(args)
    .output()
    .expect("run the shell");
    fs::remove_dir_all(&dir).expect("remove the private directory");
    child
}

// A pipe with no reader stops the process with SIGPIPE and an empty stderr,
// as the Go runtime does for a write to fd 1.
#[test]
fn test_broken_pipe_on_stdout_stops_with_sigpipe() {
    let child = envelope_with_closed_stdout(&["-version"]);
    assert_eq!(child.status.signal(), Some(SIGPIPE), "{:?}", child.status);
    assert!(
        child.stderr.is_empty(),
        "stderr {:?}",
        String::from_utf8_lossy(&child.stderr)
    );
}

// Help on a stdout that cannot take a write gives exit code 0 and an empty
// stderr, as in the Go binary: its help printer discards the write error.
#[test]
fn test_help_on_a_read_only_stdout_exits_ok() {
    for args in [&["help"][..], &["-h"], &["help", "-h"]] {
        let read_only = File::open("/dev/null").expect("open /dev/null");
        let child = envelope_with_stdout(args, Stdio::from(read_only));
        assert_eq!(child.status.code(), Some(0), "{args:?}: {:?}", child.status);
        assert!(
            child.stderr.is_empty(),
            "{args:?}: stderr {:?}",
            String::from_utf8_lossy(&child.stderr)
        );
    }
}

// Help on a pipe with no reader stops the process with SIGPIPE, as in the Go
// binary.
#[test]
fn test_help_on_a_broken_pipe_stops_with_sigpipe() {
    let child = envelope_with_closed_stdout(&["help"]);
    assert_eq!(child.status.signal(), Some(SIGPIPE), "{:?}", child.status);
    assert!(child.stderr.is_empty());
}
