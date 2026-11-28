//! The signal tests of `restore` and `split`, against the binary of the
//! feature `signaltest`. The Go sources are `TestSIGINTMidRestore`,
//! `TestSIGTERMMidRestore` and `TestAcceptance_SIGINTMidRestore` of
//! `cmd/envelope`.
//!
//! The binary of the feature parks the restore after its first plaintext
//! write until the cancel token is set. Thus a signal that the test sends
//! after the `.partial` file appears always lands in the copy. It parks the
//! split before the write of `shard-01`, so a signal that the test sends
//! after `shard-00` appears always lands before a shard write. Run the tests
//! with:
//!
//! ```text
//! cargo test -p envelope --locked --features signaltest --test signal
//! ```
//!
//! Do not run the workspace tests with the feature: each restore of the
//! other test binaries parks until its token is set.
#![cfg(feature = "signaltest")]

#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod common;

use std::fs;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use common::ScratchDir;

/// The signal numbers of SIGINT and SIGTERM on Linux and on macOS.
const SIGINT: i32 = 2;
const SIGTERM: i32 = 15;

/// The deadline of each wait, as in the Go test.
const DEADLINE: Duration = Duration::from_secs(30);

/// A copy of `fixtures/geometry/3-5` with its identity in a scratch
/// directory.
struct Restore {
    dir: ScratchDir,
}

impl Restore {
    fn new() -> Restore {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/geometry/3-5");
        let dir = ScratchDir::new("envelope-signal");
        let shards = dir.root().join("shards");
        fs::create_dir(&shards).expect("mkdir");
        for entry in fs::read_dir(&fixture).expect("read the fixture") {
            let entry = entry.expect("read an entry");
            let file = entry.file_name();
            let file = file.to_str().expect("UTF-8");
            if file == "manifest.age" || file.starts_with("shard-") {
                fs::copy(entry.path(), shards.join(file)).expect("copy");
            }
        }
        let data = fs::read_to_string(fixture.join("identity.bech32data")).expect("read");
        let prefix = format!("{}{}", "AGE-SECRET-KEY-", 1);
        fs::write(
            dir.root().join("id.txt"),
            format!("{prefix}{}\n", data.trim_end()),
        )
        .expect("write the identity");
        Restore { dir }
    }

    fn out(&self) -> PathBuf {
        self.dir.root().join("out.bin")
    }

    fn partial(&self) -> PathBuf {
        self.dir.root().join("out.bin.partial")
    }

    /// Starts the restore and waits until the `.partial` file exists.
    #[expect(
        clippy::disallowed_types,
        reason = "a signal test runs the built binary"
    )]
    fn start_parked(&self) -> Child {
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_envelope"))
            .arg("restore")
            .arg("-identity")
            .arg(self.dir.root().join("id.txt"))
            .arg("-in")
            .arg(self.dir.root().join("shards"))
            .arg("-out")
            .arg(self.out())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start the binary");
        let start = Instant::now();
        while !self.partial().exists() {
            if let Some(status) = child.try_wait().expect("wait") {
                panic!("the process stopped before the .partial appeared: {status:?}");
            }
            if start.elapsed() > DEADLINE {
                let _ = child.kill();
                panic!("no .partial after {DEADLINE:?}");
            }
            thread::sleep(Duration::from_millis(5));
        }
        child
    }
}

/// Sends the signal `name` (for example `INT`) to the child.
#[expect(
    clippy::disallowed_types,
    reason = "the test sends a signal with kill(1)"
)]
fn kill(child: &Child, name: &str) {
    let status = std::process::Command::new("kill")
        .arg(format!("-{name}"))
        .arg(child.id().to_string())
        .stdin(Stdio::null())
        .status()
        .expect("run kill");
    assert!(status.success(), "kill -{name}: {status:?}");
}

/// Waits for the child with the deadline, and gives its status and stderr.
fn wait(mut child: Child) -> (ExitStatus, String) {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("wait") {
            let mut stderr = String::new();
            std::io::Read::read_to_string(
                child.stderr.as_mut().expect("piped stderr"),
                &mut stderr,
            )
            .expect("read stderr");
            return (status, stderr);
        }
        if start.elapsed() > DEADLINE {
            let _ = child.kill();
            panic!("the process did not stop after {DEADLINE:?}");
        }
        thread::sleep(Duration::from_millis(5));
    }
}

/// A signal in the copy fails the restore with "context canceled" and exit
/// code 1. The transaction removes the `.partial`, and no `-out` exists.
fn signal_mid_restore(name: &str) {
    let restore = Restore::new();
    let child = restore.start_parked();
    kill(&child, name);
    let (status, stderr) = wait(child);
    assert_eq!(status.code(), Some(1), "{name}: {status:?} {stderr}");
    assert_eq!(stderr, "payload: context canceled\n", "{name}");
    assert!(!restore.partial().exists(), "{name}: a .partial is left");
    assert!(!restore.out().exists(), "{name}: -out exists");
}

#[test]
fn test_sigint_mid_restore() {
    signal_mid_restore("INT");
}

#[test]
fn test_sigterm_mid_restore() {
    signal_mid_restore("TERM");
}

// TestAcceptance_SIGINTMidRestore.
#[test]
fn test_acceptance_sigint_mid_restore() {
    signal_mid_restore("INT");
}

// A second signal stops the process by the signal, as in the Go binary: the
// Go binary restores the default action after the first signal. The test
// stops the process, sends two signals and continues it, so the two
// signals arrive before the process can exit.
#[test]
fn test_second_signal_stops_the_process() {
    let restore = Restore::new();
    let child = restore.start_parked();
    kill(&child, "STOP");
    kill(&child, "INT");
    kill(&child, "TERM");
    kill(&child, "CONT");
    let (status, stderr) = wait(child);
    assert_eq!(status.code(), None, "an exit code: {status:?} {stderr}");
    let signal = status.signal().expect("stopped by a signal");
    assert!(
        signal == SIGINT || signal == SIGTERM,
        "the signal {signal}: {status:?}"
    );
    assert!(!restore.out().exists(), "-out exists");
}

/// Starts a split of the input of the restore fixture into `split/` with
/// the identity of the fixture, and waits until `shard-00` exists.
#[expect(
    clippy::disallowed_types,
    reason = "a signal test runs the built binary"
)]
fn start_parked_split(restore: &Restore) -> Child {
    let root = restore.dir.root();
    fs::write(root.join("secret.bin"), vec![0x5a; 300_000]).expect("write the input");
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_envelope"))
        .arg("split")
        .arg("-identity")
        .arg(root.join("id.txt"))
        .arg("-in")
        .arg(root.join("secret.bin"))
        .arg("-out")
        .arg(root.join("split"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the binary");
    let first = root.join("split").join("shard-00");
    let start = Instant::now();
    while !first.exists() {
        if let Some(status) = child.try_wait().expect("wait") {
            panic!("the process stopped before shard-00 appeared: {status:?}");
        }
        if start.elapsed() > DEADLINE {
            let _ = child.kill();
            panic!("no shard-00 after {DEADLINE:?}");
        }
        thread::sleep(Duration::from_millis(5));
    }
    child
}

/// A signal before a shard write fails the split with "context canceled"
/// and exit code 1. The split removes each shard that it wrote, and leaves
/// the empty -out with mode 0700, as the Go cancel does.
fn signal_before_a_shard_write(name: &str) {
    use std::os::unix::fs::PermissionsExt;
    let restore = Restore::new();
    let child = start_parked_split(&restore);
    kill(&child, name);
    let (status, stderr) = wait(child);
    assert_eq!(status.code(), Some(1), "{name}: {status:?} {stderr}");
    assert_eq!(stderr, "context canceled\n", "{name}");
    let out = restore.dir.root().join("split");
    let left: Vec<_> = fs::read_dir(&out)
        .expect("read -out")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    assert!(left.is_empty(), "{name}: the split left {left:?}");
    let mode = fs::metadata(&out).expect("stat").permissions().mode() & 0o777;
    assert_eq!(mode, 0o700, "{name}");
}

#[test]
fn test_sigint_before_a_shard_write_leaves_no_shard() {
    signal_before_a_shard_write("INT");
}

#[test]
fn test_sigterm_before_a_shard_write_leaves_no_shard() {
    signal_before_a_shard_write("TERM");
}

/// `O_NONBLOCK` of Linux and of macOS. An open of a FIFO for writing with
/// the flag fails with ENXIO while the FIFO has no reader.
#[cfg(target_os = "linux")]
const O_NONBLOCK: i32 = 0o4000;
#[cfg(not(target_os = "linux"))]
const O_NONBLOCK: i32 = 0x0004;

/// The errno ENXIO of Linux and of macOS.
const ENXIO: i32 = 6;

/// The time between two signals. A process that the runner does not
/// schedule in this time can get the next signal while the earlier one is
/// still pending. The two signals then merge into one, so the test sends a
/// signal again until the process stops.
const BETWEEN_SIGNALS: Duration = Duration::from_millis(300);

/// The time that the process has to stop after the first signal.
const STOP_LIMIT: Duration = Duration::from_secs(10);

/// Makes a FIFO at `path` with mkfifo(1).
#[expect(
    clippy::disallowed_types,
    reason = "the test makes a FIFO with mkfifo(1)"
)]
fn mkfifo(path: &Path) {
    let status = std::process::Command::new("mkfifo")
        .arg("-m")
        .arg("600")
        .arg(path)
        .stdin(Stdio::null())
        .status()
        .expect("run mkfifo");
    assert!(status.success(), "mkfifo: {status:?}");
}

/// Starts a restore whose identity file is the FIFO `id.fifo`, and waits
/// until the restore opened the FIFO. The writer that the function gives
/// back keeps the FIFO open with no data, so the restore waits in its read
/// of the identity and never returns by itself.
#[expect(
    clippy::disallowed_types,
    reason = "a signal test runs the built binary"
)]
fn start_blocked_on_the_identity(restore: &Restore) -> (Child, fs::File) {
    use std::os::unix::fs::OpenOptionsExt;
    let fifo = restore.dir.root().join("id.fifo");
    mkfifo(&fifo);
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_envelope"))
        .arg("restore")
        .arg("-identity")
        .arg(&fifo)
        .arg("-in")
        .arg(restore.dir.root().join("shards"))
        .arg("-out")
        .arg(restore.out())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the binary");
    // The open succeeds only when the restore holds the read end. main
    // registers the signal handlers before the run reads the identity.
    let start = Instant::now();
    let writer = loop {
        match fs::OpenOptions::new()
            .write(true)
            .custom_flags(O_NONBLOCK)
            .open(&fifo)
        {
            Ok(writer) => break writer,
            Err(error) if error.raw_os_error() == Some(ENXIO) => {}
            Err(error) => panic!("open the FIFO: {error}"),
        }
        if let Some(status) = child.try_wait().expect("wait") {
            panic!("the process stopped before it opened the FIFO: {status:?}");
        }
        if start.elapsed() > DEADLINE {
            let _ = child.kill();
            panic!("the process did not open the FIFO after {DEADLINE:?}");
        }
        thread::sleep(Duration::from_millis(5));
    };
    (child, writer)
}

/// Waits at most `limit` for the child. Gives `None` if it still runs.
fn wait_at_most(child: &mut Child, limit: Duration) -> Option<ExitStatus> {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("wait") {
            return Some(status);
        }
        if start.elapsed() > limit {
            return None;
        }
        thread::sleep(Duration::from_millis(5));
    }
}

// FR-RS-09: a second Ctrl-C stops a command that does not return. The first
// SIGINT sets the cancel token, but the restore waits in a read of its
// identity file and cannot see the token. The process must stay alive
// after the first SIGINT, and a later SIGINT must stop it by the signal, as
// the Go binary does after the first signal of signal.NotifyContext.
#[test]
fn test_second_sigint_stops_a_command_that_does_not_return() {
    let restore = Restore::new();
    let (mut child, writer) = start_blocked_on_the_identity(&restore);

    kill(&child, "INT");
    thread::sleep(BETWEEN_SIGNALS);
    let first = child.try_wait().expect("wait");
    assert_eq!(first, None, "the first SIGINT stopped the process");

    // A signal that merges with a pending signal is lost. Thus the test
    // sends SIGINT again at each interval, and the first SIGINT that the
    // process gets after the token is set stops it.
    let start = Instant::now();
    let second = loop {
        kill(&child, "INT");
        if let Some(status) = wait_at_most(&mut child, BETWEEN_SIGNALS) {
            break Some(status);
        }
        if start.elapsed() > STOP_LIMIT {
            break None;
        }
    };
    if second.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    drop(writer);
    let status = second.expect("no later SIGINT stopped the process");
    assert_eq!(status.code(), None, "an exit code: {status:?}");
    assert_eq!(status.signal(), Some(SIGINT), "{status:?}");
    assert!(!restore.partial().exists(), "a .partial is left");
    assert!(!restore.out().exists(), "-out exists");
}
