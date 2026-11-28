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
