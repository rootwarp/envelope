//! The probe of the open point of the plugin architecture: does a blocked
//! read of a pipe return when SIGINT arrives, with the handler of
//! signal-hook?
//!
//! The answer is no. signal-hook-registry 1.4 installs each handler with
//! `SA_RESTART`. Thus the kernel restarts a `read` of a pipe after the
//! handler, and the read returns only when data or the end of the stream
//! arrives. The cancel path of the plugin client must close the streams and
//! end the plugin. A signal alone does not stop a blocked read.
//!
//! The test has no test harness, so the process has one thread. A signal to
//! the process then goes to the thread of the read. The child sends SIGINT
//! to this process while this process reads the stdout of the child. Then
//! the child writes one byte.

use std::io::Read;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use signal_hook::consts::SIGINT;

/// The time from the start of the child to its SIGINT.
const SIGNAL_AFTER: &str = "0.3";

/// The time from the SIGINT to the byte of the child.
const BYTE_AFTER: &str = "0.7";

/// The read must take at least this time, because the byte comes 1 s after
/// the start of the child.
const MIN_READ: Duration = Duration::from_millis(900);

#[expect(
    clippy::disallowed_types,
    reason = "the probe starts a child that sends SIGINT to the test process"
)]
fn main() {
    let caught = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(SIGINT, Arc::clone(&caught)).expect("SIGINT accepts a handler");

    let script = format!("sleep {SIGNAL_AFTER}; kill -INT $PPID; sleep {BYTE_AFTER}; printf x");
    let mut child = std::process::Command::new("/bin/sh")
        .args(["-c", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .expect("the child starts");
    let mut stdout = child.stdout.take().expect("a stdout pipe");

    let start = Instant::now();
    let mut byte = [0_u8; 1];
    let result = stdout.read(&mut byte);
    let elapsed = start.elapsed();
    let status = child.wait().expect("wait for the child");

    assert!(status.success(), "the child failed: {status}");
    assert!(
        caught.load(Ordering::SeqCst),
        "the SIGINT handler did not run"
    );
    match result {
        Ok(1) => {}
        Ok(n) => panic!("the read gave {n} bytes"),
        Err(error) => panic!("the read returned at the signal after {elapsed:?}: {error}"),
    }
    assert_eq!(&byte, b"x");
    assert!(
        elapsed >= MIN_READ,
        "the read returned after {elapsed:?}, before the byte"
    );
    println!("sa_restart: a blocked pipe read did not return on SIGINT ({elapsed:?})");
}
