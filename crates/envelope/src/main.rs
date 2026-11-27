//! The `envelope` binary.

use std::ffi::OsString;
use std::fs::File;
use std::io::{LineWriter, Write};
use std::os::fd::AsFd;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use envelope::ProcessStream;
use signal_hook::consts::{SIGINT, SIGPIPE, SIGTERM, SIGXFSZ};
use signal_hook::{flag, low_level};

#[expect(
    clippy::disallowed_methods,
    reason = "main is the one place that names the process streams (I-14)"
)]
fn main() {
    let cancel = Arc::new(AtomicBool::new(false));
    for signal in [SIGINT, SIGTERM] {
        // The handlers run in the order of registration. On the first signal
        // the token is not set, so the first handler does nothing and the
        // second handler sets the token. A second signal finds the token
        // set: the first handler restores the default action and raises the
        // signal again, so the signal stops the process. This is the Go
        // binary, which calls stop() after the first signal of
        // signal.NotifyContext.
        flag::register_conditional_default(signal, Arc::clone(&cancel))
            .expect("SIGINT and SIGTERM accept a handler");
        flag::register(signal, Arc::clone(&cancel)).expect("SIGINT and SIGTERM accept a handler");
    }
    // The default action of SIGXFSZ stops the process. With a handler, a
    // write above the file size limit gives EFBIG, and the run gives exit
    // code 1, as in the Go binary. The flag of this handler has no reader.
    flag::register(SIGXFSZ, Arc::new(AtomicBool::new(false))).expect("SIGXFSZ accepts a handler");

    // Rust std hides EBADF on its own stdout. A duplicate of fd 1 in a File
    // gives each error to the run. If fd 1 cannot be duplicated, the run
    // uses the stdout of std.
    let stdout = std::io::stdout();
    let raw: Box<dyn Write> = match stdout.as_fd().try_clone_to_owned() {
        Ok(fd) => Box::new(LineWriter::new(File::from(fd))),
        Err(_) => Box::new(stdout),
    };
    let mut stdout = ProcessStream::stdout(raw, stop_with_sigpipe);

    // The same for fd 2. stderr has no buffer, as in the Go binary.
    let stderr = std::io::stderr();
    let raw: Box<dyn Write> = match stderr.as_fd().try_clone_to_owned() {
        Ok(fd) => Box::new(File::from(fd)),
        Err(_) => Box::new(stderr),
    };
    let mut stderr = ProcessStream::stderr(raw, stop_with_sigpipe);

    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    std::process::exit(envelope::run(&args, &mut stdout, &mut stderr, cancel));
}

/// Stops the process with SIGPIPE, as the Go runtime does for a write to a
/// pipe with no reader on fd 1 or fd 2. Rust std ignores SIGPIPE at the start of the
/// process, so the write gives EPIPE first. If the emulation fails, the run
/// continues and reports the error.
fn stop_with_sigpipe() {
    let _ = low_level::emulate_default_handler(SIGPIPE);
}
