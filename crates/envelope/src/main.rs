//! The `envelope` binary.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, LineWriter, Write};
use std::os::fd::AsFd;
use std::os::raw::c_int;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use envelope::plugin_process::{DebugStream, debug_requested};
use envelope::{Arming, ProcessStream, Signals};
use signal_hook::SigId;
use signal_hook::consts::{SIGINT, SIGPIPE, SIGTERM, SIGXFSZ};
use signal_hook::flag;
use signal_hook::low_level::{self, pipe};

/// The signals that stop a run: the first sets the cancellation token, and
/// a later signal stops the process.
const STOP_SIGNALS: &[c_int] = &[SIGINT, SIGTERM];

#[expect(
    clippy::disallowed_methods,
    reason = "main is the one place that names the process streams (I-14)"
)]
fn main() {
    let cancel = Arc::new(AtomicBool::new(false));
    let armed = Arc::new(AtomicBool::new(false));
    for &signal in STOP_SIGNALS {
        // The handlers run in the order of registration. On the first signal
        // `armed` is not set, so the first handler does nothing and the
        // second handler sets the token. When `armed` is set, the first
        // handler restores the default action and raises the signal again,
        // so the signal stops the process. This is the Go binary, which
        // calls stop() after the first signal of signal.NotifyContext.
        flag::register_conditional_default(signal, Arc::clone(&armed))
            .expect("SIGINT and SIGTERM accept a handler");
        flag::register(signal, Arc::clone(&cancel)).expect("SIGINT and SIGTERM accept a handler");
    }
    let signals = Signals::new(Arc::clone(&cancel));
    // With no pipe, the watcher of a prompt reads the token each 50 ms.
    let _ = wake_prompts(&signals);
    // The handlers that set `armed` come after the handler of the token.
    let arming = SecondSignal::new(STOP_SIGNALS, cancel, armed);
    arming
        .register()
        .expect("SIGINT and SIGTERM accept a handler");
    let mut signals = signals.with_arming(Arc::new(arming));
    // Go AGEDEBUG=plugin: each plugin protocol goes to stderr, also the PIN.
    // The run writes the warning first. With any other value, nothing.
    if debug_requested(std::env::var_os("AGEDEBUG").as_deref()) {
        signals = signals.with_plugin_debug(DebugStream::new(Box::new(std::io::stderr())));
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
    std::process::exit(envelope::run(&args, &mut stdout, &mut stderr, signals));
}

/// Wakes the watcher of the open prompt of `signals` at each SIGINT and
/// SIGTERM. The pipe handlers come after the handler of the token, so the
/// token is set before the byte goes into the pipe. They stay for the full
/// run.
///
/// # Errors
///
/// The error of the socket pair, of the thread or of a registration.
fn wake_prompts(signals: &Signals) -> io::Result<()> {
    let (read, write) = UnixStream::pair()?;
    signals.wake_on(read)?;
    // If a registration fails, the drop of the write ends stops the thread.
    pipe::register(SIGINT, write.try_clone()?)?;
    pipe::register(SIGTERM, write)?;
    Ok(())
}

/// The [`Arming`] of the binary. A flag handler of each signal sets
/// `armed`, and then the conditional default handler of `main` stops the
/// process at the next signal.
///
/// A hold removes the flag handlers, so a signal in the hold sets only the
/// token. The release registers them again, and it sets `armed` if the
/// token is set. The removal returns only after each handler that can
/// still run the removed flag handler ends. The handler of the token runs
/// before it, so a signal that sets `armed` before the end of the hold
/// sets the token first.
#[derive(Debug)]
struct SecondSignal {
    signals: &'static [c_int],
    cancel: Arc<AtomicBool>,
    armed: Arc<AtomicBool>,
    state: Mutex<HoldState>,
}

/// The holds of a [`SecondSignal`].
#[derive(Debug, Default)]
struct HoldState {
    /// The number of holds that did not end.
    holds: usize,
    /// The flag handlers that set `armed`. In a hold, there is none.
    handlers: Vec<SigId>,
}

impl SecondSignal {
    fn new(
        signals: &'static [c_int],
        cancel: Arc<AtomicBool>,
        armed: Arc<AtomicBool>,
    ) -> SecondSignal {
        SecondSignal {
            signals,
            cancel,
            armed,
            state: Mutex::default(),
        }
    }

    /// Registers the flag handlers that set `armed`.
    ///
    /// # Errors
    ///
    /// The error of a registration.
    fn register(&self) -> io::Result<()> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        self.register_handlers(&mut state.handlers)
    }

    fn register_handlers(&self, handlers: &mut Vec<SigId>) -> io::Result<()> {
        for &signal in self.signals {
            handlers.push(flag::register(signal, Arc::clone(&self.armed))?);
        }
        Ok(())
    }
}

impl Arming for SecondSignal {
    fn hold(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.holds += 1;
        if state.holds == 1 {
            for id in state.handlers.drain(..) {
                low_level::unregister(id);
            }
        }
    }

    fn release(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.holds == 0 {
            return;
        }
        state.holds -= 1;
        if state.holds > 0 {
            return;
        }
        // A registration for a signal that has a handler makes no system
        // call, so it does not fail. If it fails, a later signal does not
        // set `armed`, and the token still stops the run.
        let mut handlers = std::mem::take(&mut state.handlers);
        let _ = self.register_handlers(&mut handlers);
        state.handlers = handlers;
        // A signal in the hold set only the token. The check comes after
        // the registration, so each signal sets `armed` or comes before
        // this check.
        if self.cancel.load(Ordering::SeqCst) {
            self.armed.store(true, Ordering::SeqCst);
        }
    }
}

/// Stops the process with SIGPIPE, as the Go runtime does for a write to a
/// pipe with no reader on fd 1 or fd 2. Rust std ignores SIGPIPE at the start of the
/// process, so the write gives EPIPE first. If the emulation fails, the run
/// continues and reports the error.
fn stop_with_sigpipe() {
    let _ = low_level::emulate_default_handler(SIGPIPE);
}

#[cfg(test)]
mod tests {
    use signal_hook::consts::SIGUSR1;
    use signal_hook::low_level::raise;

    use super::*;

    /// The signal of the test. Its default action stops the process, so the
    /// test registers the handler of the token first.
    const TEST_SIGNALS: &[c_int] = &[SIGUSR1];

    fn is_set(flag: &AtomicBool) -> bool {
        flag.load(Ordering::SeqCst)
    }

    // Out of a hold, a signal sets `armed` at once, as the first signal of
    // the Go binary arms the default action. In a hold, a signal sets only
    // the token, and the release sets `armed`. With two holds, the second
    // release sets it. A release with no signal sets nothing.
    #[test]
    fn test_a_signal_in_a_hold_arms_only_at_the_release() {
        let cancel = Arc::new(AtomicBool::new(false));
        let armed = Arc::new(AtomicBool::new(false));
        flag::register(SIGUSR1, Arc::clone(&cancel)).expect("a handler of the token");
        let second = SecondSignal::new(TEST_SIGNALS, Arc::clone(&cancel), Arc::clone(&armed));
        second.register().expect("the handlers of armed");

        second.hold();
        second.release();
        assert!(!is_set(&armed), "a release with no signal armed");

        second.hold();
        second.hold();
        raise(SIGUSR1).expect("raise");
        assert!(is_set(&cancel), "the signal did not set the token");
        assert!(!is_set(&armed), "a signal in the hold armed");
        second.release();
        assert!(!is_set(&armed), "the first of two releases armed");
        second.release();
        assert!(is_set(&armed), "the release did not arm");
        second.release();

        cancel.store(false, Ordering::SeqCst);
        armed.store(false, Ordering::SeqCst);
        raise(SIGUSR1).expect("raise");
        assert!(is_set(&armed), "a signal out of a hold did not arm");
    }
}
