//! The terminal of the user, and the source that opens it for one run.
//!
//! The Go source is `Terminal`, `TerminalSource` and `OpenTerminal` of
//! `internal/key/terminal.go`. A plugin identity can need the user: a
//! message of the plugin, a PIN, a confirmation or the notice of a wait.
//! Envelope writes these on the terminal, never on stdout, and it never
//! reads a value from stdin, because stdin can be the payload.
//!
//! This crate has no terminal code (D8). The crate `envelope` implements
//! [`Terminal`] on `/dev/tty` and gives a [`TerminalSource`] to the
//! pipeline. A source that cannot open a terminal gives `None`: that is the
//! detection of a run with no terminal.

use std::fmt;
use std::io;
use std::sync::{Arc, OnceLock};

use envelope_age::Secret;

/// The terminal of the user. Go `key.Terminal`.
///
/// The trait needs [`Send`] and [`Sync`], because the client of the plugin
/// writes the wait notice from a timer thread.
pub trait Terminal: Send + Sync {
    /// Writes `line` and a line break. A failed write is ignored, as in Go.
    fn notify(&self, line: &str);

    /// Writes `prompt` and reads one line. The line has no line break at
    /// its end. `secret` tells that the value is a secret, for example a
    /// PIN.
    ///
    /// # Errors
    ///
    /// The error of the write or the read. An implementation that cannot
    /// read a secret with no echo refuses the read. A read that the cancel
    /// flag of the run stops gives an error.
    fn read_line(&self, prompt: &str, secret: bool) -> io::Result<Secret<String>>;

    /// Closes the terminal. A later [`Terminal::notify`] writes nothing. A
    /// second call does nothing.
    ///
    /// # Errors
    ///
    /// The error of the close.
    fn close(&self) -> io::Result<()>;
}

/// The function that opens the terminal. `None` tells that the run has no
/// terminal.
type Open = Box<dyn Fn() -> Option<Arc<dyn Terminal>> + Send + Sync>;

/// Opens the terminal of one run when the run needs it, and only one time.
/// Go `TerminalSource` and the terminal handle of the pipeline session.
///
/// The first call of [`TerminalSource::terminal`] opens the terminal, and
/// each later call gives the same result, also a failed open. A clone
/// shares the terminal. When the last clone is dropped, the source closes
/// the terminal that it opened.
#[derive(Clone, Default)]
pub struct TerminalSource {
    inner: Arc<Inner>,
}

/// The state that each clone of a [`TerminalSource`] shares.
#[derive(Default)]
struct Inner {
    /// The function that opens the terminal. `None` opens nothing.
    open: Option<Open>,
    /// The result of the open, after the first call.
    terminal: OnceLock<Option<Arc<dyn Terminal>>>,
}

impl TerminalSource {
    /// A source that opens the terminal with `open`.
    pub fn new(open: impl Fn() -> Option<Arc<dyn Terminal>> + Send + Sync + 'static) -> Self {
        TerminalSource {
            inner: Arc::new(Inner {
                open: Some(Box::new(open)),
                terminal: OnceLock::new(),
            }),
        }
    }

    /// A source with no terminal. Each call of [`TerminalSource::terminal`]
    /// gives `None`.
    pub fn none() -> Self {
        TerminalSource::default()
    }

    /// Gives the terminal of the run. The first call opens it. `None` tells
    /// that the run has no terminal.
    pub fn terminal(&self) -> Option<Arc<dyn Terminal>> {
        self.inner
            .terminal
            .get_or_init(|| self.inner.open.as_ref().and_then(|open| open()))
            .clone()
    }
}

impl fmt::Debug for TerminalSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let opened = self.inner.terminal.get().map(Option::is_some);
        f.debug_struct("TerminalSource")
            .field("open", &self.inner.open.is_some())
            .field("opened", &opened)
            .finish()
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        // Go: the session closes the terminal that it opened, one time. The
        // error of the close changes nothing at the end of the run.
        if let Some(Some(terminal)) = self.terminal.get() {
            let _ = terminal.close();
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
