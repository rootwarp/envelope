//! The tests of the terminal source, and the recording terminal of the
//! tests of this crate.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

/// A terminal that records each call. Each read fails.
#[derive(Debug, Default)]
pub(crate) struct Recording {
    lines: Mutex<Vec<String>>,
    reads: AtomicUsize,
    closes: AtomicUsize,
}

impl Recording {
    /// The lines of each notify, in order.
    pub(crate) fn lines(&self) -> Vec<String> {
        self.lines.lock().expect("the lock").clone()
    }

    /// The number of reads.
    pub(crate) fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    /// The number of closes.
    pub(crate) fn closes(&self) -> usize {
        self.closes.load(Ordering::SeqCst)
    }
}

impl Terminal for Recording {
    fn notify(&self, line: &str) {
        self.lines.lock().expect("the lock").push(line.to_owned());
    }

    fn read_line(&self, _prompt: &str, _secret: bool) -> io::Result<Secret<String>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Err(io::Error::other("no read in this test"))
    }

    fn close(&self) -> io::Result<()> {
        self.closes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// A source that gives `terminal`, or no terminal for `None`, and counts
/// its opens.
pub(crate) fn counting_source(
    terminal: Option<Arc<Recording>>,
) -> (TerminalSource, Arc<AtomicUsize>) {
    let opens = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&opens);
    let source = TerminalSource::new(move || {
        counter.fetch_add(1, Ordering::SeqCst);
        terminal
            .clone()
            .map(|terminal| terminal as Arc<dyn Terminal>)
    });
    (source, opens)
}

// The source opens nothing before the first call. The first call opens the
// terminal, and each later call and each clone gives the same terminal with
// no second open.
#[test]
fn test_source_opens_at_the_first_call_only() {
    let terminal = Arc::new(Recording::default());
    let (source, opens) = counting_source(Some(Arc::clone(&terminal)));
    assert_eq!(opens.load(Ordering::SeqCst), 0);
    let first = source.terminal().expect("a terminal");
    let clone = source.clone();
    let second = clone.terminal().expect("a terminal");
    assert!(Arc::ptr_eq(&first, &second));
    first.notify("one");
    assert_eq!(terminal.lines(), ["one"]);
    assert_eq!(opens.load(Ordering::SeqCst), 1);
}

// A failed open is kept: the source does not try again in the same run.
#[test]
fn test_failed_open_is_kept() {
    let (source, opens) = counting_source(None);
    assert!(source.terminal().is_none());
    assert!(source.clone().terminal().is_none());
    assert_eq!(opens.load(Ordering::SeqCst), 1);
}

// A source with no open function has no terminal.
#[test]
fn test_none_has_no_terminal() {
    let source = TerminalSource::none();
    assert!(source.terminal().is_none());
    assert_eq!(
        format!("{source:?}"),
        "TerminalSource { open: false, opened: Some(false) }"
    );
}

// The drop of the last clone closes the terminal that the source opened,
// one time. A clone that is alive keeps the terminal open. A source that
// opened nothing closes nothing.
#[test]
fn test_last_drop_closes_the_opened_terminal_once() {
    let terminal = Arc::new(Recording::default());
    let (source, _) = counting_source(Some(Arc::clone(&terminal)));
    assert_eq!(
        format!("{source:?}"),
        "TerminalSource { open: true, opened: None }"
    );
    drop(source.terminal());
    let clone = source.clone();
    drop(source);
    assert_eq!(terminal.closes(), 0);
    drop(clone);
    assert_eq!(terminal.closes(), 1);

    let unused = Arc::new(Recording::default());
    let (source, opens) = counting_source(Some(Arc::clone(&unused)));
    drop(source);
    assert_eq!(opens.load(Ordering::SeqCst), 0);
    assert_eq!(unused.closes(), 0);
}
