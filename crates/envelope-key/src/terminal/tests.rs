//! The tests of the terminal source, and the recording terminal of the
//! tests of this crate.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

/// A terminal that records each call. Each read gives the next reply, and
/// fails with no reply left. Go `recordingTerminal`.
#[derive(Debug, Default)]
pub(crate) struct Recording {
    lines: Mutex<Vec<String>>,
    reads: AtomicUsize,
    closes: AtomicUsize,
    /// The replies of the reads, in order.
    replies: Mutex<Vec<String>>,
    /// Each prompt and the secret flag of its read.
    prompts: Mutex<Vec<(String, bool)>>,
    /// The text on the terminal: each prompt, each line of a notice, and
    /// each reply that is not a secret.
    out: Mutex<String>,
}

impl Recording {
    /// A terminal that gives `replies` to the reads, in order.
    pub(crate) fn with_replies(replies: &[&str]) -> Recording {
        Recording {
            replies: Mutex::new(replies.iter().rev().map(|r| (*r).to_owned()).collect()),
            ..Recording::default()
        }
    }

    /// Each prompt and the secret flag of its read, in order.
    pub(crate) fn prompts(&self) -> Vec<(String, bool)> {
        self.prompts.lock().expect("the lock").clone()
    }

    /// The text on the terminal.
    pub(crate) fn out(&self) -> String {
        self.out.lock().expect("the lock").clone()
    }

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
        self.out
            .lock()
            .expect("the lock")
            .push_str(&format!("{line}\n"));
    }

    fn read_line(&self, prompt: &str, secret: bool) -> io::Result<Secret<String>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.prompts
            .lock()
            .expect("the lock")
            .push((prompt.to_owned(), secret));
        self.out.lock().expect("the lock").push_str(prompt);
        let reply = self
            .replies
            .lock()
            .expect("the lock")
            .pop()
            .ok_or_else(|| io::Error::other("no read in this test"))?;
        if !secret {
            self.out
                .lock()
                .expect("the lock")
                .push_str(&format!("{reply}\n"));
        }
        Ok(Secret::new(reply))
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

// Go TestSecretReadLineNotRecorded: the recording terminal gives the
// secret to the caller only. The secret is in no prompt, no notice and no
// text on the terminal, and a failed read has no secret in its error.
#[test]
fn test_secret_read_line_not_recorded() {
    let hidden = "s3cret-value";
    let terminal = Recording::with_replies(&[hidden]);
    let line = terminal.read_line("PIN: ", true).expect("a reply");
    assert_eq!(line.expose(), hidden);
    terminal.notify("waiting");
    terminal.close().expect("close");
    assert_eq!(terminal.out(), "PIN: waiting\n");
    assert!(terminal.lines().iter().all(|line| !line.contains(hidden)));

    let error = terminal.read_line("PIN: ", true).expect_err("no reply");
    assert!(!error.to_string().contains(hidden));
    assert!(!terminal.out().contains(hidden));

    // A reply that is not a secret shows, as a terminal echoes it.
    let terminal = Recording::with_replies(&["alice"]);
    terminal.read_line("name: ", false).expect("a reply");
    assert_eq!(terminal.out(), "name: alice\n");
    assert_eq!(terminal.prompts(), [("name: ".to_owned(), false)]);
}
