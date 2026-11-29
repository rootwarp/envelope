//! The plugin UI of Envelope on the terminal of the user.
//!
//! The Go source is `ClientUI` of `internal/key/clientui.go`. The set gives
//! each plugin attempt a new [`TerminalUi`] on the terminal of the run. The
//! UI answers each of the four commands of the user, and none of its
//! answers depends on a missing callback (I-14):
//!
//! - `msg`: the terminal shows the message of the plugin, and the client
//!   answers `ok`. Go `displayMessage`.
//! - The wait notice: after 5 seconds with no answer of the plugin, the
//!   terminal shows `waiting on age-plugin-<name>...`. This notice is the
//!   only notice of a touch. Go `waitTimer`. The Go notice needs the
//!   terminal of the attempt, and each Go attempt opens the terminal before
//!   the plugin starts. A [`TerminalUi`] always has its terminal, so the
//!   notice comes for each read that waits.
//! - `request-secret` and `request-public`: the terminal shows the prompt
//!   of the plugin and reads one line, with no echo for `request-secret`.
//!   The client answers `ok` with the line. A failed read gives `fail`, as
//!   in Go. A prompt that the cancel flag of the run stopped is a failed
//!   read. Go `requestValue`.
//! - `confirm`, for example a request to insert a key: the answer is `ok
//!   yes` or `ok no`, never `fail`. Go `confirm`:
//!   1. If more identities of the set are untried, the terminal shows
//!      `<prompt> (<yes> / <no>)` and the answer is no. Thus an absent key
//!      does not block the next identity. With one choice only, the
//!      terminal shows the prompt alone.
//!   2. On the last identity, the terminal shows the prompt and the answer
//!      is yes. Before the answer of rounds 2 and 3, the UI pauses for
//!      [`INSERT_RETRY_DELAY`].
//!   3. After [`INSERT_ROUND_CAP`] answers yes, the answer is no, with no
//!      notice. The set then joins [`Error::InsertRounds`] into the error
//!      of the attempt.
//!
//! The client decodes the two choices of a `confirm` from base64 with no
//! padding before the call, and writes the answer (`envelope_age::plugin`).

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use envelope_age::Secret;
use envelope_age::plugin::{ClientUi, UiFailed};

#[cfg(doc)]
use crate::error::Error;
use crate::terminal::Terminal;

/// The number of times that the UI of one attempt answers yes to a
/// confirmation. The next answer is no, not fail. Go `InsertRoundCap`.
pub(crate) const INSERT_ROUND_CAP: usize = 3;

/// The pause before the answer yes of each round after the first. Go
/// `insertRetryDelay`.
pub(crate) const INSERT_RETRY_DELAY: Duration = Duration::from_secs(1);

/// The text of the wait notice before and after the plugin name. Go
/// `waitTimer`.
const WAIT_NOTICE: [&str; 2] = ["waiting on age-plugin-", "..."];

/// The function that pauses a confirmation for a duration. A test can
/// give a function that only records the duration.
pub(crate) type Pause = Arc<dyn Fn(Duration) + Send + Sync>;

/// The plugin UI of one attempt, on the terminal of the run.
pub(crate) struct TerminalUi {
    terminal: Arc<dyn Terminal>,
    /// Tells if more identities of the set come after this attempt. Go
    /// `attemptInfo.moreUntried`.
    more_untried: bool,
    pause: Pause,
    /// The confirmation state of the attempt. The client calls `confirm` on
    /// the thread of the unwrap only, and the set reads the state after
    /// the unwrap.
    rounds: Mutex<Rounds>,
}

/// The confirmation state of one attempt. Go `rounds` and `hitCap`.
#[derive(Debug, Default)]
struct Rounds {
    /// The number of answers yes.
    yes: usize,
    /// Tells if the UI answered no because of the cap.
    gave_up: bool,
}

impl TerminalUi {
    /// The UI of one attempt on `terminal`. `more_untried` tells if more
    /// identities of the set come after this attempt. Go `beginAttempt`.
    pub(crate) fn new(terminal: Arc<dyn Terminal>, more_untried: bool) -> TerminalUi {
        TerminalUi {
            terminal,
            more_untried,
            pause: Arc::new(std::thread::sleep),
            rounds: Mutex::new(Rounds::default()),
        }
    }

    /// The UI with `pause` in place of the sleep of the back-off.
    #[must_use]
    pub(crate) fn with_pause(mut self, pause: Pause) -> TerminalUi {
        self.pause = pause;
        self
    }

    /// Tells if the UI answered no to a confirmation because of the cap.
    /// Go `endAttempt`.
    pub(crate) fn gave_up(&self) -> bool {
        self.rounds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .gave_up
    }
}

impl ClientUi for TerminalUi {
    fn display_message(&self, _name: &str, message: &str) -> Result<(), UiFailed> {
        self.terminal.notify(message);
        Ok(())
    }

    fn request_value(
        &self,
        _name: &str,
        prompt: &str,
        secret: bool,
    ) -> Result<Secret<String>, UiFailed> {
        // Go requestValue. The value goes only to the client, which writes
        // it as the body of the answer ok. The error of the read can tell
        // nothing to the plugin, so the answer is fail.
        self.terminal
            .read_line(prompt, secret)
            .map_err(|_| UiFailed)
    }

    fn confirm(&self, _name: &str, prompt: &str, yes: &str, no: &str) -> Result<bool, UiFailed> {
        if self.more_untried {
            // The skip: the next identity can be the key that is present.
            if no.is_empty() {
                self.terminal.notify(prompt);
            } else {
                self.terminal.notify(&format!("{prompt} ({yes} / {no})"));
            }
            return Ok(false);
        }
        // The client calls confirm on one thread, one call at a time, so
        // the lock has no other user during the pause.
        let mut rounds = self.rounds.lock().unwrap_or_else(PoisonError::into_inner);
        if rounds.yes >= INSERT_ROUND_CAP {
            rounds.gave_up = true;
            return Ok(false);
        }
        self.terminal.notify(prompt);
        // A back-off only. The cap is the bound, so the first round does
        // not wait.
        if rounds.yes > 0 {
            (self.pause)(INSERT_RETRY_DELAY);
        }
        rounds.yes += 1;
        Ok(true)
    }

    fn wait_timer(&self, name: &str) {
        let [before, after] = WAIT_NOTICE;
        self.terminal.notify(&format!("{before}{name}{after}"));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::terminal::tests::Recording;

    fn ui() -> (TerminalUi, Arc<Recording>) {
        let terminal = Arc::new(Recording::default());
        (
            TerminalUi::new(Arc::clone(&terminal) as Arc<dyn Terminal>, false),
            terminal,
        )
    }

    // Go displayMessage: the message of the plugin, as the plugin sent it,
    // on the terminal, and the answer ok.
    #[test]
    fn test_message_goes_to_the_terminal() {
        let (ui, terminal) = ui();
        assert_eq!(ui.display_message("envtest", "touch the key"), Ok(()));
        assert_eq!(terminal.lines(), ["touch the key"]);
    }

    // Go waitTimer: the exact text with the plugin name.
    #[test]
    fn test_wait_notice_is_the_go_text() {
        let (ui, terminal) = ui();
        ui.wait_timer("envtest");
        assert_eq!(terminal.lines(), ["waiting on age-plugin-envtest..."]);
    }

    // Go requestValue: the UI reads the value on the terminal with the
    // prompt of the plugin as it is, and the secret flag of the request.
    // The value goes only to the caller.
    #[test]
    fn test_value_is_read_on_the_terminal() {
        let terminal = Arc::new(Recording::with_replies(&["424242", "alice"]));
        let ui = TerminalUi::new(Arc::clone(&terminal) as Arc<dyn Terminal>, false);
        let pin = ui
            .request_value("envtest", "enter PIN", true)
            .expect("a PIN");
        assert_eq!(pin.expose(), "424242");
        let name = ui.request_value("envtest", "name:", false).expect("a name");
        assert_eq!(name.expose(), "alice");
        assert_eq!(
            terminal.prompts(),
            [("enter PIN".to_owned(), true), ("name:".to_owned(), false)]
        );
        assert!(!terminal.out().contains("424242"), "{}", terminal.out());
        assert!(terminal.lines().is_empty());
    }

    // A failed read, for example a prompt that the cancel flag stopped,
    // gives fail. The next cancel check of the set gives the cancel.
    #[test]
    fn test_failed_read_gives_fail() {
        let (ui, terminal) = ui();
        assert_eq!(
            ui.request_value("envtest", "enter PIN", true).map(|_| ()),
            Err(UiFailed)
        );
        assert_eq!(
            ui.request_value("envtest", "name:", false).map(|_| ()),
            Err(UiFailed)
        );
        assert_eq!(terminal.reads(), 2);
    }

    /// The prompt and the two choices of the insert confirmation of the
    /// fake plugin. Go `fakeplugin` `ModeInsertForever`.
    const INSERT: [&str; 3] = ["insert the card", "plugged in", "skip"];

    /// Each pause of a UI: the duration, and the number of notices on the
    /// terminal before the pause.
    type Pauses = Arc<Mutex<Vec<(Duration, usize)>>>;

    /// A UI of an attempt with `more_untried`, with a pause that records
    /// in [`Pauses`].
    fn confirm_ui(more_untried: bool) -> (TerminalUi, Arc<Recording>, Pauses) {
        let terminal = Arc::new(Recording::default());
        let pauses = Arc::new(Mutex::new(Vec::new()));
        let (seen, lines) = (Arc::clone(&pauses), Arc::clone(&terminal));
        let ui = TerminalUi::new(Arc::clone(&terminal) as Arc<dyn Terminal>, more_untried)
            .with_pause(Arc::new(move |duration| {
                seen.lock()
                    .expect("the lock")
                    .push((duration, lines.lines().len()));
            }));
        (ui, terminal, pauses)
    }

    fn confirm(ui: &TerminalUi, no: &str) -> Result<bool, UiFailed> {
        let [prompt, yes, _] = INSERT;
        ui.confirm("envtest", prompt, yes, no)
    }

    // Go TestClientUIMoreUntriedOffersSkip: with more identities untried,
    // the UI shows the prompt with the two choices and answers no, so the
    // next identity is tried. Each confirmation gets the same answer: the
    // cap does not apply, and the UI never pauses.
    #[test]
    fn test_more_untried_offers_skip_and_answers_no() {
        let (ui, terminal, pauses) = confirm_ui(true);
        for _ in 0..5 {
            assert_eq!(confirm(&ui, "skip"), Ok(false));
        }
        assert_eq!(
            terminal.lines(),
            vec!["insert the card (plugged in / skip)"; 5]
        );
        assert!(pauses.lock().expect("the lock").is_empty());
        assert!(!ui.gave_up());
        assert_eq!(terminal.reads(), 0);
    }

    // Go confirmLine: a plugin that gives one choice only gets the prompt
    // alone, also with more identities untried.
    #[test]
    fn test_more_untried_with_one_choice_shows_the_prompt_alone() {
        let (ui, terminal, _) = confirm_ui(true);
        assert_eq!(confirm(&ui, ""), Ok(false));
        assert_eq!(terminal.lines(), ["insert the card"]);
    }

    // Go TestClientUIInsertForever: on the last identity, the UI shows the
    // prompt with no choices and answers yes three times. It pauses one
    // second after the notice of rounds 2 and 3, before the answer. The
    // fourth confirmation gets no, not fail, with no notice, and the UI
    // records that it gave up. Each later confirmation also gets no.
    #[test]
    fn test_last_identity_answers_yes_three_times_then_no() {
        let (ui, terminal, pauses) = confirm_ui(false);
        let mut answers = Vec::new();
        for round in 0..INSERT_ROUND_CAP {
            answers.push(confirm(&ui, "skip"));
            assert!(!ui.gave_up(), "gave up at round {round}");
        }
        answers.push(confirm(&ui, "skip"));
        assert!(ui.gave_up());
        answers.push(confirm(&ui, "skip"));
        assert_eq!(
            answers,
            [Ok(true), Ok(true), Ok(true), Ok(false), Ok(false)]
        );
        assert_eq!(terminal.lines(), vec!["insert the card"; 3]);
        assert_eq!(
            *pauses.lock().expect("the lock"),
            [(INSERT_RETRY_DELAY, 2), (INSERT_RETRY_DELAY, 3)]
        );
        assert_eq!(INSERT_RETRY_DELAY, Duration::from_secs(1));
        assert_eq!(terminal.reads(), 0);
    }

    // The default pause of a UI is a real sleep of the delay.
    #[test]
    fn test_default_pause_sleeps() {
        let ui = TerminalUi::new(Arc::new(Recording::default()) as Arc<dyn Terminal>, false);
        let start = std::time::Instant::now();
        (ui.pause)(Duration::from_millis(20));
        assert!(start.elapsed() >= Duration::from_millis(20));
    }
}
