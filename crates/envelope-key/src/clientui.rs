//! The plugin UI of Envelope on the terminal of the user.
//!
//! The Go source is `ClientUI` of `internal/key/clientui.go`. The set gives
//! each plugin attempt a [`TerminalUi`] on the terminal of the run:
//!
//! - `msg`: the terminal shows the message of the plugin, and the client
//!   answers `ok`. Go `displayMessage`.
//! - The wait notice: after 5 seconds with no answer of the plugin, the
//!   terminal shows `waiting on age-plugin-<name>...`. Go `waitTimer`. The
//!   Go notice needs the terminal of the attempt, and each Go attempt opens
//!   the terminal before the plugin starts. A [`TerminalUi`] always has its
//!   terminal, so the notice comes for each read that waits.
//! - `request-secret` and `request-public`: the terminal shows the prompt
//!   of the plugin and reads one line, with no echo for `request-secret`.
//!   The client answers `ok` with the line. A failed read gives `fail`, as
//!   in Go. A prompt that the cancel flag of the run stopped is a failed
//!   read. Go `requestValue`.
//! - `confirm`: the answer is `fail` for now. A later step answers a
//!   confirmation with the policy of Go.

use std::sync::Arc;

use envelope_age::Secret;
use envelope_age::plugin::{ClientUi, UiFailed};

use crate::terminal::Terminal;

/// The text of the wait notice before and after the plugin name. Go
/// `waitTimer`.
const WAIT_NOTICE: [&str; 2] = ["waiting on age-plugin-", "..."];

/// The plugin UI of one attempt, on the terminal of the run.
pub(crate) struct TerminalUi {
    terminal: Arc<dyn Terminal>,
}

impl TerminalUi {
    /// The UI on `terminal`.
    pub(crate) fn new(terminal: Arc<dyn Terminal>) -> TerminalUi {
        TerminalUi { terminal }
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

    fn confirm(&self, _name: &str, _prompt: &str, _yes: &str, _no: &str) -> Result<bool, UiFailed> {
        Err(UiFailed)
    }

    fn wait_timer(&self, name: &str) {
        let [before, after] = WAIT_NOTICE;
        self.terminal.notify(&format!("{before}{name}{after}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::terminal::tests::Recording;

    fn ui() -> (TerminalUi, Arc<Recording>) {
        let terminal = Arc::new(Recording::default());
        (
            TerminalUi::new(Arc::clone(&terminal) as Arc<dyn Terminal>),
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
        let ui = TerminalUi::new(Arc::clone(&terminal) as Arc<dyn Terminal>);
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

    // A confirmation gets fail, and the UI reads nothing and writes
    // nothing on the terminal.
    #[test]
    fn test_confirm_fails_with_no_terminal_use() {
        let (ui, terminal) = ui();
        assert_eq!(ui.confirm("envtest", "insert", "yes", "no"), Err(UiFailed));
        assert_eq!(terminal.reads(), 0);
        assert!(terminal.lines().is_empty());
    }
}
