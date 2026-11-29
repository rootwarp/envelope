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
//! - `request-secret`, `request-public` and `confirm`: the answer is `fail`
//!   for now. A later step reads the value with no echo, and answers a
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
        _prompt: &str,
        _secret: bool,
    ) -> Result<Secret<String>, UiFailed> {
        // The read with no echo is not here yet. A secret must not show on
        // the terminal, so the UI asks for nothing.
        Err(UiFailed)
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

    // A value and a confirmation get fail, and the UI reads nothing and
    // writes nothing on the terminal.
    #[test]
    fn test_value_and_confirm_fail_with_no_terminal_use() {
        let (ui, terminal) = ui();
        assert!(ui.request_value("envtest", "PIN:", true).is_err());
        assert!(ui.request_value("envtest", "name:", false).is_err());
        assert_eq!(ui.confirm("envtest", "insert", "yes", "no"), Err(UiFailed));
        assert_eq!(terminal.reads(), 0);
        assert!(terminal.lines().is_empty());
    }
}
