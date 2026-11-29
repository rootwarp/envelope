//! The interface between the plugin client and the user.
//!
//! The Go source is `ClientUI` of `plugin/client.go` of `filippo.io/age`
//! v1.3.1. A plugin can send four commands that need the user: `msg`,
//! `request-secret`, `request-public` and `confirm`. The client gives each
//! one to a [`ClientUi`], and answers the plugin with the result:
//!
//! | Command | Call | Answer on success | Answer on [`UiFailed`] |
//! |---|---|---|---|
//! | `msg` | [`ClientUi::display_message`] | `ok` | `fail` |
//! | `request-secret`, `request-public` | [`ClientUi::request_value`] | `ok` with the value as the body | `fail` |
//! | `confirm` | [`ClientUi::confirm`] | `ok yes` or `ok no` | `fail` |
//!
//! The client also calls [`ClientUi::wait_timer`] from a timer thread if a
//! read of the plugin gives no command for 5 seconds.
//!
//! The client decodes the choices of a `confirm` before the call. A
//! `confirm` with a bad number of arguments or a choice that is not
//! canonical base64 stops the exchange with an error, as in Go.
//!
//! This module has no terminal code. [`NoUi`] answers `fail` to each
//! command. The crate `envelope-key` gives the policy of Envelope, and the
//! crate `envelope` gives the terminal.

use crate::Secret;

/// The answer `fail` of a [`ClientUi`]. Go discards the error of a UI
/// callback and answers `fail`, so the value holds no text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UiFailed;

/// The user side of the plugin protocol. Go `plugin.ClientUI`.
///
/// The client calls the functions on the thread of the unwrap, one at a
/// time. The trait needs [`Send`] and [`Sync`], so that an implementation
/// can also write a notice from a timer thread while the client waits on
/// the plugin.
pub trait ClientUi: Send + Sync {
    /// Shows `message` of the plugin `name`. Go `DisplayMessage`.
    ///
    /// # Errors
    ///
    /// [`UiFailed`] if the message cannot be shown. The client answers
    /// `fail`.
    fn display_message(&self, name: &str, message: &str) -> Result<(), UiFailed>;

    /// Asks the user for a value with `prompt`. The value is a secret if
    /// `secret` is true, for example a PIN. Go `RequestValue`.
    ///
    /// # Errors
    ///
    /// [`UiFailed`] if there is no value. The client answers `fail`.
    fn request_value(
        &self,
        name: &str,
        prompt: &str,
        secret: bool,
    ) -> Result<Secret<String>, UiFailed>;

    /// Asks the user to choose `yes` or `no` for `prompt`. `no` is empty if
    /// the plugin gave one choice only. Gives true for `yes`. Go `Confirm`.
    ///
    /// # Errors
    ///
    /// [`UiFailed`] if there is no choice. The client answers `fail`.
    fn confirm(&self, name: &str, prompt: &str, yes: &str, no: &str) -> Result<bool, UiFailed>;

    /// Tells the user that the client waits on the plugin `name`, for
    /// example for a touch of a hardware key. Go `WaitTimer`.
    ///
    /// The client calls this function on a timer thread, while it waits for
    /// the next command of the plugin. The call comes one time for each
    /// read that gives no command for 5 seconds. The default does nothing,
    /// as a Go `ClientUI` with no `WaitTimer`.
    fn wait_timer(&self, name: &str) {
        let _ = name;
    }
}

/// A [`ClientUi`] with no user. Each call gives [`UiFailed`], so the client
/// answers `fail` to each command of the user. The answers are the answers
/// of the Go binary with no terminal.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoUi;

impl ClientUi for NoUi {
    fn display_message(&self, _name: &str, _message: &str) -> Result<(), UiFailed> {
        Err(UiFailed)
    }

    fn request_value(
        &self,
        _name: &str,
        _prompt: &str,
        _secret: bool,
    ) -> Result<Secret<String>, UiFailed> {
        Err(UiFailed)
    }

    fn confirm(&self, _name: &str, _prompt: &str, _yes: &str, _no: &str) -> Result<bool, UiFailed> {
        Err(UiFailed)
    }
}
