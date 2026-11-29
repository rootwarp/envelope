//! The client side of the plugin protocol: the state machine `recipient-v1`.
//!
//! The Go source is `Recipient.WrapWithLabels` and `writeGrease` of
//! `plugin/client.go` of `filippo.io/age` v1.3.1. A [`PluginRecipient`]
//! starts the plugin `age-plugin-<name>` through a [`Transport`] for each
//! wrap. The exchange has two phases:
//!
//! 1. The client sends `add-recipient <recipient>`, a grease stanza two
//!    times in three, `wrap-file-key` with the file key as the body,
//!    `extension-labels` and `done`.
//! 2. The plugin sends its commands until `done`. The client answers `ok`
//!    to each `recipient-stanza 0 <type> <args>`, to one `labels` and to
//!    `error`. It answers `fail` to `msg`, `request-secret`,
//!    `request-public` and `confirm`. It answers `unsupported` to each
//!    other command, for example the grease of the plugin.
//!
//! The answer `fail` is the answer of the Go library with no UI callback.
//! The Go binary is different: it gives the client a UI
//! (`key.NewClientUI`). With a terminal, that UI shows a `msg` and answers
//! `ok`, asks for the value of a `request-*`, and answers a `confirm`.
//! After 5 seconds with no answer of the plugin, it also writes `waiting on
//! age-plugin-<name>...`. This client has no UI yet. Thus a plugin that
//! asks for input in a wrap fails here (known-differences.md). The plugin
//! of the hardware key of Envelope sends none of these commands in a wrap.
//!
//! The client never sends `add-identity` (FR-YK-05, I-10). A wrap needs no
//! card, so it has no prompt and counts no interaction (budget rule D2 of
//! the architecture of the hardware identity).
//!
//! The client closes the connection after each wrap and ignores the result
//! of the close, as the deferred `Close` of Go does. A read that blocks on
//! the plugin does not return on a signal. The plugin is in the process
//! group of Envelope, so a Ctrl-C of the terminal also stops it, and its
//! exit ends the read.

use core::fmt;
use std::io::{BufRead, BufReader, Write};
use std::sync::Arc;

use crate::encrypt::Recipient;
use crate::error::{ChannelError, EncryptError, PluginClass, PluginError, PluginKeyError};
use crate::format::Stanza;
use crate::plugin::{Phase, StanzaReader, StanzaWriter, Transport, parse_recipient};
use crate::primitives::FileKey;

/// The number of grease arguments and the length of a grease body are
/// below these limits, as in Go.
const GREASE_ARGS_MAX: u64 = 3;
const GREASE_ARG_LIMIT: u64 = 100;
const GREASE_BODY_LIMIT: u64 = 100;

/// A recipient `age1<name>1…` that a plugin wraps to. Go `plugin.Recipient`.
///
/// The recipient keeps its string as the operator gave it, after the trim.
/// It gives that string to the plugin in `add-recipient`. The string is
/// public, so the `Debug` output shows it.
pub struct PluginRecipient {
    name: String,
    encoding: String,
    transport: Arc<dyn Transport>,
}

impl PluginRecipient {
    /// Makes the recipient of the string `s`. Each wrap starts the plugin
    /// through `transport`. Go `plugin.NewRecipient`. No plugin starts
    /// here.
    ///
    /// # Errors
    ///
    /// The errors of [`parse_recipient`] for a string that is not a plugin
    /// recipient.
    pub fn new(s: &str, transport: Arc<dyn Transport>) -> Result<PluginRecipient, PluginKeyError> {
        let (name, _) = parse_recipient(s)?;
        Ok(PluginRecipient {
            name,
            encoding: s.to_owned(),
            transport,
        })
    }

    /// Gives the plugin name: the binary is `age-plugin-<name>`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Gives the recipient string.
    pub fn as_str(&self) -> &str {
        &self.encoding
    }

    /// Wraps `file_key` with the grease of `grease`.
    fn wrap_with(
        &self,
        file_key: &FileKey,
        grease: &mut dyn Draw,
    ) -> Result<(Vec<Stanza>, Vec<String>), PluginError> {
        let mut connection = self.transport.spawn(&self.name, Phase::Recipient)?;
        let result = {
            let (from_plugin, to_plugin) = connection.streams();
            let mut exchange = Exchange {
                name: &self.name,
                reader: StanzaReader::new(BufReader::new(from_plugin)),
                writer: StanzaWriter::new(to_plugin),
            };
            exchange.recipient_v1(&self.encoding, file_key, grease)
        };
        // Go defers Close and drops its error. The plugin gave its answer.
        let _ = connection.close();
        result
    }
}

impl Recipient for PluginRecipient {
    fn wrap(&self, file_key: &FileKey) -> Result<(Vec<Stanza>, Vec<String>), EncryptError> {
        self.wrap_with(file_key, &mut SystemDraw)
            .map_err(EncryptError::Plugin)
    }
}

impl fmt::Debug for PluginRecipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginRecipient")
            .field("name", &self.name)
            .field("encoding", &self.encoding)
            .finish_non_exhaustive()
    }
}

/// A source of random numbers for the grease. The numbers are not secret.
pub(crate) trait Draw {
    /// Gives a random number, or `None` if the random source failed.
    fn draw(&mut self) -> Option<u64>;
}

/// The random source of the system (AD-15).
struct SystemDraw;

impl Draw for SystemDraw {
    fn draw(&mut self) -> Option<u64> {
        let mut bytes = [0u8; 8];
        getrandom::fill(&mut bytes).ok()?;
        Some(u64::from_le_bytes(bytes))
    }
}

/// Gives a grease stanza, or `None` for no grease. Go `writeGrease`:
///
/// - No grease one time in three.
/// - The type is `grease-<hex>` of a random non-negative number.
/// - Zero to two arguments, each a number below 100. The limit is drawn
///   again before each argument, as in Go.
/// - One time in two, a random body of 0 to 99 bytes.
///
/// If the random source fails, the client sends no grease. A grease stanza
/// is not part of the result, so the wrap stays correct.
pub(crate) fn grease(draw: &mut dyn Draw) -> Option<Stanza> {
    let mut below = |n: u64| draw.draw().map(|value| value % n);
    if below(3)? == 0 {
        return None;
    }
    let tag = format!("grease-{:x}", draw.draw()? >> 1);
    let mut args = Vec::new();
    while (args.len() as u64) < draw.draw()? % GREASE_ARGS_MAX {
        args.push((draw.draw()? % GREASE_ARG_LIMIT).to_string());
    }
    let mut body = Vec::new();
    if draw.draw()? % 2 == 0 {
        let len = draw.draw()? % GREASE_BODY_LIMIT;
        for _ in 0..len {
            body.push(draw.draw()?.to_le_bytes()[0]);
        }
    }
    Some(Stanza { tag, args, body })
}

/// One exchange with a plugin.
struct Exchange<'a, R, W> {
    name: &'a str,
    reader: StanzaReader<R>,
    writer: StanzaWriter<W>,
}

impl<R: BufRead, W: Write> Exchange<'_, R, W> {
    /// The state machine `recipient-v1` of the client. Gives the stanzas
    /// and the labels of the plugin.
    fn recipient_v1(
        &mut self,
        recipient: &str,
        file_key: &FileKey,
        grease_draw: &mut dyn Draw,
    ) -> Result<(Vec<Stanza>, Vec<String>), PluginError> {
        self.write("add-recipient", &[recipient], &[])?;
        if let Some(stanza) = grease(grease_draw) {
            self.writer
                .write_stanza(&stanza)
                .map_err(|error| self.protocol(&error))?;
        }
        self.write("wrap-file-key", &[], file_key.as_bytes())?;
        self.write("extension-labels", &[], &[])?;
        self.write("done", &[], &[])?;

        let mut stanzas = Vec::new();
        let mut labels: Option<Vec<String>> = None;
        loop {
            let stanza = self
                .reader
                .read_stanza()
                .map_err(|error| self.protocol(&error))?;
            match stanza.tag.as_str() {
                "recipient-stanza" => {
                    stanzas.push(self.recipient_stanza(stanza)?);
                    self.write("ok", &[], &[])?;
                }
                "labels" => {
                    if labels.is_some() {
                        return Err(self.failed("repeated labels stanza"));
                    }
                    labels = Some(stanza.args);
                    self.write("ok", &[], &[])?;
                }
                "error" => {
                    self.write("ok", &[], &[])?;
                    return Err(self.failed(&String::from_utf8_lossy(&stanza.body)));
                }
                "done" => break,
                // No UI yet: the answers of Go with no UI callback, not the
                // answers of the Go binary (see the module documentation).
                "msg" | "request-secret" | "request-public" => self.write("fail", &[], &[])?,
                "confirm" => {
                    if !(1..=2).contains(&stanza.args.len()) {
                        return Err(
                            self.failed("malformed confirm stanza: unexpected number of arguments")
                        );
                    }
                    self.write("fail", &[], &[])?;
                }
                _ => self.write("unsupported", &[], &[])?,
            }
        }
        if stanzas.is_empty() {
            return Err(self.failed("received zero recipient stanzas"));
        }
        Ok((stanzas, labels.unwrap_or_default()))
    }

    /// Gives the stanza of a `recipient-stanza` command, with the checks of
    /// Go. The index is a decimal number, as Go `strconv.Atoi` reads it, and
    /// it must be 0, because the client sends one file key.
    fn recipient_stanza(&self, stanza: Stanza) -> Result<Stanza, PluginError> {
        let Stanza { mut args, body, .. } = stanza;
        if args.len() < 2 {
            return Err(self.failed("malformed recipient stanza: unexpected argument count"));
        }
        let index: i64 = args[0]
            .parse()
            .map_err(|_| self.failed("malformed recipient stanza: invalid index"))?;
        if index != 0 {
            return Err(self.failed("malformed recipient stanza: unexpected index"));
        }
        let rest = args.split_off(2);
        let tag = args.swap_remove(1);
        Ok(Stanza {
            tag,
            args: rest,
            body,
        })
    }

    /// Writes one command to the plugin.
    fn write(&mut self, command: &str, args: &[&str], body: &[u8]) -> Result<(), PluginError> {
        self.writer
            .write_command(command, args, body)
            .map_err(|error| self.protocol(&error))
    }

    /// The error of a read or a write that failed: the plugin did not follow
    /// the protocol.
    fn protocol(&self, error: &ChannelError) -> PluginError {
        PluginError::new(PluginClass::Protocol, self.name, &error.to_string())
    }

    /// The error of an `error` command, or of an answer that the client
    /// refuses.
    fn failed(&self, text: &str) -> PluginError {
        PluginError::new(PluginClass::Failed, self.name, text)
    }
}

#[cfg(test)]
mod tests;
