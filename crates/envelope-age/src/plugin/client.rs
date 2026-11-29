//! The client side of the plugin protocol: the state machines
//! `recipient-v1` and `identity-v1`.
//!
//! The Go source is `Recipient.WrapWithLabels`, `Identity.Unwrap`,
//! `ClientUI.handle` and `writeGrease` of `plugin/client.go` of
//! `filippo.io/age` v1.3.1. Each wrap and each unwrap starts the plugin
//! `age-plugin-<name>` through a [`Transport`] one time. The exchange has
//! two phases.
//!
//! A wrap of a [`PluginRecipient`]:
//!
//! 1. The client sends `add-recipient <recipient>`, a grease stanza two
//!    times in three, `wrap-file-key` with the file key as the body,
//!    `extension-labels` and `done`.
//! 2. The plugin sends its commands until `done`. The client answers `ok`
//!    to each `recipient-stanza 0 <type> <args>`, to one `labels` and to
//!    `error`.
//!
//! An unwrap of a [`PluginIdentity`]:
//!
//! 1. The client sends `add-identity <identity>`, a grease stanza two times
//!    in three, one `recipient-stanza 0 <type> <args>` for each stanza of
//!    the header, with the body of the stanza, and `done`.
//! 2. The plugin sends its commands until `done`. The client answers `ok`
//!    to one `file-key 0` and to `error`. With no file key, the identity
//!    matches no stanza.
//!
//! In the two phases, the client gives `msg`, `request-secret`,
//! `request-public` and `confirm` to a [`ClientUi`] (see the module `ui`).
//! It answers `unsupported` to each other command, for example the grease
//! of the plugin. A wrap needs no card, so a [`PluginRecipient`] has the UI
//! [`NoUi`], which answers `fail`. It counts no interaction (budget rule D2
//! of the architecture of the hardware identity). The client never sends
//! `add-identity` in a wrap (FR-YK-05, I-10).
//!
//! Each read of the plugin has a timer thread, as Go `readStanza`. If the
//! read gives no command for 5 seconds, the thread calls
//! [`ClientUi::wait_timer`] one time. The UI of Envelope then writes
//! `waiting on age-plugin-<name>...` on the terminal.
//!
//! Each error has the prefix `<name> plugin: `, as in Go. The client closes
//! the connection after each exchange and ignores the result of the close,
//! as the deferred `Close` of Go does. A read that blocks on the plugin does
//! not return on a signal. The plugin is in the process group of Envelope,
//! so a Ctrl-C of the terminal also stops it, and its exit ends the read.
//! The stdout of the process transport of the crate `envelope` also gives
//! the end of the stream at a cancel, and the transport stops the plugin.
//! Thus a signal to Envelope only ends the read in the same way.
//!
//! The identity string is a [`Secret`]. Only the `add-identity` stanza
//! holds it, and the [`StanzaWriter`] clears its buffer. The client reads
//! the stdout of the plugin through a buffer that it clears: each byte is
//! cleared when the [`StanzaReader`] consumes it, and the full buffer on
//! drop. The file key of the plugin goes from the stanza body into a
//! [`FileKey`], and the stanza clears its body on drop.

use core::fmt;
use std::io::{BufRead, Write};
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use crate::Secret;
use crate::decrypt::Identity;
use crate::encrypt::Recipient;
use crate::error::{
    ChannelError, EncryptError, InvalidStanza, PluginClass, PluginError, PluginKeyError,
    UnwrapError,
};
use crate::format::{self, Stanza};
use crate::plugin::channel::SecretBufReader;
use crate::plugin::{
    ClientUi, NoUi, Phase, StanzaReader, StanzaWriter, Transport, parse_identity, parse_recipient,
};
use crate::primitives::{FILE_KEY_SIZE, FileKey};

/// The number of grease arguments and the length of a grease body are
/// below these limits, as in Go.
const GREASE_ARGS_MAX: u64 = 3;
const GREASE_ARG_LIMIT: u64 = 100;
const GREASE_BODY_LIMIT: u64 = 100;

/// The time that a read of the plugin waits before the client calls
/// [`ClientUi::wait_timer`]. Go `readStanza` uses 5 seconds.
pub(crate) const WAIT_NOTICE: Duration = Duration::from_secs(5);

/// A recipient `age1<name>1…` that a plugin wraps to. Go `plugin.Recipient`.
///
/// The recipient keeps its string as the operator gave it, after the trim.
/// It gives that string to the plugin in `add-recipient`. The string is
/// public, so the `Debug` output shows it.
pub struct PluginRecipient {
    name: String,
    encoding: String,
    transport: Arc<dyn Transport>,
    /// The time of a read with no command before the wait notice: always
    /// [`WAIT_NOTICE`], except in a test.
    wait: Duration,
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
            wait: WAIT_NOTICE,
        })
    }

    /// The recipient with the wait `wait` before the wait notice, so that a
    /// test of a slow plugin does not wait 5 seconds.
    #[cfg(test)]
    pub(crate) fn with_wait(self, wait: Duration) -> PluginRecipient {
        PluginRecipient { wait, ..self }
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
                reader: StanzaReader::new(SecretBufReader::new(from_plugin)),
                writer: StanzaWriter::new(to_plugin),
                ui: &NoUi,
                wait: self.wait,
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

/// An identity `AGE-PLUGIN-<NAME>-1…` that a plugin unwraps with. Go
/// `plugin.Identity`.
///
/// The identity keeps its string as the operator gave it, in a [`Secret`].
/// It gives that string to the plugin in `add-identity`, and to nothing
/// else. The `Debug` output shows the plugin name only (I-17).
pub struct PluginIdentity {
    name: String,
    encoding: Secret<String>,
    transport: Arc<dyn Transport>,
    ui: Arc<dyn ClientUi>,
}

impl PluginIdentity {
    /// Makes the identity of the string `s`. Each unwrap starts the plugin
    /// through `transport`, and gives the commands of the user to `ui`. Go
    /// `plugin.NewIdentity`. No plugin starts here.
    ///
    /// # Errors
    ///
    /// The errors of [`parse_identity`] for a string that is not a plugin
    /// identity. The error holds no part of the string.
    pub fn new(
        s: &str,
        transport: Arc<dyn Transport>,
        ui: Arc<dyn ClientUi>,
    ) -> Result<PluginIdentity, PluginKeyError> {
        let (name, _) = parse_identity(s)?;
        Ok(PluginIdentity {
            name,
            encoding: Secret::new(s.to_owned()),
            transport,
            ui,
        })
    }

    /// Gives the plugin name in lower case: the binary is
    /// `age-plugin-<name>`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Unwraps the file key of `stanzas` with the grease of `grease`.
    fn unwrap_with(
        &self,
        stanzas: &[Stanza],
        grease: &mut dyn Draw,
    ) -> Result<FileKey, UnwrapError> {
        let mut connection = self
            .transport
            .spawn(&self.name, Phase::Identity)
            .map_err(UnwrapError::Plugin)?;
        let result = {
            let (from_plugin, to_plugin) = connection.streams();
            let mut exchange = Exchange {
                name: &self.name,
                reader: StanzaReader::new(SecretBufReader::new(from_plugin)),
                writer: StanzaWriter::new(to_plugin),
                ui: self.ui.as_ref(),
                wait: WAIT_NOTICE,
            };
            exchange.identity_v1(self.encoding.expose(), stanzas, grease)
        };
        // Go defers Close and drops its error. The plugin gave its answer.
        let _ = connection.close();
        let Some(body) = result.map_err(UnwrapError::Plugin)? else {
            return Err(UnwrapError::NoMatch);
        };
        // Go gives a key of each length to the header MAC, and the MAC
        // check fails for a key that is not 16 bytes.
        let key: &[u8; FILE_KEY_SIZE] = body
            .expose()
            .as_slice()
            .try_into()
            .map_err(|_| UnwrapError::Invalid(InvalidStanza::PluginFileKeySize))?;
        Ok(FileKey::new(key))
    }
}

impl Identity for PluginIdentity {
    fn unwrap(&self, stanzas: &[Stanza]) -> Result<FileKey, UnwrapError> {
        self.unwrap_with(stanzas, &mut SystemDraw)
    }
}

impl fmt::Debug for PluginIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginIdentity")
            .field("name", &self.name)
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
/// is not part of the result, so the exchange stays correct.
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
    ui: &'a dyn ClientUi,
    /// The time of a read with no command before the wait notice.
    wait: Duration,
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
        self.write_grease(grease_draw)?;
        self.write("wrap-file-key", &[], file_key.as_bytes())?;
        self.write("extension-labels", &[], &[])?;
        self.write("done", &[], &[])?;

        let mut stanzas = Vec::new();
        let mut labels: Option<Vec<String>> = None;
        loop {
            let mut stanza = self.read()?;
            match stanza.tag.as_str() {
                "recipient-stanza" => {
                    stanzas.push(self.recipient_stanza(&mut stanza)?);
                    self.write("ok", &[], &[])?;
                }
                "labels" => {
                    if labels.is_some() {
                        return Err(self.failed("repeated labels stanza"));
                    }
                    labels = Some(core::mem::take(&mut stanza.args));
                    self.write("ok", &[], &[])?;
                }
                "error" => {
                    self.write("ok", &[], &[])?;
                    return Err(self.failed(&String::from_utf8_lossy(&stanza.body)));
                }
                "done" => break,
                _ => self.user_command(&stanza)?,
            }
        }
        if stanzas.is_empty() {
            return Err(self.failed("received zero recipient stanzas"));
        }
        Ok((stanzas, labels.unwrap_or_default()))
    }

    /// The state machine `identity-v1` of the client. Gives the body of the
    /// one `file-key 0` stanza, or `None` if the plugin sent no file key.
    ///
    /// Go keeps the body of a `file-key` stanza only if the body is not
    /// empty: an empty body is no file key, so a later `file-key` is not a
    /// duplicate. The client does the same.
    fn identity_v1(
        &mut self,
        identity: &str,
        stanzas: &[Stanza],
        grease_draw: &mut dyn Draw,
    ) -> Result<Option<Secret<Vec<u8>>>, PluginError> {
        self.write("add-identity", &[identity], &[])?;
        self.write_grease(grease_draw)?;
        for stanza in stanzas {
            let mut args = Vec::with_capacity(stanza.args.len() + 2);
            args.push("0");
            args.push(stanza.tag.as_str());
            args.extend(stanza.args.iter().map(String::as_str));
            self.write("recipient-stanza", &args, &stanza.body)?;
        }
        self.write("done", &[], &[])?;

        let mut file_key: Option<Secret<Vec<u8>>> = None;
        loop {
            let mut stanza = self.read()?;
            match stanza.tag.as_str() {
                "file-key" => {
                    self.check_file_key(&stanza)?;
                    if file_key.is_some() {
                        return Err(self.failed("received duplicated file-key stanza"));
                    }
                    if !stanza.body.is_empty() {
                        file_key = Some(Secret::new(core::mem::take(&mut stanza.body)));
                    }
                    self.write("ok", &[], &[])?;
                }
                "error" => {
                    self.write("ok", &[], &[])?;
                    return Err(self.failed(&String::from_utf8_lossy(&stanza.body)));
                }
                "done" => break,
                _ => self.user_command(&stanza)?,
            }
        }
        Ok(file_key)
    }

    /// Checks the arguments of a `file-key` stanza, as Go does: one
    /// argument, a decimal index that Go `strconv.Atoi` reads, and the
    /// index 0, because the client sends one file.
    fn check_file_key(&self, stanza: &Stanza) -> Result<(), PluginError> {
        let [index] = stanza.args.as_slice() else {
            return Err(self.failed("malformed file-key stanza: unexpected arguments count"));
        };
        let index: i64 = index
            .parse()
            .map_err(|_| self.failed("malformed file-key stanza: invalid index"))?;
        if index != 0 {
            return Err(self.failed("malformed file-key stanza: unexpected index"));
        }
        Ok(())
    }

    /// Answers a command that is not a command of the state machine. Go
    /// `ClientUI.handle`, and `unsupported` for each other command.
    ///
    /// # Errors
    ///
    /// The error of the write, and a [`PluginClass::Failed`] error for a
    /// `confirm` that Go refuses.
    fn user_command(&mut self, stanza: &Stanza) -> Result<(), PluginError> {
        let text = String::from_utf8_lossy(&stanza.body);
        match stanza.tag.as_str() {
            "msg" => match self.ui.display_message(self.name, &text) {
                Ok(()) => self.write("ok", &[], &[]),
                Err(_) => self.write("fail", &[], &[]),
            },
            "request-secret" | "request-public" => {
                let secret = stanza.tag == "request-secret";
                match self.ui.request_value(self.name, &text, secret) {
                    Ok(value) => self.write("ok", &[], value.expose().as_bytes()),
                    Err(_) => self.write("fail", &[], &[]),
                }
            }
            "confirm" => {
                let (yes, no) = self.confirm_choices(stanza)?;
                match self.ui.confirm(self.name, &text, &yes, &no) {
                    Ok(true) => self.write("ok", &["yes"], &[]),
                    Ok(false) => self.write("ok", &["no"], &[]),
                    Err(_) => self.write("fail", &[], &[]),
                }
            }
            _ => self.write("unsupported", &[], &[]),
        }
    }

    /// Gives the two choices of a `confirm` stanza: each argument is
    /// canonical base64 with no padding. The second choice is empty if
    /// there is no second argument.
    fn confirm_choices(&self, stanza: &Stanza) -> Result<(String, String), PluginError> {
        if !(1..=2).contains(&stanza.args.len()) {
            return Err(self.failed("malformed confirm stanza: unexpected number of arguments"));
        }
        let choice = |arg: &str, which: &str| {
            format::decode(arg.as_bytes())
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                .ok_or_else(|| {
                    self.failed(&format!(
                        "malformed confirm stanza: invalid {which} option encoding"
                    ))
                })
        };
        let yes = choice(&stanza.args[0], "YES")?;
        let no = match stanza.args.get(1) {
            Some(arg) => choice(arg, "NO")?,
            None => String::new(),
        };
        Ok((yes, no))
    }

    /// Gives the stanza of a `recipient-stanza` command, with the checks of
    /// Go. The index is a decimal number, as Go `strconv.Atoi` reads it, and
    /// it must be 0, because the client sends one file key.
    fn recipient_stanza(&self, stanza: &mut Stanza) -> Result<Stanza, PluginError> {
        if stanza.args.len() < 2 {
            return Err(self.failed("malformed recipient stanza: unexpected argument count"));
        }
        let index: i64 = stanza.args[0]
            .parse()
            .map_err(|_| self.failed("malformed recipient stanza: invalid index"))?;
        if index != 0 {
            return Err(self.failed("malformed recipient stanza: unexpected index"));
        }
        let mut args = core::mem::take(&mut stanza.args);
        let rest = args.split_off(2);
        let tag = args.swap_remove(1);
        Ok(Stanza {
            tag,
            args: rest,
            body: core::mem::take(&mut stanza.body),
        })
    }

    /// Writes a grease stanza if `draw` gives one.
    fn write_grease(&mut self, draw: &mut dyn Draw) -> Result<(), PluginError> {
        let Some(stanza) = grease(draw) else {
            return Ok(());
        };
        self.writer
            .write_stanza(&stanza)
            .map_err(|error| self.protocol(&error))
    }

    /// Reads the next command of the plugin. Go `readStanza`.
    ///
    /// A timer thread runs during the read. If the read gives no command
    /// for [`Exchange::wait`], the thread calls [`ClientUi::wait_timer`]
    /// one time. The end of the read stops the timer, and the function
    /// returns when the thread is done. If the system cannot start the
    /// thread, the read runs with no timer.
    fn read(&mut self) -> Result<Stanza, PluginError> {
        let (name, ui, wait) = (self.name, self.ui, self.wait);
        let reader = &mut self.reader;
        let result = thread::scope(|scope| {
            let (stop, stopped) = mpsc::channel::<()>();
            let timer = thread::Builder::new().spawn_scoped(scope, move || {
                // A drop of `stop` ends the wait with Disconnected.
                if stopped.recv_timeout(wait) == Err(RecvTimeoutError::Timeout) {
                    ui.wait_timer(name);
                }
            });
            let result = reader.read_stanza();
            drop(stop);
            drop(timer);
            result
        });
        result
            .map_err(|error| PluginError::new(PluginClass::Protocol, self.name, &error.to_string()))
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
