//! A fake plugin transport for the tests of this crate.
//!
//! The fake answers in memory, as the fake plugin of the crate `envelope`
//! does in a process. The first data byte of the recipient or the identity
//! selects the mode, with the values of Go `fakeplugin.Mode`.
//!
//! - `recipient-v1`: `labels`, then one stanza of the type of the plugin
//!   name with the file key XOR 0x5a, then `done`. The mode 8 gives the
//!   label `envelope-exclusive`, and each other mode gives no label. The
//!   client writes all of phase 1 before its first read, so the fake makes
//!   its answer at the first read.
//! - `identity-v1`: the fake answers the stanza of the type of the plugin
//!   name with `file-key 0`, for the modes 1 (OK) and 4 (PIN, after the
//!   client answers [`PIN`]). The mode 2 sends no file key, the modes 3 and
//!   9 send an `error` stanza, and the mode 5 asks for the PIN and then
//!   sends an `error` stanza. The mode 10 sends a file key of 17 bytes: the
//!   key and one more byte. The mode 6 asks the client to confirm that the
//!   card is in until the client answers no, and then sends no file key.
//!   The mode 11 does the same, and then sends the file key. The fake makes
//!   its next answer at each read,
//!   from the bytes that the client wrote, so a request of the PIN waits
//!   for the answer of the client.
//! - The plugin `nosuch` does not start: the spawn fails with the text of
//!   the process transport. The plugin `envgarbage` sends nothing in
//!   `identity-v1`, as a plugin that exits.

use std::io::{self, BufReader, Read, Write};
use std::sync::{Arc, Mutex, MutexGuard};

use envelope_age::plugin::{
    Connection, Phase, Shutdown, StanzaReader, StanzaWriter, Transport, encode_identity,
    encode_recipient, parse_identity, parse_recipient,
};
use envelope_age::{ChannelError, PluginClass, PluginError, Stanza};

/// The byte that the wrap XORs with each byte of the file key.
pub(crate) const WRAP_MASK: u8 = 0x5a;

/// The mode byte of a recipient that gives a label.
pub(crate) const LABELS: u8 = 8;

/// The modes of a fake identity. Go `fakeplugin.Mode`.
pub(crate) const OK: u8 = 1;
pub(crate) const INCORRECT: u8 = 2;
pub(crate) const FATAL: u8 = 3;
pub(crate) const PIN_MODE: u8 = 4;
pub(crate) const WRONG_PIN: u8 = 5;
pub(crate) const INSERT_FOREVER: u8 = 6;
pub(crate) const DEBUG_FOOTER: u8 = 9;

/// The mode of a fake identity that gives a file key of 17 bytes. The Go
/// fake has no such mode. The fake plugin binary has the same mode.
pub(crate) const LONG_KEY: u8 = 10;

/// The mode of a fake identity that asks for confirmations as
/// [`INSERT_FOREVER`], and gives the file key after the answer no. The Go
/// fake and the fake plugin binary have no such mode.
pub(crate) const INSERT_THEN_KEY: u8 = 11;

/// The prompt and the two choices of the confirmation of [`INSERT_FOREVER`],
/// as the fake plugin binary sends them. The choices go as base64 with no
/// padding.
pub(crate) const INSERT_PROMPT: &str = "insert the card";
const INSERT_CHOICES: [&str; 2] = ["cGx1Z2dlZCBpbg", "c2tpcA"];

/// The PIN that the mode [`PIN_MODE`] accepts. Go `fakeplugin.PIN`.
pub(crate) const PIN: &str = "424242";

/// The token that looks like a secret at the end of the error of the mode
/// [`DEBUG_FOOTER`]. Go `fakeplugin.DebugSecret`.
pub(crate) const DEBUG_TOKEN: &str = "file-key=00envelope-secret-body";

/// The recipient string of the fake plugin `name` with the mode byte `mode`.
pub(crate) fn fake_recipient(name: &str, mode: u8) -> String {
    encode_recipient(name, &[mode]).expect("a valid plugin name")
}

/// The identity line of the fake plugin `name` with the mode byte `mode`.
pub(crate) fn fake_identity(name: &str, mode: u8) -> String {
    encode_identity(name, &[mode])
        .expect("a valid plugin name")
        .expose()
        .to_string()
}

/// What the fake saw: one entry for each start of a plugin.
#[derive(Debug, Default)]
pub(crate) struct Log {
    /// The plugin name and the phase of each start.
    pub(crate) spawns: Vec<(String, Phase)>,
    /// The commands that the client wrote, in order, for each start.
    pub(crate) commands: Vec<Vec<String>>,
    /// The identity strings of each `add-identity`, in order.
    pub(crate) identities: Vec<String>,
}

/// The fake transport. It is cheap to clone, and each clone shares the log.
#[derive(Clone, Default)]
pub(crate) struct FakeTransport {
    log: Arc<Mutex<Log>>,
}

impl FakeTransport {
    /// The log of the fake.
    pub(crate) fn log(&self) -> MutexGuard<'_, Log> {
        self.log.lock().expect("the lock")
    }

    /// The fake as the transport of a set.
    pub(crate) fn arc(&self) -> Arc<dyn Transport> {
        Arc::new(self.clone())
    }

    /// The number of starts in the phase `identity-v1`.
    pub(crate) fn unwraps(&self) -> usize {
        self.log()
            .spawns
            .iter()
            .filter(|(_, phase)| *phase == Phase::Identity)
            .count()
    }
}

/// The two streams of one start. The client writes `input`, and the fake
/// answers in `output`.
struct Pipe {
    input: Vec<u8>,
    output: Vec<u8>,
    /// The number of bytes of `output` that the client read.
    read: usize,
    name: String,
    phase: Phase,
}

struct Stdin(Arc<Mutex<Pipe>>);

impl Write for Stdin {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .expect("the lock")
            .input
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Stdout(Arc<Mutex<Pipe>>);

impl Read for Stdout {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut pipe = self.0.lock().expect("the lock");
        if pipe.read == pipe.output.len() {
            pipe.output = match pipe.phase {
                Phase::Recipient if pipe.output.is_empty() => {
                    recipient_answer(&pipe.name, &pipe.input)
                }
                Phase::Recipient => pipe.output.clone(),
                Phase::Identity => identity_answer(&pipe.name, &pipe.input),
            };
        }
        let start = pipe.read;
        let n = buf.len().min(pipe.output.len() - start);
        buf[..n].copy_from_slice(&pipe.output[start..start + n]);
        pipe.read += n;
        Ok(n)
    }
}

/// Puts the commands of the client into the log when the client closes the
/// connection.
struct Process {
    pipe: Arc<Mutex<Pipe>>,
    log: Arc<Mutex<Log>>,
}

impl Shutdown for Process {
    fn shutdown(self: Box<Self>) -> io::Result<()> {
        let input = self.pipe.lock().expect("the lock").input.clone();
        let sent = stanzas(&input);
        let mut log = self.log.lock().expect("the lock");
        log.identities.extend(
            sent.iter()
                .filter(|s| s.tag == "add-identity")
                .map(|s| s.args[0].clone()),
        );
        log.commands
            .push(sent.iter().map(|s| s.tag.clone()).collect());
        Ok(())
    }
}

impl Transport for FakeTransport {
    fn spawn(&self, name: &str, phase: Phase) -> Result<Connection, PluginError> {
        if name == "nosuch" {
            return Err(PluginError::new(
                PluginClass::NotFound,
                name,
                &format!(
                    "couldn't start plugin: \"{name}\" plugin not found: exec: \
                     \"age-plugin-{name}\": executable file not found in $PATH"
                ),
            ));
        }
        self.log().spawns.push((name.to_owned(), phase));
        let pipe = Arc::new(Mutex::new(Pipe {
            input: Vec::new(),
            output: Vec::new(),
            read: 0,
            name: name.to_owned(),
            phase,
        }));
        Ok(Connection::new(
            Box::new(Stdin(Arc::clone(&pipe))),
            Box::new(Stdout(Arc::clone(&pipe))),
            Box::new(Process {
                pipe,
                log: Arc::clone(&self.log),
            }),
        ))
    }
}

/// The stanzas of `bytes`, up to the first one that does not parse.
fn stanzas(bytes: &[u8]) -> Vec<Stanza> {
    let mut reader = StanzaReader::new(BufReader::new(bytes));
    let mut out = Vec::new();
    while let Ok(stanza) = reader.read_stanza() {
        out.push(stanza);
    }
    out
}

/// The XOR of each byte with [`WRAP_MASK`].
fn xor(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|b| b ^ WRAP_MASK).collect()
}

/// The answer of the fake plugin `name` to phase 1 of `recipient-v1`.
fn recipient_answer(name: &str, input: &[u8]) -> Vec<u8> {
    let phase1 = stanzas(input);
    let mode = phase1
        .iter()
        .find(|s| s.tag == "add-recipient")
        .and_then(|s| parse_recipient(&s.args[0]).ok())
        .and_then(|(_, data)| data.first().copied());
    let file_key = phase1
        .iter()
        .find(|s| s.tag == "wrap-file-key")
        .map(|s| s.body.clone())
        .unwrap_or_default();
    let mut writer = StanzaWriter::new(Vec::new());
    let mut put = |tag: &str, args: &[&str], body: &[u8]| -> Result<(), ChannelError> {
        writer.write_command(tag, args, body)
    };
    let labels: &[&str] = if mode == Some(LABELS) {
        &["envelope-exclusive"]
    } else {
        &[]
    };
    put("labels", labels, b"").expect("write");
    put("recipient-stanza", &["0", name], &xor(&file_key)).expect("write");
    put("done", &[], b"").expect("write");
    writer.into_inner()
}

/// The full answer of the fake plugin `name` in `identity-v1` to the bytes
/// that the client wrote up to now. The answer stops before a command that
/// needs an answer that the client did not write yet.
fn identity_answer(name: &str, input: &[u8]) -> Vec<u8> {
    let sent = stanzas(input);
    let Some(done) = sent.iter().position(|s| s.tag == "done") else {
        return Vec::new();
    };
    if name == "envgarbage" {
        return Vec::new();
    }
    let (phase1, answers) = sent.split_at(done + 1);
    let mode = phase1
        .iter()
        .find(|s| s.tag == "add-identity")
        .and_then(|s| parse_identity(&s.args[0]).ok())
        .and_then(|(_, data)| data.expose().first().copied());
    let key = phase1
        .iter()
        .find(|s| s.tag == "recipient-stanza" && s.args.get(1).map(String::as_str) == Some(name))
        .map(|s| xor(&s.body));
    let mut out = Answer(StanzaWriter::new(Vec::new()));
    match mode {
        Some(INCORRECT) => {}
        Some(FATAL) => out.error("no card present"),
        Some(DEBUG_FOOTER) => out.error(&format!(
            "incorrect PIN for this identity\n\n[please report this bug at \
             https://example.invalid/issues]\n{DEBUG_TOKEN}"
        )),
        Some(PIN_MODE | WRONG_PIN) => {
            out.put("request-secret", &[], b"enter PIN");
            let Some(answer) = answers.first() else {
                return out.0.into_inner();
            };
            match (mode, answer.tag.as_str()) {
                (_, "fail") => out.error("client failed to request value"),
                (Some(WRONG_PIN), _) => {
                    out.error("incorrect PIN for this identity\n2 tries remaining");
                }
                _ if answer.body == PIN.as_bytes() => out.file_key(key.as_deref()),
                _ => out.error("invalid PIN"),
            }
        }
        Some(INSERT_FOREVER | INSERT_THEN_KEY) => {
            for answer in answers.iter().map(Some).chain([None]) {
                out.put("confirm", &INSERT_CHOICES, INSERT_PROMPT.as_bytes());
                let Some(answer) = answer else {
                    return out.0.into_inner();
                };
                match (answer.tag.as_str(), answer.args.first().map(String::as_str)) {
                    ("ok", Some("yes")) => {}
                    ("ok", _) => {
                        if mode == Some(INSERT_THEN_KEY) {
                            out.file_key(key.as_deref());
                        }
                        break;
                    }
                    _ => {
                        out.error("client failed to request confirmation");
                        break;
                    }
                }
            }
        }
        Some(LONG_KEY) => out.file_key(
            key.map(|mut key| {
                key.push(0);
                key
            })
            .as_deref(),
        ),
        _ => out.file_key(key.as_deref()),
    }
    out.put("done", &[], b"");
    out.0.into_inner()
}

/// The answer of the fake in `identity-v1`.
struct Answer(StanzaWriter<Vec<u8>>);

impl Answer {
    fn put(&mut self, tag: &str, args: &[&str], body: &[u8]) {
        self.0.write_command(tag, args, body).expect("write");
    }

    /// An error stanza of the file 0, as the Go fake sends it.
    fn error(&mut self, text: &str) {
        self.put("error", &["stanza", "0", "0"], text.as_bytes());
    }

    /// The file key, if the file has a stanza for the plugin.
    fn file_key(&mut self, key: Option<&[u8]>) {
        if let Some(key) = key {
            self.put("file-key", &["0"], key);
        }
    }
}
