//! A fake plugin transport for the tests of this crate.
//!
//! The fake answers `recipient-v1` in memory, as the fake plugin of the
//! crate `envelope` does in a process: `labels`, then one stanza of the type
//! of the plugin name with the file key XOR 0x5a, then `done`. The first data
//! byte of the recipient selects the mode: 8 gives the label
//! `envelope-exclusive`, and each other byte gives no label. The client
//! writes all of phase 1 before its first read, so the fake makes its answer
//! at the first read.

use std::io::{self, BufReader, Read, Write};
use std::sync::{Arc, Mutex, MutexGuard};

use envelope_age::plugin::{
    Connection, Phase, Shutdown, StanzaReader, StanzaWriter, Transport, encode_recipient,
    parse_recipient,
};
use envelope_age::{ChannelError, PluginError, Stanza};

/// The byte that the wrap XORs with each byte of the file key.
pub(crate) const WRAP_MASK: u8 = 0x5a;

/// The mode byte of a recipient that gives a label.
pub(crate) const LABELS: u8 = 8;

/// The recipient string of the fake plugin `name` with the mode byte `mode`.
pub(crate) fn fake_recipient(name: &str, mode: u8) -> String {
    encode_recipient(name, &[mode]).expect("a valid plugin name")
}

/// What the fake saw: one entry for each start of a plugin.
#[derive(Debug, Default)]
pub(crate) struct Log {
    /// The plugin name and the phase of each start.
    pub(crate) spawns: Vec<(String, Phase)>,
    /// The commands that the client wrote, in order, for each start.
    pub(crate) commands: Vec<Vec<String>>,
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
}

/// The two streams of one start. The client writes `input`, and the fake
/// answers in `output`.
#[derive(Default)]
struct Pipe {
    input: Vec<u8>,
    output: Option<io::Cursor<Vec<u8>>>,
    name: String,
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
        if pipe.output.is_none() {
            let answer = answer(&pipe.name, &pipe.input);
            pipe.output = Some(io::Cursor::new(answer));
        }
        pipe.output.as_mut().expect("set above").read(buf)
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
        let commands = stanzas(&input).into_iter().map(|s| s.tag).collect();
        self.log.lock().expect("the lock").commands.push(commands);
        Ok(())
    }
}

impl Transport for FakeTransport {
    fn spawn(&self, name: &str, phase: Phase) -> Result<Connection, PluginError> {
        self.log().spawns.push((name.to_owned(), phase));
        let pipe = Arc::new(Mutex::new(Pipe {
            name: name.to_owned(),
            ..Pipe::default()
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

/// The answer of the fake plugin `name` to phase 1 of `recipient-v1`.
fn answer(name: &str, input: &[u8]) -> Vec<u8> {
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
    let wrapped: Vec<u8> = file_key.iter().map(|b| b ^ WRAP_MASK).collect();
    put("labels", labels, b"").expect("write");
    put("recipient-stanza", &["0", name], &wrapped).expect("write");
    put("done", &[], b"").expect("write");
    writer.into_inner()
}
