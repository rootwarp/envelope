//! The tests of the client `recipient-v1`. A scripted transport gives the
//! answers of a plugin and keeps each byte that the client writes. The Go
//! tests of the plugin path run the same exchanges against the fake plugin
//! of `legacy/test/fakeplugin`.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};

use super::*;
use crate::error::EncryptError;
use crate::plugin::{Connection, Shutdown, encode_recipient};
use crate::{seal_header, x25519};

const FILE_KEY: [u8; 16] = *b"0123456789abcdef";

fn stanza(tag: &str, args: &[&str], body: &[u8]) -> Stanza {
    Stanza {
        tag: tag.to_owned(),
        args: args.iter().map(|a| (*a).to_owned()).collect(),
        body: body.to_vec(),
    }
}

/// The bytes of the stanzas, as the plugin writes them.
fn script(stanzas: &[Stanza]) -> Vec<u8> {
    let mut writer = StanzaWriter::new(Vec::new());
    for s in stanzas {
        writer.write_stanza(s).expect("write");
    }
    writer.into_inner()
}

/// The stanzas of `bytes`, as the plugin reads them.
fn read_all(bytes: &[u8]) -> Vec<Stanza> {
    let mut reader = StanzaReader::new(bytes);
    let mut out = Vec::new();
    loop {
        match reader.read_stanza() {
            Ok(s) => out.push(s),
            Err(ChannelError::End) => return out,
            Err(error) => panic!("the client wrote a bad stanza: {error}"),
        }
    }
}

/// What the scripted transport saw.
#[derive(Default)]
struct Seen {
    spawns: Vec<(String, Phase)>,
    /// The bytes that the client wrote to the plugin.
    written: Vec<u8>,
    closes: usize,
}

/// A transport that gives the bytes of `answers` as the output of the
/// plugin, and keeps the writes of the client.
struct Scripted {
    answers: Vec<u8>,
    seen: Arc<Mutex<Seen>>,
}

impl Scripted {
    fn new(answers: &[Stanza]) -> Scripted {
        Scripted::bytes(script(answers))
    }

    fn bytes(answers: Vec<u8>) -> Scripted {
        Scripted {
            answers,
            seen: Arc::default(),
        }
    }

    fn seen(&self) -> std::sync::MutexGuard<'_, Seen> {
        self.seen.lock().expect("the lock")
    }

    /// The stanzas that the client wrote.
    fn transcript(&self) -> Vec<Stanza> {
        read_all(&self.seen().written)
    }

    /// The commands that the client wrote, with no grease.
    fn commands(&self) -> Vec<String> {
        self.transcript()
            .into_iter()
            .map(|s| s.tag.clone())
            .filter(|tag| !tag.starts_with("grease-"))
            .collect()
    }
}

struct Stdin(Arc<Mutex<Seen>>);

impl Write for Stdin {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .expect("the lock")
            .written
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Stdout(io::Cursor<Vec<u8>>);

impl Read for Stdout {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

struct Process(Arc<Mutex<Seen>>);

impl Shutdown for Process {
    fn shutdown(self: Box<Self>) -> io::Result<()> {
        self.0.lock().expect("the lock").closes += 1;
        Err(io::Error::other("the close error is not given"))
    }
}

impl Transport for Scripted {
    fn spawn(&self, name: &str, phase: Phase) -> Result<Connection, PluginError> {
        self.seen().spawns.push((name.to_owned(), phase));
        Ok(Connection::new(
            Box::new(Stdin(Arc::clone(&self.seen))),
            Box::new(Stdout(io::Cursor::new(self.answers.clone()))),
            Box::new(Process(Arc::clone(&self.seen))),
        ))
    }
}

/// A transport that cannot start the plugin.
struct Missing;

impl Transport for Missing {
    fn spawn(&self, name: &str, _phase: Phase) -> Result<Connection, PluginError> {
        Err(PluginError::new(
            PluginClass::NotFound,
            name,
            "couldn't start plugin: not here",
        ))
    }
}

/// The draws of a test, in order. After the last one, each draw fails.
struct Draws(VecDeque<u64>);

impl Draws {
    fn of(values: &[u64]) -> Draws {
        Draws(values.iter().copied().collect())
    }
}

impl Draw for Draws {
    fn draw(&mut self) -> Option<u64> {
        self.0.pop_front()
    }
}

/// The draws that give no grease.
fn no_grease() -> Draws {
    Draws::of(&[0])
}

/// The draws that give the grease stanza `grease-2a 7` with no body.
fn one_grease() -> Draws {
    Draws::of(&[1, 0x54, 1, 7, 0, 1])
}

fn recipient_string() -> String {
    encode_recipient("envtest", &[1]).expect("a valid name")
}

fn recipient(transport: &Arc<Scripted>) -> PluginRecipient {
    let transport: Arc<dyn Transport> = transport.clone();
    PluginRecipient::new(&recipient_string(), transport).expect("a plugin recipient")
}

fn wrap(
    transport: &Arc<Scripted>,
    draws: &mut Draws,
) -> Result<(Vec<Stanza>, Vec<String>), PluginError> {
    recipient(transport).wrap_with(&FileKey::new(&FILE_KEY), draws)
}

/// The answer of an OK plugin: one stanza of its type, then done.
fn ok_answers() -> Vec<Stanza> {
    vec![
        stanza("recipient-stanza", &["0", "envtest"], b"wrapped"),
        stanza("done", &[], b""),
    ]
}

#[test]
fn test_new_parses_the_name_and_starts_no_plugin() {
    let transport = Arc::new(Scripted::new(&ok_answers()));
    let r = recipient(&transport);
    assert_eq!(r.name(), "envtest");
    assert_eq!(r.as_str(), recipient_string());
    assert!(transport.seen().spawns.is_empty());
    let debug = format!("{r:?}");
    assert_eq!(
        debug,
        format!(
            "PluginRecipient {{ name: \"envtest\", encoding: \"{}\", .. }}",
            recipient_string()
        )
    );
}

#[test]
fn test_new_refuses_a_string_that_is_not_a_plugin_recipient() {
    let transport: Arc<dyn Transport> = Arc::new(Missing);
    let identity = encode_identity_string();
    let error = PluginRecipient::new(&identity, transport).expect_err("an identity string");
    assert_eq!(error, PluginKeyError::NotRecipient);
}

fn encode_identity_string() -> String {
    crate::plugin::encode_identity("envtest", &[1])
        .expect("a valid name")
        .expose()
        .to_string()
}

// The phase 1 of Go: add-recipient, grease, wrap-file-key, extension-labels
// and done. The body of wrap-file-key is the file key.
#[test]
fn test_wrap_sends_the_go_sequence_with_grease() {
    let transport = Arc::new(Scripted::new(&ok_answers()));
    wrap(&transport, &mut one_grease()).expect("the wrap");
    let transcript = transport.transcript();
    assert_eq!(
        transcript,
        [
            stanza("add-recipient", &[&recipient_string()], b""),
            stanza("grease-2a", &["7"], b""),
            stanza("wrap-file-key", &[], &FILE_KEY),
            stanza("extension-labels", &[], b""),
            stanza("done", &[], b""),
            stanza("ok", &[], b""),
        ]
    );
    assert_eq!(
        transport.seen().spawns,
        [("envtest".to_owned(), Phase::Recipient)]
    );
}

// The client reads the plugin through the reader with a secret buffer:
// one reader for each wrap. A std BufReader releases its buffer with no
// clear.
#[test]
fn test_wrap_reads_the_plugin_through_a_secret_buffer() {
    let transport = Arc::new(Scripted::new(&ok_answers()));
    let before = crate::plugin::channel::readers();
    wrap(&transport, &mut no_grease()).expect("the wrap");
    assert_eq!(crate::plugin::channel::readers() - before, 1);
}

#[test]
fn test_wrap_with_no_grease_sends_no_grease_stanza() {
    let transport = Arc::new(Scripted::new(&ok_answers()));
    wrap(&transport, &mut no_grease()).expect("the wrap");
    let tags: Vec<String> = transport
        .transcript()
        .into_iter()
        .map(|s| s.tag.clone())
        .collect();
    assert_eq!(
        tags,
        [
            "add-recipient",
            "wrap-file-key",
            "extension-labels",
            "done",
            "ok"
        ]
    );
}

// FRYK05RecipientNeverAddIdentity, at the client: the wrap sends the
// recipient string, never an identity.
#[test]
fn test_wrap_never_sends_add_identity() {
    for mut draws in [no_grease(), one_grease()] {
        let transport = Arc::new(Scripted::new(&ok_answers()));
        wrap(&transport, &mut draws).expect("the wrap");
        let commands = transport.commands();
        assert!(
            !commands.iter().any(|c| c == "add-identity"),
            "{commands:?}"
        );
        assert_eq!(commands.first().map(String::as_str), Some("add-recipient"));
    }
}

#[test]
fn test_wrap_gives_each_stanza_of_index_0_and_answers_ok() {
    let transport = Arc::new(Scripted::new(&[
        stanza("recipient-stanza", &["0", "envtest", "a", "b"], b"one"),
        stanza("recipient-stanza", &["+0", "other"], b""),
        stanza("done", &[], b""),
    ]));
    let (stanzas, labels) = wrap(&transport, &mut no_grease()).expect("the wrap");
    assert_eq!(
        stanzas,
        [
            stanza("envtest", &["a", "b"], b"one"),
            stanza("other", &[], b"")
        ]
    );
    assert!(labels.is_empty());
    assert_eq!(
        transport.commands(),
        [
            "add-recipient",
            "wrap-file-key",
            "extension-labels",
            "done",
            "ok",
            "ok"
        ]
    );
    assert_eq!(transport.seen().closes, 1);
}

// The Labels mode of the fake: one labels stanza gives the labels.
#[test]
fn test_wrap_gives_the_labels_of_one_labels_stanza() {
    let transport = Arc::new(Scripted::new(&[
        stanza("labels", &["envelope-exclusive"], b""),
        stanza("recipient-stanza", &["0", "envtest"], b"x"),
        stanza("done", &[], b""),
    ]));
    let (_, labels) = wrap(&transport, &mut no_grease()).expect("the wrap");
    assert_eq!(labels, ["envelope-exclusive"]);
    let commands = transport.commands();
    assert_eq!(&commands[4..], ["ok", "ok"]);
}

fn failure(answers: &[Stanza]) -> (PluginError, Arc<Scripted>) {
    let transport = Arc::new(Scripted::new(answers));
    let error = wrap(&transport, &mut no_grease()).expect_err("the wrap fails");
    (error, transport)
}

#[test]
fn test_a_second_labels_stanza_is_an_error() {
    for first in [&["a"][..], &[][..]] {
        let (error, transport) = failure(&[
            stanza("labels", first, b""),
            stanza("labels", &["a"], b""),
            stanza("recipient-stanza", &["0", "envtest"], b"x"),
            stanza("done", &[], b""),
        ]);
        assert_eq!(error.class(), PluginClass::Failed);
        assert_eq!(error.line(), "envtest plugin: repeated labels stanza");
        assert_eq!(transport.commands().last().map(String::as_str), Some("ok"));
        assert_eq!(transport.seen().closes, 1);
    }
}

#[test]
fn test_zero_stanzas_is_an_error() {
    let (error, _) = failure(&[stanza("done", &[], b"")]);
    assert_eq!(error.class(), PluginClass::Failed);
    assert_eq!(
        error.line(),
        "envtest plugin: received zero recipient stanzas"
    );
    let (error, _) = failure(&[stanza("labels", &[], b""), stanza("done", &[], b"")]);
    assert_eq!(
        error.line(),
        "envtest plugin: received zero recipient stanzas"
    );
}

#[test]
fn test_a_recipient_stanza_that_go_refuses_is_an_error() {
    for (args, text) in [
        (
            &["0"][..],
            "malformed recipient stanza: unexpected argument count",
        ),
        (
            &["x", "envtest"][..],
            "malformed recipient stanza: invalid index",
        ),
        (
            &["1", "envtest"][..],
            "malformed recipient stanza: unexpected index",
        ),
        (
            &["-1", "envtest"][..],
            "malformed recipient stanza: unexpected index",
        ),
        (
            &["99999999999999999999", "envtest"][..],
            "malformed recipient stanza: invalid index",
        ),
    ] {
        let (error, transport) = failure(&[
            stanza("recipient-stanza", args, b"x"),
            stanza("done", &[], b""),
        ]);
        assert_eq!(error.class(), PluginClass::Failed, "{args:?}");
        assert_eq!(error.line(), format!("envtest plugin: {text}"), "{args:?}");
        // The client answers nothing to a refused stanza.
        assert_eq!(
            transport.commands(),
            ["add-recipient", "wrap-file-key", "extension-labels", "done"]
        );
    }
}

#[test]
fn test_an_error_stanza_is_answered_and_gives_one_line_of_its_body() {
    let (error, transport) = failure(&[
        stanza("error", &["recipient", "0"], b"no card\nsecond line"),
        stanza("done", &[], b""),
    ]);
    assert_eq!(error.class(), PluginClass::Failed);
    assert_eq!(error.name(), "envtest");
    assert_eq!(error.line(), "envtest plugin: no card");
    assert_eq!(transport.commands().last().map(String::as_str), Some("ok"));
}

// The grease of the plugin, and each other command that the client does
// not know, gets unsupported. The exchange then goes on.
#[test]
fn test_grease_from_the_plugin_gets_unsupported() {
    let transport = Arc::new(Scripted::new(&[
        stanza("grease-1f", &["3", "9"], b"\x01\x02"),
        stanza("recipient-stanza", &["0", "envtest"], b"x"),
        stanza("grease-2b", &[], b""),
        stanza("file-key", &["0"], b"x"),
        stanza("done", &[], b""),
    ]));
    let (stanzas, _) = wrap(&transport, &mut no_grease()).expect("the wrap");
    assert_eq!(stanzas, [stanza("envtest", &[], b"x")]);
    assert_eq!(
        &transport.commands()[4..],
        ["unsupported", "ok", "unsupported", "unsupported"]
    );
}

// The UI commands get fail, as in the Go library with no UI callback. The
// Go binary has a UI (known-differences.md). A confirm with a bad number
// of arguments stops the exchange, as in Go.
#[test]
fn test_ui_commands_get_fail() {
    let transport = Arc::new(Scripted::new(&[
        stanza("msg", &[], b"touch it"),
        stanza("request-secret", &[], b"PIN"),
        stanza("request-public", &[], b"name"),
        stanza("confirm", &["eWVz"], b"go on"),
        stanza("confirm", &["eWVz", "bm8"], b"go on"),
        stanza("recipient-stanza", &["0", "envtest"], b"x"),
        stanza("done", &[], b""),
    ]));
    wrap(&transport, &mut no_grease()).expect("the wrap");
    assert_eq!(
        &transport.commands()[4..],
        ["fail", "fail", "fail", "fail", "fail", "ok"]
    );
    for args in [&[][..], &["a", "b", "c"][..]] {
        let (error, _) = failure(&[stanza("confirm", args, b"go on"), stanza("done", &[], b"")]);
        assert_eq!(error.class(), PluginClass::Failed);
        assert_eq!(
            error.line(),
            "envtest plugin: malformed confirm stanza: unexpected number of arguments"
        );
    }
}

#[test]
fn test_a_stream_that_ends_before_done_is_a_protocol_error() {
    let (error, transport) = failure(&[stanza("recipient-stanza", &["0", "envtest"], b"x")]);
    assert_eq!(error.class(), PluginClass::Protocol);
    assert_eq!(error.line(), "envtest plugin: failed to read line: EOF");
    assert_eq!(transport.seen().closes, 1);

    let transport = Arc::new(Scripted::bytes(b"this is not the protocol\n".to_vec()));
    let error = wrap(&transport, &mut no_grease()).expect_err("garbage");
    assert_eq!(error.class(), PluginClass::Protocol);
    assert_eq!(
        error.line(),
        "envtest plugin: malformed stanza opening line"
    );
}

#[test]
fn test_a_transport_error_is_given_unchanged() {
    let transport: Arc<dyn Transport> = Arc::new(Missing);
    let r = PluginRecipient::new(&recipient_string(), transport).expect("a plugin recipient");
    let error = r
        .wrap_with(&FileKey::new(&FILE_KEY), &mut no_grease())
        .expect_err("no plugin");
    assert_eq!(error.class(), PluginClass::NotFound);
    assert_eq!(
        error.line(),
        "envtest plugin: couldn't start plugin: not here"
    );
}

/// A writer that fails each write.
struct Broken;

impl Write for Broken {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn test_a_failed_write_is_a_protocol_error() {
    let mut exchange = Exchange {
        name: "envtest",
        reader: StanzaReader::new(&b""[..]),
        writer: StanzaWriter::new(Broken),
        ui: &NoUi,
        wait: WAIT_NOTICE,
    };
    let error = exchange
        .recipient_v1(
            &recipient_string(),
            &FileKey::new(&FILE_KEY),
            &mut no_grease(),
        )
        .expect_err("the write fails");
    assert_eq!(error.class(), PluginClass::Protocol);
    assert_eq!(error.line(), "envtest plugin: broken pipe");
}

// Recipient::wrap gives the plugin error in EncryptError::Plugin, and
// seal_header adds the index of the recipient, as Go age.Encrypt does.
#[test]
fn test_seal_header_wraps_through_the_plugin() {
    let transport = Arc::new(Scripted::new(&ok_answers()));
    let r = recipient(&transport);
    let sealed = seal_header(&[&r]).expect("the seal");
    assert!(sealed.len() > 0);
    // The client sent a file key of 16 bytes.
    let transcript = transport.transcript();
    let key = transcript
        .iter()
        .find(|s| s.tag == "wrap-file-key")
        .expect("wrap-file-key");
    assert_eq!(key.body.len(), 16);

    let failing = Arc::new(Scripted::new(&[stanza("done", &[], b"")]));
    let native = x25519::Identity::generate()
        .expect("generate")
        .to_recipient();
    let error = seal_header(&[&native, &recipient(&failing)]).expect_err("no stanza");
    assert_eq!(
        error.to_string(),
        "failed to wrap key for recipient #1: envtest plugin: received zero recipient stanzas"
    );
    assert!(matches!(
        error,
        EncryptError::Wrap { index: 1, ref reason } if matches!(**reason, EncryptError::Plugin(_))
    ));
}

// A plugin that gives a stanza of the type scrypt: seal_header refuses it
// as a malformed stanza, alone and next to an X25519 recipient. The reader
// refuses each header with an scrypt stanza, so no identity could open the
// file.
#[test]
fn test_seal_header_refuses_an_scrypt_stanza_of_a_plugin() {
    let scrypt = || {
        Arc::new(Scripted::new(&[
            stanza("recipient-stanza", &["0", "scrypt", "c2FsdA", "10"], b"x"),
            stanza("done", &[], b""),
        ]))
    };
    let native = x25519::Identity::generate()
        .expect("generate")
        .to_recipient();
    let alone = seal_header(&[&recipient(&scrypt())]).expect_err("an scrypt stanza");
    assert_eq!(
        alone,
        EncryptError::Wrap {
            index: 0,
            reason: Box::new(EncryptError::MalformedStanza),
        }
    );
    let error = seal_header(&[&native, &recipient(&scrypt())]).expect_err("an scrypt stanza");
    assert_eq!(
        error.to_string(),
        "failed to wrap key for recipient #1: malformed stanza: a type or an argument is empty \
         or has a byte outside 33 to 126, or the type is scrypt"
    );
}

// The Labels mode with an X25519 recipient: seal_header refuses the mix
// with the Go text of age.
#[test]
fn test_seal_header_refuses_a_labelled_plugin_with_an_x25519_recipient() {
    let labelled = Arc::new(Scripted::new(&[
        stanza("labels", &["envelope-exclusive"], b""),
        stanza("recipient-stanza", &["0", "envtest"], b"x"),
        stanza("done", &[], b""),
    ]));
    let native = x25519::Identity::generate()
        .expect("generate")
        .to_recipient();
    let error = seal_header(&[&recipient(&labelled), &native]).expect_err("a mix");
    assert_eq!(
        error.to_string(),
        "incompatible recipients: [\"envelope-exclusive\"] and [] can't be mixed"
    );
}

// Go writeGrease: no grease one time in three, else a type grease-<hex>,
// up to two arguments below 100, and a body one time in two.
#[test]
fn test_grease_follows_the_draws_of_go() {
    assert_eq!(grease(&mut Draws::of(&[0])), None);
    assert_eq!(grease(&mut Draws::of(&[3])), None, "3 % 3 is 0");
    assert_eq!(grease(&mut Draws::of(&[1])), None, "the source fails");
    assert_eq!(
        grease(&mut Draws::of(&[1, 0x54, 0, 1])),
        Some(stanza("grease-2a", &[], b""))
    );
    assert_eq!(
        grease(&mut Draws::of(&[
            2, 0x55, 2, 107, 2, 199, 2, 0, 2, 0x341, 0x342
        ])),
        Some(stanza("grease-2a", &["7", "99"], &[0x41, 0x42]))
    );
    // The limit of the arguments is drawn again before each argument.
    assert_eq!(
        grease(&mut Draws::of(&[1, 2, 2, 5, 1, 1])),
        Some(stanza("grease-1", &["5"], b""))
    );
    assert_eq!(
        grease(&mut Draws::of(&[1, 2, 0, 0, 100])),
        Some(stanza("grease-1", &[], b""))
    );
}

#[test]
fn test_system_grease_gives_a_valid_stanza_two_times_in_three() {
    let mut some = 0;
    for _ in 0..300 {
        if let Some(s) = grease(&mut SystemDraw) {
            some += 1;
            assert!(s.tag.starts_with("grease-"), "{}", s.tag);
            assert!(s.args.len() < 3);
            assert!(
                s.args
                    .iter()
                    .all(|a| a.parse::<u64>().is_ok_and(|n| n < 100))
            );
            assert!(s.body.len() < 100);
            assert!(s.has_valid_line());
        }
    }
    // The chance of a count outside 140..=260 is below 1e-9.
    assert!((140..=260).contains(&some), "{some} of 300");
}

mod identity;
