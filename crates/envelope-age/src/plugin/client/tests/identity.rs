//! The tests of the client `identity-v1`. The scripted transport of the
//! parent module gives the answers of a plugin and keeps each byte that the
//! client writes. The Go tests of the plugin path run the same exchanges
//! against the fake plugin of `legacy/test/fakeplugin`.

use std::io::BufReader;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::*;
use crate::plugin::{UiFailed, encode_identity};
use crate::testkit::{other_stanza, seal_file};
use crate::{UnwrapError, decrypt};

/// The identity line of a test. The data part is a marker that no output
/// may hold.
fn identity_line() -> String {
    encode_identity("envtest", b"\x01IDENTITY-SECRET-MARKER")
        .expect("a valid name")
        .expose()
        .to_string()
}

/// A call to the recording UI.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Call {
    Message(String, String),
    Value(String, String, bool),
    Confirm(String, String, String, String),
}

/// A UI that records each call. With `answer` true, it gives the value
/// `424242` and the choice yes. With `answer` false, each call fails.
struct Recorder {
    answer: bool,
    calls: Mutex<Vec<Call>>,
}

impl Recorder {
    fn new(answer: bool) -> Arc<Recorder> {
        Arc::new(Recorder {
            answer,
            calls: Mutex::default(),
        })
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().expect("the lock").clone()
    }

    fn record(&self, call: Call) -> Result<(), UiFailed> {
        self.calls.lock().expect("the lock").push(call);
        if self.answer { Ok(()) } else { Err(UiFailed) }
    }
}

impl ClientUi for Recorder {
    fn display_message(&self, name: &str, message: &str) -> Result<(), UiFailed> {
        self.record(Call::Message(name.to_owned(), message.to_owned()))
    }

    fn request_value(
        &self,
        name: &str,
        prompt: &str,
        secret: bool,
    ) -> Result<Secret<String>, UiFailed> {
        self.record(Call::Value(name.to_owned(), prompt.to_owned(), secret))?;
        Ok(Secret::new("424242".to_owned()))
    }

    fn confirm(&self, name: &str, prompt: &str, yes: &str, no: &str) -> Result<bool, UiFailed> {
        let call = Call::Confirm(
            name.to_owned(),
            prompt.to_owned(),
            yes.to_owned(),
            no.to_owned(),
        );
        self.record(call)?;
        Ok(true)
    }
}

fn plugin_identity(transport: &Arc<Scripted>, ui: Arc<dyn ClientUi>) -> PluginIdentity {
    let transport: Arc<dyn Transport> = transport.clone();
    PluginIdentity::new(&identity_line(), transport, ui).expect("a plugin identity")
}

/// The stanzas of a header: an X25519 stanza and a stanza of another type.
fn header_stanzas() -> Vec<Stanza> {
    vec![
        stanza("X25519", &["c2hhcmU"], &[7; 32]),
        stanza("envtest", &[], b"wrapped"),
    ]
}

/// Unwraps the header stanzas with no grease and the UI `ui`.
fn unwrap(
    answers: &[Stanza],
    ui: Arc<dyn ClientUi>,
) -> (Result<FileKey, UnwrapError>, Arc<Scripted>) {
    let transport = Arc::new(Scripted::new(answers));
    let result = plugin_identity(&transport, ui).unwrap_with(&header_stanzas(), &mut no_grease());
    (result, transport)
}

/// The plugin error of an unwrap with no UI.
fn unwrap_error(answers: &[Stanza]) -> (PluginError, Arc<Scripted>) {
    match unwrap(answers, Arc::new(NoUi)) {
        (Err(UnwrapError::Plugin(error)), transport) => (error, transport),
        (other, _) => panic!("want a plugin error, got {other:?}"),
    }
}

/// The answer of an OK plugin: the file key, then done.
fn file_key_answers() -> Vec<Stanza> {
    vec![
        stanza("file-key", &["0"], &FILE_KEY),
        stanza("done", &[], b""),
    ]
}

#[test]
fn test_new_parses_the_name_keeps_the_line_secret_and_starts_no_plugin() {
    let transport = Arc::new(Scripted::new(&file_key_answers()));
    let identity = plugin_identity(&transport, Arc::new(NoUi));
    assert_eq!(identity.name(), "envtest");
    assert!(transport.seen().spawns.is_empty());
    for text in [format!("{identity:?}"), format!("{identity:#?}")] {
        assert!(text.contains("envtest"), "{text}");
        assert!(!text.contains("MARKER"), "{text}");
        assert!(!text.to_ascii_uppercase().contains("AGE-PLUGIN-"), "{text}");
        crate::secret::tests::assert_hides(&text, identity_line().as_bytes());
    }
}

#[test]
fn test_new_refuses_a_string_that_is_not_a_plugin_identity() {
    let transport: Arc<dyn Transport> = Arc::new(Missing);
    let error = PluginIdentity::new(&recipient_string(), transport, Arc::new(NoUi))
        .expect_err("a recipient string");
    assert_eq!(error, PluginKeyError::NotIdentity);
    let transport: Arc<dyn Transport> = Arc::new(Missing);
    let error = PluginIdentity::new("AGE-PLUGIN-ENVTEST-1XXXX", transport, Arc::new(NoUi))
        .expect_err("a bad checksum");
    assert!(
        matches!(error, PluginKeyError::IdentityEncoding(_)),
        "{error:?}"
    );
}

// The phase 1 of Go: add-identity with the line, grease, one
// recipient-stanza 0 <type> <args> for each header stanza with its body,
// and done. The phase is identity-v1. The client answers ok to the file
// key.
#[test]
fn test_unwrap_sends_the_go_sequence_and_gives_the_file_key() {
    let transport = Arc::new(Scripted::new(&file_key_answers()));
    let key = plugin_identity(&transport, Arc::new(NoUi))
        .unwrap_with(&header_stanzas(), &mut one_grease())
        .expect("the unwrap");
    assert_eq!(key.as_bytes(), &FILE_KEY);
    assert_eq!(
        transport.seen().spawns,
        [("envtest".to_owned(), Phase::Identity)]
    );
    assert_eq!(transport.seen().closes, 1);
    let transcript = transport.transcript();
    assert_eq!(
        transcript,
        [
            stanza("add-identity", &[&identity_line()], b""),
            stanza("grease-2a", &["7"], b""),
            stanza("recipient-stanza", &["0", "X25519", "c2hhcmU"], &[7; 32]),
            stanza("recipient-stanza", &["0", "envtest"], b"wrapped"),
            stanza("done", &[], b""),
            stanza("ok", &[], b""),
        ]
    );
}

// The client reads the file key through the reader with a secret buffer:
// one reader for each unwrap. A std BufReader releases its buffer, with
// the base64 of the file key in it, with no clear.
#[test]
fn test_unwrap_reads_the_plugin_through_a_secret_buffer() {
    let before = crate::plugin::channel::readers();
    let (result, _) = unwrap(&file_key_answers(), Arc::new(NoUi));
    assert_eq!(result.expect("the unwrap").as_bytes(), &FILE_KEY);
    assert_eq!(crate::plugin::channel::readers() - before, 1);
}

// Go Identity.Unwrap: no file key gives age.ErrIncorrectIdentity, so the
// caller tries the next identity.
#[test]
fn test_no_file_key_is_no_match() {
    let (result, transport) = unwrap(&[stanza("done", &[], b"")], Arc::new(NoUi));
    assert!(matches!(result, Err(UnwrapError::NoMatch)), "{result:?}");
    assert_eq!(
        transport.commands(),
        [
            "add-identity",
            "recipient-stanza",
            "recipient-stanza",
            "done"
        ]
    );
}

// The checks of Go on a file-key stanza, with the Go texts.
#[test]
fn test_a_file_key_stanza_that_go_refuses_is_an_error() {
    let cases: [(&[&str], &str); 5] = [
        (&[], "malformed file-key stanza: unexpected arguments count"),
        (
            &["0", "1"],
            "malformed file-key stanza: unexpected arguments count",
        ),
        (&["x"], "malformed file-key stanza: invalid index"),
        (&["1"], "malformed file-key stanza: unexpected index"),
        (&["-1"], "malformed file-key stanza: unexpected index"),
    ];
    for (args, text) in cases {
        let (error, _) = unwrap_error(&[
            stanza("file-key", args, &FILE_KEY),
            stanza("done", &[], b""),
        ]);
        assert_eq!(error.class(), PluginClass::Failed, "{args:?}");
        assert_eq!(error.line(), format!("envtest plugin: {text}"), "{args:?}");
    }
    // Go strconv.Atoi reads a sign.
    let (result, _) = unwrap(
        &[
            stanza("file-key", &["+0"], &FILE_KEY),
            stanza("done", &[], b""),
        ],
        Arc::new(NoUi),
    );
    assert!(result.is_ok(), "{result:?}");
}

#[test]
fn test_a_second_file_key_is_an_error() {
    let (error, transport) = unwrap_error(&[
        stanza("file-key", &["0"], &FILE_KEY),
        stanza("file-key", &["0"], &FILE_KEY),
        stanza("done", &[], b""),
    ]);
    assert_eq!(error.class(), PluginClass::Failed);
    assert_eq!(
        error.line(),
        "envtest plugin: received duplicated file-key stanza"
    );
    assert_eq!(&transport.commands()[4..], ["ok"]);
}

// Go keeps an empty body as no file key: a later file key is not a
// duplicate, and with no later key the identity matches nothing.
#[test]
fn test_an_empty_file_key_body_is_no_file_key() {
    let (result, _) = unwrap(
        &[
            stanza("file-key", &["0"], b""),
            stanza("file-key", &["0"], &FILE_KEY),
            stanza("done", &[], b""),
        ],
        Arc::new(NoUi),
    );
    assert_eq!(result.expect("the unwrap").as_bytes(), &FILE_KEY);
    let (result, _) = unwrap(
        &[stanza("file-key", &["0"], b""), stanza("done", &[], b"")],
        Arc::new(NoUi),
    );
    assert!(matches!(result, Err(UnwrapError::NoMatch)), "{result:?}");
}

// Go gives a key of each length to the header MAC check. A key that is not
// 16 bytes cannot pass it.
#[test]
fn test_a_file_key_of_another_length_is_a_bad_header_mac() {
    for len in [15, 17, 32] {
        let (result, _) = unwrap(
            &[
                stanza("file-key", &["0"], &vec![1; len]),
                stanza("done", &[], b""),
            ],
            Arc::new(NoUi),
        );
        assert!(
            matches!(
                result,
                Err(UnwrapError::Invalid(InvalidStanza::PluginFileKeySize))
            ),
            "{len}: {result:?}"
        );
    }
    assert_eq!(
        InvalidStanza::PluginFileKeySize.to_string(),
        "bad header MAC"
    );
}

// An error stanza is answered with ok and stops the unwrap. The error is
// one line of the body, with the prefix of the plugin.
#[test]
fn test_an_error_stanza_is_answered_and_gives_one_line_of_its_body() {
    let (error, transport) = unwrap_error(&[
        stanza(
            "error",
            &["stanza", "0", "0"],
            b"no card present\n2 tries remaining",
        ),
        stanza("done", &[], b""),
    ]);
    assert_eq!(error.class(), PluginClass::Failed);
    assert_eq!(error.line(), "envtest plugin: no card present");
    assert_eq!(&transport.commands()[4..], ["ok"]);
}

// Go ClientUI.handle: each command of the user goes to the UI, and the
// answer is ok with the value or the choice. Each other command gets
// unsupported.
#[test]
fn test_user_commands_go_to_the_ui() {
    let ui = Recorder::new(true);
    let (result, transport) = unwrap(
        &[
            stanza("msg", &[], b"touch it"),
            stanza("request-secret", &[], b"enter PIN"),
            stanza("request-public", &[], b"name"),
            stanza("confirm", &["cGx1Z2dlZCBpbg", "c2tpcA"], b"insert the card"),
            stanza("confirm", &["eWVz"], b"go on"),
            stanza("grease-x", &["1"], b"zz"),
            stanza("file-key", &["0"], &FILE_KEY),
            stanza("done", &[], b""),
        ],
        ui.clone(),
    );
    result.expect("the unwrap");
    let name = || "envtest".to_owned();
    assert_eq!(
        ui.calls(),
        [
            Call::Message(name(), "touch it".to_owned()),
            Call::Value(name(), "enter PIN".to_owned(), true),
            Call::Value(name(), "name".to_owned(), false),
            Call::Confirm(
                name(),
                "insert the card".to_owned(),
                "plugged in".to_owned(),
                "skip".to_owned()
            ),
            Call::Confirm(name(), "go on".to_owned(), "yes".to_owned(), String::new()),
        ]
    );
    let answers = &transport.transcript()[4..];
    assert_eq!(
        answers,
        [
            stanza("ok", &[], b""),
            stanza("ok", &[], b"424242"),
            stanza("ok", &[], b"424242"),
            stanza("ok", &["yes"], b""),
            stanza("ok", &["yes"], b""),
            stanza("unsupported", &[], b""),
            stanza("ok", &[], b""),
        ]
    );
}

// A UI that fails gets fail for each command of the user, and the unwrap
// goes on. NoUi fails each call.
#[test]
fn test_a_ui_that_fails_gives_fail() {
    for ui in [Recorder::new(false) as Arc<dyn ClientUi>, Arc::new(NoUi)] {
        let (result, transport) = unwrap(
            &[
                stanza("msg", &[], b"touch it"),
                stanza("request-secret", &[], b"enter PIN"),
                stanza("confirm", &["eWVz", "bm8"], b"go on"),
                stanza("done", &[], b""),
            ],
            ui,
        );
        assert!(matches!(result, Err(UnwrapError::NoMatch)), "{result:?}");
        assert_eq!(&transport.commands()[4..], ["fail", "fail", "fail"]);
    }
}

// A confirm that Go refuses stops the unwrap with the Go text, and the UI
// gets no call.
#[test]
fn test_a_confirm_that_go_refuses_is_an_error() {
    let cases: [(&[&str], &str); 4] = [
        (
            &[],
            "malformed confirm stanza: unexpected number of arguments",
        ),
        (
            &["a", "b", "c"],
            "malformed confirm stanza: unexpected number of arguments",
        ),
        (
            &["eWVz="],
            "malformed confirm stanza: invalid YES option encoding",
        ),
        (
            &["eWVz", "!"],
            "malformed confirm stanza: invalid NO option encoding",
        ),
    ];
    for (args, text) in cases {
        let ui = Recorder::new(true);
        let transport = Arc::new(Scripted::new(&[
            stanza("confirm", args, b"go on"),
            stanza("done", &[], b""),
        ]));
        let result = plugin_identity(&transport, ui.clone())
            .unwrap_with(&header_stanzas(), &mut no_grease());
        let Err(UnwrapError::Plugin(error)) = result else {
            panic!("{args:?}: want a plugin error, got {result:?}");
        };
        assert_eq!(error.line(), format!("envtest plugin: {text}"), "{args:?}");
        assert!(ui.calls().is_empty(), "{args:?}");
    }
}

#[test]
fn test_a_stream_that_ends_before_done_is_a_protocol_error() {
    let (error, transport) = unwrap_error(&[stanza("msg", &[], b"x")]);
    assert_eq!(error.class(), PluginClass::Protocol);
    assert_eq!(error.line(), "envtest plugin: failed to read line: EOF");
    assert_eq!(transport.seen().closes, 1);
}

#[test]
fn test_a_transport_error_is_given_unchanged() {
    let transport: Arc<dyn Transport> = Arc::new(Missing);
    let identity =
        PluginIdentity::new(&identity_line(), transport, Arc::new(NoUi)).expect("an identity");
    let result = identity.unwrap_with(&header_stanzas(), &mut no_grease());
    let Err(UnwrapError::Plugin(error)) = result else {
        panic!("want a plugin error, got {result:?}");
    };
    assert_eq!(error.class(), PluginClass::NotFound);
    assert_eq!(
        error.line(),
        "envtest plugin: couldn't start plugin: not here"
    );
}

// The file decrypts through the plugin: decrypt gives each header stanza
// to the plugin, and the plugin gives the file key. With no file key, the
// decrypt is no match. No error and no Debug text holds the identity line.
#[test]
fn test_decrypt_opens_a_file_through_the_plugin() {
    let file = seal_file(
        &FILE_KEY,
        vec![other_stanza(), stanza("envtest", &[], b"x")],
        b"plain",
    );
    let transport = Arc::new(Scripted::new(&file_key_answers()));
    let identity = plugin_identity(&transport, Arc::new(NoUi));
    let mut reader = decrypt(&file[..], &identity).expect("decrypt");
    let mut plain = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut plain).expect("read");
    assert_eq!(plain, b"plain");
    let sent: Vec<Stanza> = transport
        .transcript()
        .into_iter()
        .filter(|s| s.tag == "recipient-stanza")
        .collect();
    assert_eq!(
        sent,
        [
            stanza("recipient-stanza", &["0", "other", "a"], &[1, 2, 3]),
            stanza("recipient-stanza", &["0", "envtest"], b"x"),
        ]
    );

    for answers in [
        vec![stanza("done", &[], b"")],
        vec![
            stanza("error", &[], b"no card present"),
            stanza("done", &[], b""),
        ],
    ] {
        let transport = Arc::new(Scripted::new(&answers));
        let identity = plugin_identity(&transport, Arc::new(NoUi));
        let error = decrypt(&file[..], &identity).expect_err("no key");
        for text in [error.to_string(), format!("{error:?}")] {
            crate::secret::tests::assert_hides(&text, identity_line().as_bytes());
        }
    }
}

/// A UI that records the plugin name of each wait notice. Each other call
/// fails.
#[derive(Default)]
struct Waits(Mutex<Vec<String>>);

impl Waits {
    fn names(&self) -> Vec<String> {
        self.0.lock().expect("the lock").clone()
    }
}

impl ClientUi for Waits {
    fn display_message(&self, _: &str, _: &str) -> Result<(), UiFailed> {
        Err(UiFailed)
    }

    fn request_value(&self, _: &str, _: &str, _: bool) -> Result<Secret<String>, UiFailed> {
        Err(UiFailed)
    }

    fn confirm(&self, _: &str, _: &str, _: &str, _: &str) -> Result<bool, UiFailed> {
        Err(UiFailed)
    }

    fn wait_timer(&self, name: &str) {
        self.0.lock().expect("the lock").push(name.to_owned());
    }
}

/// The output of a plugin that waits `pause` before each part of `parts`.
/// Each read gives at most one part.
struct Slow {
    parts: VecDeque<Vec<u8>>,
    pause: Duration,
}

impl Slow {
    fn new(stanzas: &[Stanza], pause: Duration) -> Slow {
        Slow {
            parts: stanzas
                .iter()
                .map(|s| script(std::slice::from_ref(s)))
                .collect(),
            pause,
        }
    }
}

impl Read for Slow {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(mut part) = self.parts.pop_front() else {
            return Ok(0);
        };
        std::thread::sleep(self.pause);
        let n = buf.len().min(part.len());
        buf[..n].copy_from_slice(&part[..n]);
        if n < part.len() {
            self.parts.push_front(part.split_off(n));
        }
        Ok(n)
    }
}

/// Runs `identity-v1` against the output `from_plugin`, with the wait
/// notice after `wait` and the UI `ui`.
fn unwrap_from(
    from_plugin: impl Read,
    wait: Duration,
    ui: &dyn ClientUi,
) -> Result<Option<Secret<Vec<u8>>>, PluginError> {
    let mut exchange = Exchange {
        name: "envtest",
        reader: StanzaReader::new(BufReader::new(from_plugin)),
        writer: StanzaWriter::new(io::sink()),
        ui,
        wait,
    };
    exchange.identity_v1(&identity_line(), &header_stanzas(), &mut no_grease())
}

// Go readStanza: a read of the plugin that gives no stanza for the wait
// time calls the wait notice of the UI one time, on another thread, with
// the plugin name. The unwrap then continues. Each slow read gives its own
// notice.
#[test]
fn test_a_slow_read_calls_the_wait_notice_once_for_each_read() {
    let ui = Waits::default();
    let slow = Slow::new(&file_key_answers(), Duration::from_millis(400));
    let key = unwrap_from(slow, Duration::from_millis(50), &ui).expect("the unwrap");
    assert_eq!(key.expect("a file key").expose(), &FILE_KEY);
    assert_eq!(ui.names(), ["envtest", "envtest"]);
}

// A read that gives its stanza before the wait time calls no notice, and
// the client does not wait for the timer: the read returns at once.
#[test]
fn test_a_prompt_read_calls_no_wait_notice_and_does_not_wait() {
    let ui = Waits::default();
    let start = Instant::now();
    let bytes = script(&file_key_answers());
    let key = unwrap_from(&bytes[..], Duration::from_secs(30), &ui).expect("the unwrap");
    assert!(key.is_some());
    assert!(ui.names().is_empty(), "{:?}", ui.names());
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
}

// The production wait is the 5 seconds of Go, for the unwrap and for the
// wrap. NoUi has the default notice, which does nothing.
#[test]
fn test_the_wait_is_five_seconds_and_no_ui_shows_no_notice() {
    assert_eq!(WAIT_NOTICE, Duration::from_secs(5));
    let recipient =
        PluginRecipient::new(&recipient_string(), Arc::new(Missing)).expect("a plugin recipient");
    assert_eq!(recipient.wait, WAIT_NOTICE);
    NoUi.wait_timer("envtest");
}

/// A transport that gives the answers `answers`, with the pause `pause`
/// before each stanza. It drops each write of the client.
struct SlowPlugin {
    answers: Vec<Stanza>,
    pause: Duration,
}

impl Transport for SlowPlugin {
    fn spawn(&self, _name: &str, _phase: Phase) -> Result<Connection, PluginError> {
        Ok(Connection::new(
            Box::new(io::sink()),
            Box::new(Slow::new(&self.answers, self.pause)),
            Box::new(Process(Arc::default())),
        ))
    }
}

/// The UI of the run in [`test_a_slow_wrap_gives_no_wait_notice`]. No other
/// test uses it.
static RUN_UI: Waits = Waits(Mutex::new(Vec::new()));

// A wrap gives no wait notice. The plugin answers each read of recipient-v1
// later than the wait, so each read of the wrap passes the wait. The wrap
// has the UI NoUi, so the UI of the run gets no notice. With the same pause
// and the same wait, each slow read of an unwrap gives that UI one notice.
// Thus the wait of the test is short enough for a notice.
#[test]
fn test_a_slow_wrap_gives_no_wait_notice() {
    let (pause, wait) = (Duration::from_millis(100), Duration::from_millis(10));
    let answers = super::ok_answers();
    let transport: Arc<dyn Transport> = Arc::new(SlowPlugin {
        answers: answers.clone(),
        pause,
    });
    let recipient = PluginRecipient::new(&recipient_string(), transport)
        .expect("a plugin recipient")
        .with_wait(wait);
    let start = Instant::now();
    let (stanzas, labels) = recipient
        .wrap_with(&FileKey::new(&FILE_KEY), &mut no_grease())
        .expect("the wrap");
    assert_eq!(stanzas.len(), 1, "{stanzas:?}");
    assert!(labels.is_empty(), "{labels:?}");
    let elapsed = start.elapsed();
    assert!(
        elapsed >= pause * 2,
        "each read passed the wait: {elapsed:?}"
    );
    assert!(RUN_UI.names().is_empty(), "{:?}", RUN_UI.names());

    let slow = Slow::new(&file_key_answers(), pause);
    unwrap_from(slow, wait, &RUN_UI).expect("the unwrap");
    assert_eq!(RUN_UI.names(), ["envtest", "envtest"]);
}
