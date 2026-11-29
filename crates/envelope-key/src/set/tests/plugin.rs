//! The ported cases of `decrypt_test.go`, `diagnose_test.go` and
//! `cancel_walk_test.go` that need a plugin. Each plugin runs in the
//! in-memory fake of `recipients::tests::fake`, with the modes of the Go
//! fake plugin. The tests of the crate `envelope` run the same cases with
//! the fake plugin binary.

use std::sync::Mutex;

use envelope_age::plugin::{
    ClientUi, Connection, Phase, Shutdown, StanzaWriter, Transport, UiFailed,
};

use super::*;
use crate::Kind;
use crate::recipients::tests::fake::{
    DEBUG_FOOTER, DEBUG_TOKEN, FATAL, FakeTransport, INCORRECT, LONG_KEY, OK, PIN, PIN_MODE,
    WRONG_PIN, fake_identity, fake_recipient,
};
use crate::terminal::tests::{Recording, counting_source};

/// A terminal source that gives a new recording terminal.
fn terminal() -> TerminalSource {
    test_terminal()
}

/// The plaintext of each test file. Go `uiPlain`.
const PLAIN: &[u8] = b"set-decrypt-fixture";

/// The plugin names of the Go tests. Go `pluginNames`.
const NAMES: [&str; 2] = ["envtest", "envtest2"];

/// Encrypts [`PLAIN`] to the fake recipient of the plugin `name`.
fn encrypt_plugin(name: &str) -> Vec<u8> {
    let fake = FakeTransport::default();
    crate::parse_recipients(&[fake_recipient(name, OK)], &fake.arc())
        .expect("the recipient")
        .encrypt_bytes(PLAIN)
        .expect("the encrypt")
}

/// A UI that answers each request of a value with the next reply, and
/// records each call. With no reply left, it fails. `on_request` runs in
/// each request, before the answer.
#[derive(Default)]
struct Prompts {
    replies: Mutex<Vec<String>>,
    requests: AtomicUsize,
    messages: AtomicUsize,
    on_request: Option<Box<dyn Fn() + Send + Sync>>,
}

impl Prompts {
    fn with_replies(replies: &[&str]) -> Arc<Prompts> {
        Arc::new(Prompts {
            replies: Mutex::new(replies.iter().rev().map(|r| (*r).to_owned()).collect()),
            ..Prompts::default()
        })
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

impl ClientUi for Prompts {
    fn display_message(&self, _: &str, _: &str) -> Result<(), UiFailed> {
        self.messages.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn request_value(&self, _: &str, _: &str, _: bool) -> Result<Secret<String>, UiFailed> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        if let Some(on_request) = &self.on_request {
            on_request();
        }
        let reply = self.replies.lock().expect("the lock").pop();
        reply.map(Secret::new).ok_or(UiFailed)
    }

    fn confirm(&self, _: &str, _: &str, _: &str, _: &str) -> Result<bool, UiFailed> {
        Err(UiFailed)
    }
}

/// A set of one identity file for each mode of the plugin `name`, in mode
/// order, with the transport `fake`. Gives the set and the paths. Go
/// `pluginSet`.
fn plugin_set(
    dir: &TempDir,
    fake: &FakeTransport,
    name: &str,
    modes: &[u8],
) -> (Set, Vec<PathBuf>) {
    let paths: Vec<PathBuf> = modes
        .iter()
        .enumerate()
        .map(|(i, &mode)| {
            let body = format!("{}\n", fake_identity(name, mode));
            dir.write(&format!("{name}-{i}.txt"), body.as_bytes())
        })
        .collect();
    let set = Set::load(&paths, no_cancel())
        .expect("load")
        .with_transport(fake.arc())
        .with_terminal(terminal());
    (set, paths)
}

/// Asserts that no text of `error` holds a part of a plugin identity line
/// after the name, or a native identity line. Go `assertNoQuotedIdentityLine`.
#[track_caller]
fn assert_no_identity_line(error: &Error, lines: &[String]) {
    assert_no_identity_prefix(error);
    for text in [
        error.to_string(),
        format!("{error:?}"),
        format!("{error:#?}"),
    ] {
        for line in lines {
            let (_, data) = line.rsplit_once('1').expect("a bech32 separator");
            assert!(!text.contains(data), "the error holds the data part");
            assert!(!text.contains(line.as_str()), "the error holds the line");
        }
        assert!(!text.contains("exec:"), "the error holds raw exec text");
    }
}

/// The plugin identity lines of the fake plugin `name` for each mode.
fn lines(name: &str, modes: &[u8]) -> Vec<String> {
    modes
        .iter()
        .map(|&mode| fake_identity(name, mode))
        .collect()
}

fn is_failed(error: &Error) -> bool {
    matches!(error, Error::PluginFailed { .. })
}

// TestSetDecryptFatalThenWorkingPlugin: a plugin that fails does not stop
// the next plugin identity, in each order. The identities do not change.
#[test]
fn test_fatal_then_working_plugin() {
    let dir = TempDir::new();
    let file = encrypt_plugin("envtest");
    for modes in [[FATAL, OK], [OK, FATAL]] {
        let fake = FakeTransport::default();
        let (set, paths) = plugin_set(&dir, &fake, "envtest", &modes);
        let before: Vec<(Kind, Option<PathBuf>)> = set
            .identities()
            .iter()
            .map(|id| (id.kind(), id.source().map(Path::to_path_buf)))
            .collect();
        let (plain, opener) = set.decrypt_bytes(&file).expect("decrypt");
        assert_eq!(plain.expose(), PLAIN, "{modes:?}");
        assert_eq!(opener.kind(), Kind::Plugin);
        let at = modes.iter().position(|&m| m == OK).expect("an OK mode");
        assert_eq!(opener.source(), Some(paths[at].as_path()));
        let after: Vec<(Kind, Option<PathBuf>)> = set
            .identities()
            .iter()
            .map(|id| (id.kind(), id.source().map(Path::to_path_buf)))
            .collect();
        assert_eq!(before, after, "the identities changed");
        assert_eq!(before.len(), 2);
        assert!(before.iter().all(|(kind, _)| *kind == Kind::Plugin));
    }
}

// TestSetDecryptJoinedDiagnosisNamesSource: two plugins that fail give one
// line each. Each line names the plugin binary and its -identity path, and
// no line quotes the identity line.
#[test]
fn test_joined_diagnosis_names_each_source() {
    let dir = TempDir::new();
    let fake = FakeTransport::default();
    let (set, paths) = plugin_set(&dir, &fake, "envtest", &[FATAL, FATAL]);
    let error = set
        .decrypt_bytes(&encrypt_plugin("envtest"))
        .expect_err("two failures");
    assert!(error.any(&is_failed), "{error:?}");
    let text = error.to_string();
    let want: Vec<String> = paths
        .iter()
        .map(|path| {
            format!(
                "age plugin failed: age-plugin-envtest ({}): envtest plugin: no card present",
                path.display()
            )
        })
        .collect();
    assert_eq!(text, want.join("\n"));
    assert!(!text.contains("\n\n"), "{text}");
    assert_no_identity_line(&error, &lines("envtest", &[FATAL, FATAL]));
}

// TestSetNativeSuccessSkipsPlugin: the native identity comes first and
// opens the file, so the plugin does not start and the UI gets no call.
#[test]
fn test_native_success_skips_the_plugin() {
    let dir = TempDir::new();
    let native = dir.write("native.txt", format!("{}\n", age_key_line("a")).as_bytes());
    let plugin = dir.write(
        "plugin.txt",
        format!("{}\n", fake_identity("envtest", PIN_MODE)).as_bytes(),
    );
    let fake = FakeTransport::default();
    let ui = Prompts::with_replies(&[PIN]);
    let set = Set::load(&[plugin, native], no_cancel())
        .expect("load")
        .with_transport(fake.arc())
        .with_ui(ui.clone());
    let kinds: Vec<Kind> = set.identities().iter().map(Identity::kind).collect();
    assert_eq!(kinds, [Kind::Native, Kind::Plugin], "natives first");
    set.decrypt_bytes(&age_file("x25519-1")).expect("decrypt");
    assert_eq!(set.interactions(), 0, "the plugin was tried");
    assert!(fake.log().spawns.is_empty(), "a plugin started");
    assert_eq!(ui.requests(), 0, "the PIN was asked");
}

// TestSetDecryptPINAfterSuccessNeverInvoked: an OK plugin opens the file,
// so the PIN identity after it is not tried.
#[test]
fn test_pin_identity_after_a_success_is_not_tried() {
    let dir = TempDir::new();
    let fake = FakeTransport::default();
    let ui = Prompts::with_replies(&[PIN]);
    let (set, _) = plugin_set(&dir, &fake, "envtest", &[OK, PIN_MODE]);
    let set = set.with_ui(ui.clone());
    let (plain, _) = set
        .decrypt_bytes(&encrypt_plugin("envtest"))
        .expect("decrypt");
    assert_eq!(plain.expose(), PLAIN);
    assert_eq!(set.interactions(), 1);
    assert_eq!(fake.unwraps(), 1);
    assert_eq!(ui.requests(), 0, "the PIN identity was tried");
}

// The PIN identity gets its PIN through the UI, and the plugin gives the
// file key. The UI on the terminal answers fail to the request, and the
// plugin fails.
#[test]
fn test_pin_identity_asks_the_ui() {
    let dir = TempDir::new();
    let file = encrypt_plugin("envtest");
    let fake = FakeTransport::default();
    let ui = Prompts::with_replies(&[PIN]);
    let (set, _) = plugin_set(&dir, &fake, "envtest", &[PIN_MODE]);
    let set = set.with_ui(ui.clone());
    let (plain, _) = set.decrypt_bytes(&file).expect("decrypt");
    assert_eq!(plain.expose(), PLAIN);
    assert_eq!(ui.requests(), 1);

    // The UI on the terminal answers fail to a request of a value.
    let (set, paths) = plugin_set(&dir, &fake, "envtest", &[PIN_MODE]);
    let error = set.decrypt_bytes(&file).expect_err("no value");
    assert_eq!(
        error.to_string(),
        format!(
            "age plugin failed: age-plugin-envtest ({}): envtest plugin: client failed to \
             request value",
            paths[0].display()
        )
    );
}

// TestSetDecryptI13OneIdentityPerCall: each decrypt call gets one identity.
// Each start of the plugin gets one add-identity, and decrypt_to opens the
// source one time for each attempt.
#[test]
fn test_each_plugin_attempt_gets_one_identity() {
    let dir = TempDir::new();
    let fake = FakeTransport::default();
    let (set, _) = plugin_set(&dir, &fake, "envtest", &[FATAL, OK]);
    let file = encrypt_plugin("envtest");
    let opens = Cell::new(0);
    let mut out = Vec::new();
    let n = set
        .decrypt_to(&mut out, || {
            opens.set(opens.get() + 1);
            file.as_slice()
        })
        .expect("decrypt");
    assert_eq!(opens.get(), 2, "TestSetDecryptToOpenOncePerAttempt");
    assert_eq!(n, PLAIN.len() as u64);
    assert_eq!(out, PLAIN);
    let log = fake.log();
    assert_eq!(log.spawns.len(), 2);
    for commands in &log.commands {
        let adds = commands.iter().filter(|c| *c == "add-identity").count();
        assert_eq!(adds, 1, "{commands:?}");
    }
    assert_eq!(log.identities, lines("envtest", &[FATAL, OK]));
}

/// A reader that each attempt shares, so the first attempt consumes it.
struct Shared(Rc<RefCell<io::Cursor<Vec<u8>>>>);

impl io::Read for Shared {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.borrow_mut().read(buf)
    }
}

// TestSetDecryptToConsumedReaderFailsSecondAttempt: a reader that the first
// attempt consumed fails the second attempt, and nothing is written. A new
// reader for each attempt opens the file.
#[test]
fn test_decrypt_to_with_a_consumed_reader_fails_the_second_attempt() {
    let dir = TempDir::new();
    let fake = FakeTransport::default();
    let (set, _) = plugin_set(&dir, &fake, "envtest", &[FATAL, OK]);
    let file = encrypt_plugin("envtest");
    let shared = Shared(Rc::new(RefCell::new(io::Cursor::new(file.clone()))));
    let mut out = Vec::new();
    let error = set
        .decrypt_to(&mut out, || Shared(Rc::clone(&shared.0)))
        .expect_err("a consumed reader");
    assert!(out.is_empty(), "a consumed retry wrote bytes");
    assert!(error.any_crypt(&is_malformed), "{error:?}");
    let n = set
        .decrypt_to(&mut out, || file.as_slice())
        .expect("a new reader");
    assert_eq!(n, PLAIN.len() as u64);
    assert_eq!(out, PLAIN);
}

// TestSetInteractionsTable: one interaction for each plugin attempt, up to
// the first success.
#[test]
fn test_interactions_table() {
    let dir = TempDir::new();
    let file = encrypt_plugin("envtest");
    let cases: [(&[u8], usize); 6] = [
        (&[OK], 1),
        (&[OK, FATAL], 1),
        (&[FATAL, OK], 2),
        (&[OK, FATAL, PIN_MODE], 1),
        (&[FATAL, OK, PIN_MODE], 2),
        (&[FATAL, FATAL, OK], 3),
    ];
    for (modes, want) in cases {
        let fake = FakeTransport::default();
        let (set, _) = plugin_set(&dir, &fake, "envtest", modes);
        let (plain, _) = set.decrypt_bytes(&file).expect("decrypt");
        assert_eq!(plain.expose(), PLAIN);
        assert_eq!(set.interactions(), want, "{modes:?}");
        assert_eq!(fake.unwraps(), want, "{modes:?}");
    }
}

// TestSetInteractionsNativeZero: a native decrypt counts no interaction,
// also in a bundle.
#[test]
fn test_native_decrypt_counts_no_interaction() {
    let dir = TempDir::new();
    let set = load_lines(&dir, &[age_key_line("a")]);
    set.decrypt_bytes(&age_file("x25519-1")).expect("decrypt");
    assert_eq!(set.interactions(), 0);
    let mut set = Set::of(vec![identity(&age_key_line("a"))], no_cancel());
    set.bundle = true;
    set.decrypt_bytes(&age_file("x25519-1")).expect("decrypt");
    assert_eq!(set.interactions(), 0);
}

// TestSetDecryptMalformedNotPluginFailed: a file that is not an age file is
// refused before the plugin is asked. The diagnosis is the malformed file,
// not a plugin failure, and no interaction is counted.
#[test]
fn test_malformed_file_is_not_a_plugin_failure() {
    let dir = TempDir::new();
    let fake = FakeTransport::default();
    let (set, _) = plugin_set(&dir, &fake, "envtest", &[OK]);
    let error = set
        .decrypt_bytes(b"this is not age ciphertext")
        .expect_err("malformed");
    assert_eq!(error.to_string(), "malformed age file");
    assert!(error.any_crypt(&is_malformed));
    assert!(!error.any(&is_failed));
    assert_eq!(set.interactions(), 0);
    assert!(fake.log().spawns.is_empty());
}

// A plugin that gives a file key of 17 bytes: the header MAC check fails,
// as in Go. The diagnosis is the malformed file, not a plugin failure and
// not a missing stanza. The attempt counts one interaction.
#[test]
fn test_file_key_of_another_length_is_a_malformed_file() {
    let dir = TempDir::new();
    let fake = FakeTransport::default();
    let (set, _) = plugin_set(&dir, &fake, "envtest", &[LONG_KEY]);
    let error = set
        .decrypt_bytes(&encrypt_plugin("envtest"))
        .expect_err("a bad header MAC");
    assert_eq!(error.to_string(), "malformed age file");
    assert!(error.any_crypt(&is_malformed), "{error:?}");
    assert!(!error.any(&is_failed), "{error:?}");
    assert!(
        !error.any(&|e| matches!(e, Error::PluginNoMatch { .. })),
        "{error:?}"
    );
    assert_eq!(set.interactions(), 1);
    assert_eq!(fake.unwraps(), 1);
}

// TestErrPluginNotInstalled: a plugin that is not installed gives the Go
// text, and the loop goes on.
#[test]
fn test_plugin_not_installed() {
    let dir = TempDir::new();
    let fake = FakeTransport::default();
    let (set, _) = plugin_set(&dir, &fake, "nosuch", &[OK]);
    let error = set
        .decrypt_bytes(&age_file("x25519-1"))
        .expect_err("not installed");
    assert!(
        matches!(&error, Error::Joined(e) if matches!(e.as_slice(), [Error::PluginNotInstalled { name }] if name == "nosuch")),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        "age plugin binary is not installed: age-plugin-nosuch is not installed; install it with \
         Homebrew, Nix, your distro package, or cargo install"
    );
    assert_eq!(set.interactions(), 1);
    assert_no_identity_line(&error, &lines("nosuch", &[OK]));
}

// TestErrPluginFailed: an error stanza gives the failed diagnosis with one
// line, for each plugin name.
#[test]
fn test_plugin_failed() {
    let dir = TempDir::new();
    for name in NAMES {
        let fake = FakeTransport::default();
        let (set, paths) = plugin_set(&dir, &fake, name, &[FATAL]);
        let error = set
            .decrypt_bytes(&encrypt_plugin(name))
            .expect_err("failed");
        assert!(error.any(&is_failed), "{error:?}");
        assert_eq!(
            error.to_string(),
            format!(
                "age plugin failed: age-plugin-{name} ({}): {name} plugin: no card present",
                paths[0].display()
            )
        );
        assert!(!error.to_string().contains('\n'));
        assert_no_identity_line(&error, &lines(name, &[FATAL]));
    }
}

// TestErrPluginProtocol: a plugin that does not speak the protocol gives
// the protocol diagnosis, with no raw exec text.
#[test]
fn test_plugin_protocol() {
    let dir = TempDir::new();
    let fake = FakeTransport::default();
    let (set, _) = plugin_set(&dir, &fake, "envgarbage", &[OK]);
    let error = set
        .decrypt_bytes(&age_file("x25519-1"))
        .expect_err("protocol");
    assert!(
        matches!(&error, Error::Joined(e) if matches!(e.as_slice(), [Error::PluginProtocol { .. }])),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        "age plugin protocol error: age-plugin-envgarbage"
    );
    assert!(!error.to_string().contains("exec:"));
    assert_no_identity_line(&error, &lines("envgarbage", &[OK]));
}

// TestErrIncorrectIdentityNoEnvelopeSentinel: a plugin that finds no stanza
// gives the age text with the prefix of the client, and no plugin sentinel
// and no wrong identity sentinel.
#[test]
fn test_incorrect_identity_has_no_envelope_sentinel() {
    let dir = TempDir::new();
    for name in NAMES {
        let fake = FakeTransport::default();
        let (set, _) = plugin_set(&dir, &fake, name, &[INCORRECT]);
        let error = set
            .decrypt_bytes(&encrypt_plugin(name))
            .expect_err("no match");
        assert_eq!(
            error.to_string(),
            format!("{name} plugin: incorrect identity for recipient block")
        );
        assert!(error.any(&|e| matches!(e, Error::PluginNoMatch { .. })));
        assert!(!error.any(&|e| matches!(
            e,
            Error::PluginNotInstalled { .. }
                | Error::PluginFailed { .. }
                | Error::PluginProtocol { .. }
        )));
        assert!(!error.any_crypt(&is_wrong), "the wrong identity sentinel");
        assert_no_identity_line(&error, &lines(name, &[INCORRECT]));
    }
}

// TestOneLinePluginDebugFooter: a plugin error of many lines with a footer
// and a token that looks like a secret gives its first line only. The UI
// gets no line of it.
#[test]
fn test_debug_footer_gives_one_line() {
    let dir = TempDir::new();
    for name in NAMES {
        let fake = FakeTransport::default();
        let ui = Prompts::with_replies(&[]);
        let (set, paths) = plugin_set(&dir, &fake, name, &[DEBUG_FOOTER, WRONG_PIN]);
        let set = set.with_ui(ui.clone());
        let error = set
            .decrypt_bytes(&encrypt_plugin(name))
            .expect_err("failed");
        let text = error.to_string();
        assert_eq!(
            text,
            format!(
                "age plugin failed: age-plugin-{name} ({}): {name} plugin: incorrect PIN for this \
                 identity\nage plugin failed: age-plugin-{name} ({}): {name} plugin: client \
                 failed to request value",
                paths[0].display(),
                paths[1].display()
            )
        );
        for text in [text, format!("{error:?}")] {
            assert!(!text.contains("https://"), "{text}");
            assert!(!text.contains("example.invalid"), "{text}");
            assert!(!text.contains(DEBUG_TOKEN), "{text}");
            assert!(!text.contains("tries remaining"), "{text}");
        }
        assert_eq!(ui.messages.load(Ordering::SeqCst), 0);
        assert_no_identity_line(&error, &lines(name, &[DEBUG_FOOTER, WRONG_PIN]));
    }
}

// The acceptance criterion: a plugin that is absent, that does not speak
// the protocol, that fails, or that finds no stanza never stops a later
// identity from being tried. Each attempt counts one interaction.
#[test]
fn test_absent_or_failing_plugins_never_stop_a_later_identity() {
    let dir = TempDir::new();
    let fake = FakeTransport::default();
    let bodies = [
        fake_identity("nosuch", OK),
        fake_identity("envgarbage", OK),
        fake_identity("envtest", FATAL),
        fake_identity("envtest", INCORRECT),
        fake_identity("envtest", DEBUG_FOOTER),
        fake_identity("envtest", OK),
    ];
    let set = load_lines(&dir, &bodies).with_transport(fake.arc());
    let (plain, opener) = set
        .decrypt_bytes(&encrypt_plugin("envtest"))
        .expect("decrypt");
    assert_eq!(plain.expose(), PLAIN);
    assert_eq!(opener.source(), Some(dir.join("id-5.txt").as_path()));
    assert_eq!(set.interactions(), 6);
    assert_eq!(fake.unwraps(), 5, "nosuch does not start");

    // A native identity that does not match comes first, and the plugin
    // still opens the file.
    let set = load_lines(&dir, &[fake_identity("envtest", OK), age_key_line("b")])
        .with_transport(fake.arc());
    let (_, opener) = set
        .decrypt_bytes(&encrypt_plugin("envtest"))
        .expect("decrypt");
    assert_eq!(opener.kind(), Kind::Plugin);
}

// TestDiagnoseMatrixNoQuotedIdentity: no error of the load, of a key query
// or of an attempt holds the identity line. The Debug output of the set
// and of each identity holds no part of it.
#[test]
fn test_no_error_and_no_debug_text_holds_the_identity_line() {
    let dir = TempDir::new();
    let fake = FakeTransport::default();
    let all = [
        fake_identity("nosuch", OK),
        fake_identity("envgarbage", OK),
        fake_identity("envtest", FATAL),
        fake_identity("envtest", INCORRECT),
        fake_identity("envtest", DEBUG_FOOTER),
    ];
    let set = load_lines(&dir, &all).with_transport(fake.arc());
    let mut errors = vec![
        set.decrypt_bytes(&encrypt_plugin("envtest"))
            .expect_err("no open"),
        set.identities()[0].recipient_string().expect_err("none"),
        set.identities()[0].manifest_mac_key().expect_err("none"),
        set.key_for(1, 0).expect_err("no scalar"),
    ];
    let mut out = Vec::new();
    let file = encrypt_plugin("envtest");
    errors.push(
        set.decrypt_to(&mut out, || file.as_slice())
            .expect_err("no open"),
    );
    let truncated = dir.write("t.txt", b"AGE-PLUGIN-ENVTEST-1\n");
    errors.push(Set::load(&[truncated], no_cancel()).expect_err("invalid"));
    for error in &errors {
        assert_no_identity_line(error, &all);
    }
    for text in [
        format!("{set:?}"),
        format!("{set:#?}"),
        format!("{:?}", set.identities()),
    ] {
        for line in &all {
            let (_, data) = line.rsplit_once('1').expect("a separator");
            assert!(!text.contains(data), "{text}");
        }
        assert!(!text.to_ascii_uppercase().contains("AGE-PLUGIN-"), "{text}");
    }
}

// The plugin gets the identity line as the file gives it, with no change of
// case, after the carriage return is removed.
#[test]
fn test_plugin_gets_the_identity_line_of_the_file() {
    let dir = TempDir::new();
    let fake = FakeTransport::default();
    let line = fake_identity("envtest", OK);
    let path = dir.write("id.txt", format!("# comment\r\n{line}\r\n").as_bytes());
    let set = Set::load(&[path], no_cancel())
        .expect("load")
        .with_transport(fake.arc())
        .with_terminal(terminal());
    set.decrypt_bytes(&encrypt_plugin("envtest"))
        .expect("decrypt");
    assert_eq!(fake.log().identities, [line]);
    assert_eq!(fake.log().spawns, [("envtest".to_owned(), Phase::Identity)]);
}

// TestCancelledPromptStopsPluginWalk: a cancel at the PIN prompt of the
// first identity stops the walk before the second plugin starts. The error
// holds the cancel.
#[test]
fn test_cancel_at_a_prompt_stops_the_plugin_walk() {
    let dir = TempDir::new();
    let fake = FakeTransport::default();
    let cancel = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&cancel);
    // The UI sets the token and fails the request, as a canceled terminal
    // read does.
    let ui = Arc::new(Prompts {
        on_request: Some(Box::new(move || flag.store(true, Ordering::SeqCst))),
        ..Prompts::default()
    });
    let paths: Vec<PathBuf> = (0..2)
        .map(|i| {
            let body = format!("{}\n", fake_identity("envtest", PIN_MODE));
            dir.write(&format!("pin-{i}.txt"), body.as_bytes())
        })
        .collect();
    let set = Set::load(&paths, cancel)
        .expect("load")
        .with_transport(fake.arc())
        .with_ui(ui.clone());
    let error = set
        .decrypt_bytes(&encrypt_plugin("envtest"))
        .expect_err("canceled");
    assert!(error.any_crypt(&is_canceled), "{error:?}");
    assert_eq!(
        error.to_string(),
        format!(
            "age plugin failed: age-plugin-envtest ({}): envtest plugin: client failed to \
             request value\ncontext canceled",
            paths[0].display()
        )
    );
    assert_eq!(ui.requests(), 1);
    assert_eq!(set.interactions(), 1);
    assert_eq!(fake.unwraps(), 1);
}

// TestCancelledSetStartsNoPluginAtAnySite: after a cancel, a later decrypt
// of the same set starts no plugin.
#[test]
fn test_canceled_set_starts_no_plugin() {
    let dir = TempDir::new();
    let fake = FakeTransport::default();
    let (set, _) = plugin_set(&dir, &fake, "envtest", &[OK, OK]);
    let file = encrypt_plugin("envtest");
    set.decrypt_bytes(&file).expect("decrypt");
    assert_eq!(set.interactions(), 1);
    assert_eq!(fake.unwraps(), 1);
    set.cancel.store(true, Ordering::SeqCst);
    let error = set.decrypt_bytes(&file).expect_err("canceled");
    assert!(error.any_crypt(&is_canceled), "{error:?}");
    assert_eq!(error.to_string(), "context canceled");
    let mut out = Vec::new();
    let error = set
        .decrypt_to(&mut out, || file.as_slice())
        .expect_err("canceled");
    assert!(error.any_crypt(&is_canceled), "{error:?}");
    assert_eq!(set.interactions(), 1);
    assert_eq!(fake.unwraps(), 1);
}

// The cancel of a reader in the header of a plugin attempt stays the
// cancel: Go keeps context.Canceled in its diagnosis.
#[test]
fn test_cancel_of_the_reader_in_a_plugin_attempt_stays_the_cancel() {
    struct CanceledReader;
    impl io::Read for CanceledReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(envelope_crypt::Canceled.into_io())
        }
    }
    let dir = TempDir::new();
    let fake = FakeTransport::default();
    let (set, _) = plugin_set(&dir, &fake, "envtest", &[OK]);
    let mut out = Vec::new();
    let error = set
        .decrypt_to(&mut out, || CanceledReader)
        .expect_err("canceled");
    assert_eq!(error.to_string(), "context canceled");
    assert!(error.any_crypt(&is_canceled));
    assert!(fake.log().spawns.is_empty());
}

// A payload failure after the plugin gave the file key goes on unchanged:
// it is not a plugin failure.
#[test]
fn test_payload_failure_after_an_unwrap_is_not_a_plugin_failure() {
    let dir = TempDir::new();
    let fake = FakeTransport::default();
    let (set, _) = plugin_set(&dir, &fake, "envtest", &[OK]);
    let mut file = encrypt_plugin("envtest");
    let last = file.len() - 1;
    file[last] ^= 1;
    let error = set.decrypt_bytes(&file).expect_err("a bad chunk");
    assert!(!error.any(&is_failed), "{error:?}");
    assert!(
        error.any(&|e| matches!(e, Error::Crypt(envelope_crypt::Error::Io(_)))),
        "{error:?}"
    );
    assert_eq!(set.interactions(), 1);
}

/// A transport whose plugin sends `msg` with `MESSAGE` and then `done` in
/// `identity-v1`. It counts its starts.
#[derive(Default)]
struct Messenger {
    spawns: AtomicUsize,
}

/// The message of [`Messenger`].
const MESSAGE: &str = "touch the key";

/// The end of a plugin of [`Messenger`].
struct Exit;

impl Shutdown for Exit {
    fn shutdown(self: Box<Self>) -> io::Result<()> {
        Ok(())
    }
}

impl Transport for Messenger {
    fn spawn(&self, _name: &str, _phase: Phase) -> Result<Connection, envelope_age::PluginError> {
        self.spawns.fetch_add(1, Ordering::SeqCst);
        let mut writer = StanzaWriter::new(Vec::new());
        writer
            .write_command("msg", &[], MESSAGE.as_bytes())
            .expect("write");
        writer.write_command("done", &[], &[]).expect("write");
        Ok(Connection::new(
            Box::new(io::sink()),
            Box::new(io::Cursor::new(writer.into_inner())),
            Box::new(Exit),
        ))
    }
}

// The plugin UI of a run with a terminal writes the msg of the plugin on
// the terminal. The set opens the terminal one time, at the first plugin
// attempt, also for two attempts.
#[test]
fn test_plugin_message_goes_to_the_terminal() {
    let dir = TempDir::new();
    let paths = [
        dir.write(
            "a.txt",
            format!("{}\n", fake_identity("envtest", OK)).as_bytes(),
        ),
        dir.write(
            "b.txt",
            format!("{}\n", fake_identity("envtest", INCORRECT)).as_bytes(),
        ),
    ];
    let messenger = Arc::new(Messenger::default());
    let recording = Arc::new(Recording::default());
    let (source, opens) = counting_source(Some(Arc::clone(&recording)));
    let set = Set::load(&paths, no_cancel())
        .expect("load")
        .with_transport(messenger.clone())
        .with_terminal(source);
    assert_eq!(
        opens.load(Ordering::SeqCst),
        0,
        "the load opened the terminal"
    );
    set.decrypt_bytes(&encrypt_plugin("envtest"))
        .expect_err("no file key");
    assert_eq!(recording.lines(), [MESSAGE, MESSAGE]);
    assert_eq!(messenger.spawns.load(Ordering::SeqCst), 2);
    assert_eq!(opens.load(Ordering::SeqCst), 1);
    assert_eq!(set.interactions(), 2);
}

// TestClientUINoTerminalStartsNoPlugin: with no terminal, the attempt of a
// plugin identity gives ErrNoTerminal unchanged, after the source was
// asked, and no plugin starts. The attempt counts no interaction. A set
// with no terminal source fails closed in the same way.
#[test]
fn test_no_terminal_starts_no_plugin() {
    let dir = TempDir::new();
    let fake = FakeTransport::default();
    let file = encrypt_plugin("envtest");
    let path = dir.write(
        "id.txt",
        format!("{}\n", fake_identity("envtest", OK)).as_bytes(),
    );
    let (source, opens) = counting_source(None);
    let with_source = Set::load(std::slice::from_ref(&path), no_cancel())
        .expect("load")
        .with_transport(fake.arc())
        .with_terminal(source);
    let with_none = Set::load(&[path], no_cancel())
        .expect("load")
        .with_transport(fake.arc());
    for set in [with_source, with_none] {
        let error = set.decrypt_bytes(&file).expect_err("no terminal");
        assert!(
            matches!(&error, Error::Joined(errors) if matches!(errors.as_slice(), [Error::NoTerminal])),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            "this identity needs a terminal to prompt on"
        );
        assert_eq!(set.interactions(), 0);
    }
    assert_eq!(opens.load(Ordering::SeqCst), 1, "the source was not asked");
    assert!(fake.log().spawns.is_empty(), "a plugin started");
}

// TestNativeWithPluginDoesNotOpenTerminal: the native identity opens the
// file, so the set never opens the terminal.
#[test]
fn test_native_success_opens_no_terminal() {
    let dir = TempDir::new();
    let native = dir.write("native.txt", format!("{}\n", age_key_line("a")).as_bytes());
    let plugin = dir.write(
        "plugin.txt",
        format!("{}\n", fake_identity("envtest", PIN_MODE)).as_bytes(),
    );
    let fake = FakeTransport::default();
    let (source, opens) = counting_source(Some(Arc::new(Recording::default())));
    let set = Set::load(&[plugin, native], no_cancel())
        .expect("load")
        .with_transport(fake.arc())
        .with_terminal(source);
    set.decrypt_bytes(&age_file("x25519-1")).expect("decrypt");
    assert_eq!(opens.load(Ordering::SeqCst), 0, "the terminal was opened");
    assert!(fake.log().spawns.is_empty(), "a plugin started");
}
