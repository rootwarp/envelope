//! The tests of the fake age plugin `age-plugin-envtest`.
//!
//! A small client of the plugin protocol starts the installed fake binary
//! and talks to it over the stanza channel of `envelope-age`. The client
//! answers each question of the plugin from a list of answers, and records
//! each stanza of the plugin. The real client of the protocol is not part
//! of this test.
//!
//! The expected results are the results of the Go fake
//! `legacy/test/fakeplugin` with the Go client. The interop stage `plugin`
//! of `scripts/interop.sh` runs the Go tests against this binary.
//!
//! Run these tests with `cargo test -p envelope --features fakeplugin`.

#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod common;
#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod fakeplugin;

use std::collections::VecDeque;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use envelope::plugin_process::ProcessTransport;
use envelope_age::plugin::{Phase, StanzaReader, StanzaWriter, Transport};
use envelope_age::{ChannelError, FileKey, Identity, Stanza, UnwrapError, decrypt};

use fakeplugin::{FakePlugins, Mode, NAMES, PIN, identity, install_fake_plugin, recipient};

const FILE_KEY: [u8; 16] = *b"fedcba9876543210";

/// The wrap of the fake: each byte XOR 0x5a.
fn xor(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|b| b ^ 0x5a).collect()
}

/// The answers of the client to the questions of the plugin.
#[derive(Default)]
struct Answers {
    /// The value for `request-secret`. `None` answers `fail`.
    secret: Option<Vec<u8>>,
    /// The choices for each `confirm`, in order. The answer is no after the
    /// last one.
    confirms: VecDeque<bool>,
}

/// One stanza of the plugin that the client saw.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    RecipientStanza(Vec<String>, Vec<u8>),
    Labels(Vec<String>),
    FileKey(Vec<String>, Vec<u8>),
    Error(Vec<String>, String),
    RequestSecret(String),
    Confirm(Vec<String>, String),
    /// A command that the client does not know, for example grease.
    Unsupported,
}

/// The end of a conversation.
#[derive(Debug)]
struct Outcome {
    events: Vec<Event>,
    /// Tells if the plugin sent `done`.
    done: bool,
    status: ExitStatus,
}

impl Outcome {
    /// The events with no grease.
    fn stanzas(&self) -> Vec<Event> {
        self.events
            .iter()
            .filter(|e| **e != Event::Unsupported)
            .cloned()
            .collect()
    }
}

/// A started fake plugin and the two streams of the client.
struct Client {
    child: Child,
    reader: StanzaReader<BufReader<ChildStdout>>,
    writer: StanzaWriter<ChildStdin>,
}

impl Client {
    /// Starts `age-plugin-<name>` of `plugins` for `phase`, with the
    /// environment of the plugins and the temporary directory as the
    /// working directory.
    #[expect(clippy::disallowed_types, reason = "the test starts the fake plugin")]
    fn start(plugins: &FakePlugins, name: &str, phase: Phase) -> Client {
        let mut command = std::process::Command::new(plugins.path(name));
        command
            .arg(format!("--age-plugin={}", phase.as_str()))
            .current_dir(std::env::temp_dir())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = plugins
            .apply(&mut command)
            .spawn()
            .expect("start the plugin");
        let stdin = child.stdin.take().expect("a stdin pipe");
        let stdout = child.stdout.take().expect("a stdout pipe");
        Client {
            child,
            reader: StanzaReader::new(BufReader::new(stdout)),
            writer: StanzaWriter::new(stdin),
        }
    }

    fn send(&mut self, tag: &str, args: &[&str], body: &[u8]) {
        self.writer
            .write_command(tag, args, body)
            .expect("write a stanza to the plugin");
    }

    /// Sends the first phase of `recipient-v1`: the recipients, a grease
    /// stanza, the file key, the label extension and `done`.
    fn wrap(&mut self, recipients: &[String], file_key: &[u8]) {
        for r in recipients {
            self.send("add-recipient", &[r], &[]);
        }
        self.send("grease-client", &["1"], b"grease");
        self.send("wrap-file-key", &[], file_key);
        self.send("extension-labels", &[], &[]);
        self.send("done", &[], &[]);
    }

    /// Sends the first phase of `identity-v1`: the identities, a grease
    /// stanza, the stanzas of one file and `done`.
    fn unwrap(&mut self, identities: &[String], stanzas: &[Stanza]) {
        for i in identities {
            self.send("add-identity", &[i], &[]);
        }
        self.send("grease-client", &[], &[]);
        for s in stanzas {
            let mut args = vec!["0", s.tag.as_str()];
            args.extend(s.args.iter().map(String::as_str));
            self.send("recipient-stanza", &args, &s.body);
        }
        self.send("done", &[], &[]);
    }

    /// Answers the plugin until it sends `done` or ends its stdout. Then
    /// closes the stdin of the plugin and waits for it.
    fn serve(mut self, mut answers: Answers) -> Outcome {
        let mut events = Vec::new();
        let mut done = false;
        loop {
            let s = match self.reader.read_stanza() {
                Ok(s) => s,
                Err(ChannelError::End) => break,
                Err(e) => panic!("read from the plugin: {e}"),
            };
            let text = || String::from_utf8(s.body.clone()).expect("a UTF-8 body");
            match s.tag.as_str() {
                "done" => {
                    done = true;
                    break;
                }
                "recipient-stanza" => {
                    events.push(Event::RecipientStanza(s.args.clone(), s.body.clone()));
                    self.send("ok", &[], &[]);
                }
                "labels" => {
                    events.push(Event::Labels(s.args.clone()));
                    self.send("ok", &[], &[]);
                }
                "file-key" => {
                    events.push(Event::FileKey(s.args.clone(), s.body.clone()));
                    self.send("ok", &[], &[]);
                }
                "error" => {
                    events.push(Event::Error(s.args.clone(), text()));
                    self.send("ok", &[], &[]);
                }
                "request-secret" => {
                    events.push(Event::RequestSecret(text()));
                    match &answers.secret {
                        Some(value) => self.send("ok", &[], value),
                        None => self.send("fail", &[], &[]),
                    }
                }
                "confirm" => {
                    events.push(Event::Confirm(s.args.clone(), text()));
                    let yes = answers.confirms.pop_front().unwrap_or(false);
                    self.send("ok", &[if yes { "yes" } else { "no" }], &[]);
                }
                _ => {
                    events.push(Event::Unsupported);
                    self.send("unsupported", &[], &[]);
                }
            }
        }
        let status = self.finish();
        Outcome {
            events,
            done,
            status,
        }
    }

    /// Closes the stdin and the stdout of the plugin and waits for it.
    fn finish(self) -> ExitStatus {
        let Client {
            mut child,
            reader,
            writer,
        } = self;
        drop(writer);
        drop(reader);
        child.wait().expect("wait for the plugin")
    }
}

/// Unwraps one stanza of the type `tag` that wraps [`FILE_KEY`] with the
/// fake identity of `mode`.
fn unwrap_with(plugins: &FakePlugins, mode: Mode, answers: Answers) -> Outcome {
    let mut client = Client::start(plugins, "envtest", Phase::Identity);
    let stanza = Stanza {
        tag: "envtest".to_owned(),
        args: Vec::new(),
        body: xor(&FILE_KEY),
    };
    client.unwrap(&[identity("envtest", mode)], &[stanza]);
    client.serve(answers)
}

fn error(text: &str) -> Event {
    Event::Error(
        vec!["stanza".into(), "0".into(), "0".into()],
        text.to_owned(),
    )
}

fn file_key() -> Event {
    Event::FileKey(vec!["0".into()], FILE_KEY.to_vec())
}

fn pin_prompt() -> Event {
    Event::RequestSecret("enter PIN".to_owned())
}

#[test]
fn test_install_puts_a_copy_of_each_name_in_one_absolute_directory() {
    let plugins = install_fake_plugin();
    assert!(plugins.dir().is_absolute());
    let binary = fs::metadata(fakeplugin::BINARY).expect("the binary");
    for name in NAMES {
        let meta = fs::metadata(plugins.path(name)).expect("an installed plugin");
        assert!(meta.is_file(), "{name}");
        assert_eq!(meta.permissions().mode() & 0o777, 0o755, "{name}");
        assert_ne!(meta.ino(), binary.ino(), "{name} is a hard link");
        assert_eq!(
            fs::read(plugins.path(name)).expect("read the plugin"),
            fs::read(fakeplugin::BINARY).expect("read the binary"),
            "{name}"
        );
    }
    let env = plugins.env();
    assert_eq!(env[0], ("PATH", plugins.dir().as_os_str().to_owned()));
}

/// The tests put the plugin directory in `PATH` and run its files. Thus,
/// only the user can write it, and another user cannot know its name or
/// make it first.
#[test]
fn test_install_directory_is_new_private_and_has_a_random_name() {
    let (one, two) = (install_fake_plugin(), install_fake_plugin());
    let meta = fs::metadata(one.dir()).expect("the plugin directory");
    assert_eq!(meta.permissions().mode() & 0o777, 0o700);
    let names = [one.dir(), two.dir()].map(|dir| {
        dir.file_name()
            .and_then(|name| name.to_str())
            .expect("a UTF-8 name")
            .to_owned()
    });
    assert_ne!(names[0], names[1]);
    for name in &names {
        let suffix = name
            .strip_prefix("envelope-fake-plugin-")
            .expect("the prefix");
        assert_eq!(suffix.len(), 16, "{name}");
        assert!(suffix.bytes().all(|b| b.is_ascii_hexdigit()), "{name}");
        assert!(
            !name.contains(&format!("-{}-", std::process::id())),
            "the name has the process ID: {name}"
        );
    }
}

#[test]
fn test_scratch_directory_refuses_a_directory_that_exists() {
    let dir = common::ScratchDir::new("envelope-scratch-exists");
    let error = common::create_private_dir(dir.root()).expect_err("the directory exists");
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
}

#[test]
#[expect(clippy::disallowed_types, reason = "the test starts a shell")]
fn test_apply_gives_only_the_plugin_directory_and_no_agedebug() {
    let plugins = install_fake_plugin();
    let mut command = std::process::Command::new("/bin/sh");
    command
        .args(["-c", "printf '%s|%s' \"$PATH\" \"${AGEDEBUG-unset}\""])
        .env("AGEDEBUG", "plugin");
    let output = plugins.apply(&mut command).output().expect("run the shell");
    assert_eq!(
        String::from_utf8(output.stdout).expect("UTF-8"),
        format!("{}|unset", plugins.dir().display())
    );
}

#[test]
fn test_recipient_v1_ok_wraps_with_xor_in_a_stanza_of_the_plugin_name() {
    let plugins = install_fake_plugin();
    let mut client = Client::start(&plugins, "envtest", Phase::Recipient);
    client.wrap(&[recipient("envtest", Mode::Ok)], &FILE_KEY);
    let outcome = client.serve(Answers::default());
    assert!(outcome.status.success(), "{:?}", outcome.status);
    assert!(outcome.done);
    assert_eq!(
        outcome.stanzas(),
        [
            Event::Labels(vec![]),
            Event::RecipientStanza(vec!["0".into(), "envtest".into()], xor(&FILE_KEY)),
        ]
    );
    assert_eq!(plugins.protocol_log(), ["recipient-v1 add-recipient"]);
}

#[test]
fn test_recipient_v1_labels_mode_gives_the_exclusive_label() {
    let plugins = install_fake_plugin();
    let mut client = Client::start(&plugins, "envtest", Phase::Recipient);
    client.wrap(&[recipient("envtest", Mode::Labels)], &FILE_KEY);
    let outcome = client.serve(Answers::default());
    assert!(outcome.status.success(), "{:?}", outcome.status);
    assert_eq!(
        outcome.stanzas()[0],
        Event::Labels(vec!["envelope-exclusive".into()])
    );
}

#[test]
fn test_recipient_v1_mixed_labels_give_the_error_of_the_recipient_and_exit_code_3() {
    let plugins = install_fake_plugin();
    let mut client = Client::start(&plugins, "envtest", Phase::Recipient);
    let recipients = [
        recipient("envtest", Mode::Ok),
        recipient("envtest", Mode::Labels),
    ];
    client.wrap(&recipients, &FILE_KEY);
    let outcome = client.serve(Answers::default());
    assert_eq!(outcome.status.code(), Some(3));
    assert!(!outcome.done);
    assert_eq!(
        outcome.stanzas(),
        [Event::Error(
            vec!["recipient".into(), "1".into()],
            "labels [\"envelope-exclusive\"] do not match previous recipients []".into()
        )]
    );
}

#[test]
fn test_identity_v1_ok_gives_the_file_key() {
    let plugins = install_fake_plugin();
    let outcome = unwrap_with(&plugins, Mode::Ok, Answers::default());
    assert!(outcome.status.success(), "{:?}", outcome.status);
    assert!(outcome.done);
    assert_eq!(outcome.stanzas(), [file_key()]);
    assert_eq!(plugins.protocol_log(), ["identity-v1 add-identity"]);
}

#[test]
fn test_identity_v1_incorrect_identity_gives_no_file_key() {
    let plugins = install_fake_plugin();
    let outcome = unwrap_with(&plugins, Mode::IncorrectIdentity, Answers::default());
    assert!(outcome.status.success(), "{:?}", outcome.status);
    assert!(outcome.done);
    assert_eq!(outcome.stanzas(), []);
}

#[test]
fn test_identity_v1_fatal_gives_the_error_no_card_present() {
    let plugins = install_fake_plugin();
    let outcome = unwrap_with(&plugins, Mode::Fatal, Answers::default());
    assert!(outcome.status.success(), "{:?}", outcome.status);
    assert_eq!(outcome.stanzas(), [error("no card present")]);
}

#[test]
fn test_identity_v1_pin_asks_one_secret_and_unwraps_with_the_pin() {
    let plugins = install_fake_plugin();
    let answers = Answers {
        secret: Some(PIN.to_vec()),
        ..Answers::default()
    };
    let outcome = unwrap_with(&plugins, Mode::Pin, answers);
    assert!(outcome.status.success(), "{:?}", outcome.status);
    assert_eq!(outcome.stanzas(), [pin_prompt(), file_key()]);
}

#[test]
fn test_identity_v1_pin_with_another_value_fails_with_invalid_pin() {
    let plugins = install_fake_plugin();
    let answers = Answers {
        secret: Some(b"000000".to_vec()),
        ..Answers::default()
    };
    let outcome = unwrap_with(&plugins, Mode::Pin, answers);
    assert_eq!(outcome.stanzas(), [pin_prompt(), error("invalid PIN")]);
}

#[test]
fn test_identity_v1_pin_that_the_client_fails_gives_the_go_error() {
    let plugins = install_fake_plugin();
    let outcome = unwrap_with(&plugins, Mode::Pin, Answers::default());
    assert_eq!(
        outcome.stanzas(),
        [pin_prompt(), error("client failed to request value")]
    );
}

#[test]
fn test_identity_v1_wrong_pin_gives_an_error_of_two_lines() {
    let plugins = install_fake_plugin();
    let answers = Answers {
        secret: Some(PIN.to_vec()),
        ..Answers::default()
    };
    let outcome = unwrap_with(&plugins, Mode::WrongPin, answers);
    assert_eq!(
        outcome.stanzas(),
        [
            pin_prompt(),
            error("incorrect PIN for this identity\n2 tries remaining")
        ]
    );
}

#[test]
fn test_identity_v1_insert_forever_confirms_until_no_then_gives_no_file_key() {
    let plugins = install_fake_plugin();
    let answers = Answers {
        confirms: VecDeque::from([true, true, false]),
        ..Answers::default()
    };
    let outcome = unwrap_with(&plugins, Mode::InsertForever, answers);
    assert!(outcome.status.success(), "{:?}", outcome.status);
    assert!(outcome.done);
    // The choices are "plugged in" and "skip", as base64 with no padding.
    let confirm = Event::Confirm(
        vec!["cGx1Z2dlZCBpbg".into(), "c2tpcA".into()],
        "insert the card".into(),
    );
    assert_eq!(
        outcome.stanzas(),
        [confirm.clone(), confirm.clone(), confirm]
    );
}

#[test]
fn test_identity_v1_slow_touch_waits_six_seconds_then_unwraps() {
    let plugins = install_fake_plugin();
    let start = Instant::now();
    let outcome = unwrap_with(&plugins, Mode::SlowTouch, Answers::default());
    assert!(
        start.elapsed() >= Duration::from_secs(6),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(outcome.stanzas(), [file_key()]);
}

#[test]
fn test_identity_v1_debug_footer_gives_the_footer_and_the_token() {
    let plugins = install_fake_plugin();
    let outcome = unwrap_with(&plugins, Mode::DebugFooter, Answers::default());
    assert_eq!(
        outcome.stanzas(),
        [error(
            "incorrect PIN for this identity\n\n\
             [please report this bug at https://example.invalid/issues]\n\
             file-key=00envelope-secret-body"
        )]
    );
}

/// A slow client writes its first phase after the plugin starts. The
/// plugin reads that phase to `done`. Thus, no write of the client fails,
/// and the client sees the end of the output.
#[test]
fn test_envgarbage_exits_9_in_identity_v1() {
    let plugins = install_fake_plugin();
    let mut client = Client::start(&plugins, "envgarbage", Phase::Identity);
    std::thread::sleep(Duration::from_millis(300));
    let id = identity("envgarbage", Mode::Ok);
    for (tag, args) in [("add-identity", vec![id.as_str()]), ("done", vec![])] {
        let sent = client.writer.write_command(tag, &args, &[]);
        assert!(sent.is_ok(), "write {tag} to the plugin: {sent:?}");
    }
    let outcome = client.serve(Answers::default());
    assert_eq!(outcome.status.code(), Some(9));
    assert!(outcome.events.is_empty());
}

#[test]
fn test_envgarbage_writes_a_line_that_is_not_a_stanza_in_recipient_v1() {
    let plugins = install_fake_plugin();
    let client = Client::start(&plugins, "envgarbage", Phase::Recipient);
    let mut line = String::new();
    let Client {
        mut child, reader, ..
    } = client;
    let mut stdout = reader.into_inner();
    stdout.read_line(&mut line).expect("read the line");
    assert_eq!(line, "this is not the age plugin protocol\n");
    let mut rest = Vec::new();
    stdout.read_to_end(&mut rest).expect("read to the end");
    assert!(rest.is_empty());
    assert!(child.wait().expect("wait").success());
}

#[test]
fn test_envgarbage_line_is_a_malformed_stanza_for_a_client() {
    let plugins = install_fake_plugin();
    let mut client = Client::start(&plugins, "envgarbage", Phase::Recipient);
    let got = client.reader.read_stanza();
    assert!(matches!(got, Err(ChannelError::Malformed(_))), "{got:?}");
    client.finish();
}

#[test]
fn test_each_start_logs_the_path_and_the_pid() {
    let plugins = install_fake_plugin();
    let first = Client::start(&plugins, "envgarbage", Phase::Identity);
    let first_pid = first.child.id();
    first.finish();
    let outcome = unwrap_with(&plugins, Mode::Ok, Answers::default());
    assert!(outcome.status.success());
    let paths: Vec<String> = ["envgarbage", "envtest"]
        .iter()
        .map(|name| plugins.path(name).display().to_string())
        .collect();
    assert_eq!(plugins.invocations(), paths);
    let pids = plugins.pids();
    assert_eq!(pids.len(), 2);
    assert_eq!(pids[0], first_pid);
}

#[test]
fn test_process_transport_starts_the_installed_fake() {
    let plugins = install_fake_plugin();
    let transport = ProcessTransport::with_search_path(plugins.dir().as_os_str());
    let mut connection = transport
        .spawn("envtest", Phase::Identity)
        .expect("the transport finds the fake");
    {
        let (from_plugin, to_plugin) = connection.streams();
        let mut writer = StanzaWriter::new(to_plugin);
        let mut reader = StanzaReader::new(BufReader::new(from_plugin));
        let id = identity("envtest", Mode::Ok);
        writer
            .write_command("add-identity", &[&id], &[])
            .expect("write");
        writer
            .write_command("recipient-stanza", &["0", "envtest"], &xor(&FILE_KEY))
            .expect("write");
        writer.write_command("done", &[], &[]).expect("write");
        let mut stanza = reader.read_stanza().expect("read");
        while stanza.tag.starts_with("grease-") {
            writer
                .write_command("unsupported", &[], &[])
                .expect("write");
            stanza = reader.read_stanza().expect("read");
        }
        assert_eq!(stanza.tag, "file-key");
        assert_eq!(stanza.body, FILE_KEY);
        writer.write_command("ok", &[], &[]).expect("write");
        assert_eq!(reader.read_stanza().expect("read").tag, "done");
    }
    connection.close().expect("close the plugin");
}

/// An identity that unwraps through the fake plugin `envfixture`.
struct ThroughFixturePlugin<'a> {
    plugins: &'a FakePlugins,
    identity: String,
}

impl Identity for ThroughFixturePlugin<'_> {
    fn unwrap(&self, stanzas: &[Stanza]) -> Result<FileKey, UnwrapError> {
        let mut client = Client::start(self.plugins, "envfixture", Phase::Identity);
        client.unwrap(std::slice::from_ref(&self.identity), stanzas);
        let outcome = client.serve(Answers::default());
        outcome
            .stanzas()
            .into_iter()
            .find_map(|event| match event {
                Event::FileKey(_, key) => <[u8; 16]>::try_from(key).ok(),
                _ => None,
            })
            .map(|key| FileKey::new(&key))
            .ok_or(UnwrapError::NoMatch)
    }
}

/// The identity line of the bundle of the fixture.
fn fixture_identity(dir: &Path) -> String {
    let bundle = fs::read_to_string(dir.join("bundle.txt")).expect("read the bundle");
    bundle
        .lines()
        .find(|line| line.starts_with("AGE-PLUGIN-ENVFIXTURE-"))
        .expect("the identity line of the plugin")
        .to_owned()
}

#[test]
fn test_fixture_manifest_unwraps_through_the_fake_as_envfixture() {
    let plugins = install_fake_plugin();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/v2-plugin-and-native");
    let identity = ThroughFixturePlugin {
        plugins: &plugins,
        identity: fixture_identity(&dir),
    };
    let file = fs::File::open(dir.join("manifest.age")).expect("open the manifest");
    // decrypt checks the header MAC with the file key of the fake.
    let result = decrypt(file, &identity);
    assert!(result.is_ok(), "decrypt: {:?}", result.err());
    let mut reader = result.expect("checked above");
    let mut plaintext = Vec::new();
    reader
        .read_to_end(&mut plaintext)
        .expect("read the manifest");
    let manifest: serde_json::Value =
        serde_json::from_slice(&plaintext).expect("the manifest is JSON");
    assert!(manifest.is_object());
    assert_eq!(plugins.protocol_log(), ["identity-v1 add-identity"]);
}
