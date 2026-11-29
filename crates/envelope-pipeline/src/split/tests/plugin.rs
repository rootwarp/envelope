//! `bind` and `split` with plugin recipients, through the fake transport of
//! the test kit: the ported cases of `internal/pipeline/split_v2_test.go`
//! that use the Go fake plugin for a wrap. The unwrap halves come with the
//! plugin identities of the next phase.

use std::io::{self, Write};

use super::*;
use crate::plugin::Phase;
use crate::tests::kit::{
    ENVTEST_RECIPIENT, FakePlugin, TempDir, native, opaque, plugin_stub, write_split_identity,
};
use crate::{BindMode, BindOptions};

/// The warning of Go `solePluginWarningFmt` for `ENVTEST_RECIPIENT`, as a
/// literal of `internal/pipeline/split.go`.
const SOLE_WARNING: &str = "only one recipient (age1envtest1qyx5xun9): if that key is lost, \
                            reset or replaced by a firmware recall, this payload is gone. \
                            `envelope bind -add-recipient` adds a recovery recipient, but only \
                            for future splits.\n";

/// A scratch directory with the plugin stub `stub.txt` and the native
/// identity `paper.txt`.
struct PluginDir {
    dir: TempDir,
    stub: PathBuf,
    paper: PathBuf,
    paper_recipient: String,
}

impl PluginDir {
    fn new() -> PluginDir {
        let dir = TempDir::new();
        let stub = dir.join("stub.txt");
        fs::write(&stub, format!("{}\n", plugin_stub())).expect("write the stub");
        let (paper, paper_recipient) = native(&dir, "paper.txt");
        PluginDir {
            dir,
            stub,
            paper,
            paper_recipient,
        }
    }

    /// Binds `identities` to `recipients` into `bundle.txt` with the
    /// session of `fake`.
    fn bind(&self, fake: &FakePlugin, identities: &[&Path], recipients: &[&str]) -> PathBuf {
        let out = self.dir.join("bundle.txt");
        let mode = BindMode::Create {
            identity_paths: identities.iter().map(|p| p.to_path_buf()).collect(),
            recipients: recipients.iter().map(OsString::from).collect(),
            out_path: out.clone(),
        };
        fake.session()
            .bind(&BindOptions { mode }, &mut Vec::new())
            .expect("bind create");
        out
    }

    /// The options of a split of `payload` with `identity` into `out`.
    fn options(&self, identity: &Path, payload: &[u8], out: &str) -> SplitOptions {
        let input = self.dir.join("in.bin");
        fs::write(&input, payload).expect("write the input");
        SplitOptions {
            identity_path: identity.to_path_buf(),
            in_path: input,
            out_dir: self.dir.join(out),
            recipients: Vec::new(),
            k: 3,
            n: 5,
        }
    }
}

/// Tells if the client wrote the command `command` in `bytes`.
fn wrote(bytes: &[u8], command: &str) -> bool {
    let line = format!("-> {command}");
    bytes
        .split(|&b| b == b'\n')
        .any(|l| l == line.as_bytes() || l.starts_with(format!("{line} ").as_bytes()))
}

// bind create wraps the pin to a plugin recipient and a native recipient:
// one start of the plugin, in recipient-v1. The pin has a stanza of the
// plugin, the bundle records both strings, and the paper identity unwraps
// the pin.
#[test]
fn test_bind_create_wraps_the_pin_to_a_plugin_recipient() {
    let dir = PluginDir::new();
    let fake = FakePlugin::default();
    let bundle = dir.bind(
        &fake,
        &[&dir.stub],
        &[ENVTEST_RECIPIENT, &dir.paper_recipient],
    );
    assert_eq!(
        fake.seen().spawns,
        [("envtest".to_owned(), Phase::Recipient)]
    );
    let parsed = envelope_key::Bundle::read(&bundle).expect("read the bundle");
    assert_eq!(
        parsed.recipients(),
        [ENVTEST_RECIPIENT.to_owned(), dir.paper_recipient.clone()]
    );
    let pin = parsed.pin();
    assert!(
        pin.windows(b"\n-> envtest\n".len())
            .any(|w| w == b"\n-> envtest\n"),
        "the pin has no stanza of the plugin"
    );
    let set = Set::load(&[bundle, dir.paper.clone()], Arc::default()).expect("load");
    set.key_for(
        envelope_manifest::VERSION_PIN,
        envelope_manifest::MAC_SOURCE_PIN,
    )
    .expect("the paper identity unwraps the pin");
}

// A bind create with a plugin recipient and no transport fails with the
// error of the wrap, as Go with no plugin on PATH, and writes no bundle.
#[test]
fn test_bind_create_with_no_plugin_fails_at_the_wrap() {
    let dir = PluginDir::new();
    let out = dir.dir.join("bundle.txt");
    let mode = BindMode::Create {
        identity_paths: vec![dir.stub.clone()],
        recipients: vec![OsString::from(ENVTEST_RECIPIENT)],
        out_path: out.clone(),
    };
    let error = Session::new(Cancel::default())
        .bind(&BindOptions { mode }, &mut Vec::new())
        .expect_err("no plugin");
    assert_eq!(
        error.to_string(),
        "failed to wrap key for recipient #0: envtest plugin: couldn't start plugin: this run \
         has no plugin transport"
    );
    assert!(!error.is_bad_recipient());
    assert!(!out.exists(), "a bundle was written");
}

// TestSplitFRYK05WrapOKUnwrapFails: the bundle of a plugin stub records one
// plugin recipient. The split encrypts the payload through the plugin, and
// then the plugin finds no stanza for the stub in the unwrap of the pin.
// The error names the pin, and no shard and no manifest is written.
#[test]
fn test_split_fryk05_wrap_ok_unwrap_fails() {
    let dir = PluginDir::new();
    let fake = FakePlugin::default();
    let bundle = dir.bind(&fake, &[&dir.stub], &[ENVTEST_RECIPIENT]);
    let options = dir.options(&bundle, b"fr-yk-05-a", "out");
    let encrypted = Rc::new(Cell::new(false));
    let seen = Rc::clone(&encrypted);
    let deps = Deps {
        at_ciphertext: Some(Box::new(move |_| seen.set(true))),
        transport: Some(Arc::new(fake.clone())),
        terminal: Some(crate::tests::kit::tty_source(Some(Arc::default())).0),
        ..Deps::default()
    };
    let error = Session::with_deps(Cancel::default(), deps)
        .split(&options, &mut Vec::new())
        .expect_err("the pin does not unwrap");
    assert!(encrypted.get(), "the encrypt did not come before the pin");
    let text = error.to_string();
    assert!(text.contains("pin"), "{text}");
    assert!(matches!(error, Error::Pin(_)), "{error:?}");
    assert_eq!(fake.spawns(), 3, "the bind, the payload and the pin");
    assert_eq!(
        fake.seen().spawns[2],
        ("envfixture".to_owned(), crate::plugin::Phase::Identity)
    );
    assert!(names(&options.out_dir).is_empty(), "a file was made");
}

// TestSplitPinFailureRemovesOnlyItsOwnFiles: the pin unwrap fails after the
// encrypt and before the first shard write. Another process wrote
// `shard-00`, `manifest.age` and `manifest.age.tmp` into -out in that
// window. The split made no file yet, so the abort of the failed pin
// removes none of these files and changes none of them.
#[test]
fn test_split_pin_failure_removes_only_its_own_files() {
    let dir = PluginDir::new();
    let fake = FakePlugin::default();
    let bundle = dir.bind(&fake, &[&dir.stub], &[ENVTEST_RECIPIENT]);
    let options = dir.options(&bundle, b"pin-cleanup", "out");
    let foreign = ["shard-00", "manifest.age", "manifest.age.tmp"];
    let out = options.out_dir.clone();
    let deps = Deps {
        at_ciphertext: Some(Box::new(move |_| {
            for name in foreign {
                fs::write(out.join(name), b"x").expect("write a foreign file");
            }
        })),
        transport: Some(Arc::new(fake.clone())),
        terminal: Some(crate::tests::kit::tty_source(Some(Arc::default())).0),
        ..Deps::default()
    };
    let error = Session::with_deps(Cancel::default(), deps)
        .split(&options, &mut Vec::new())
        .expect_err("the pin does not unwrap");
    assert!(matches!(error, Error::Pin(_)), "{error:?}");
    let mut want: Vec<String> = foreign.iter().map(|name| (*name).to_owned()).collect();
    want.sort();
    assert_eq!(names(&options.out_dir), want);
    for name in foreign {
        let bytes = read_file(options.out_dir.join(name));
        assert_eq!(bytes, b"x", "{name} changed");
    }
}

// TestSplitFRYK05RecipientNeverAddIdentity: bind and split to the recorded
// set start the plugin in recipient-v1 only. The client sends add-recipient
// and never add-identity.
#[test]
fn test_split_fryk05_recipient_never_add_identity() {
    let dir = PluginDir::new();
    let fake = FakePlugin::default();
    let bundle = dir.bind(
        &fake,
        &[&dir.stub, &dir.paper],
        &[ENVTEST_RECIPIENT, &dir.paper_recipient],
    );
    let options = dir.options(&bundle, b"fr-yk-05-b", "shards");
    fake.session()
        .split(&options, &mut Vec::new())
        .expect("split to the recorded set");
    let seen = fake.seen();
    assert_eq!(
        seen.spawns.len(),
        3,
        "the pin, the payload and the manifest"
    );
    assert!(
        seen.spawns
            .iter()
            .all(|(_, phase)| *phase == Phase::Recipient)
    );
    for written in &seen.written {
        assert!(wrote(written, "add-recipient"), "no add-recipient");
        assert!(
            !wrote(written, "add-identity"),
            "the client sent add-identity"
        );
    }
}

// The demo of the phase: bind the plugin stub and the paper identity to a
// plugin recipient and the paper recipient, split to the recorded set, and
// restore with the paper identity. The paper line of the bundle opens the
// pin.
#[test]
fn test_bind_split_restore_with_the_paper_identity() {
    let dir = PluginDir::new();
    let fake = FakePlugin::default();
    let bundle = dir.bind(
        &fake,
        &[&dir.stub, &dir.paper],
        &[ENVTEST_RECIPIENT, &dir.paper_recipient],
    );
    let payload = opaque(3000);
    let options = dir.options(&bundle, &payload, "shards");
    let report = fake
        .session()
        .split(&options, &mut Vec::new())
        .expect("split");
    assert_eq!(names(&options.out_dir), set_names(5));
    let out = dir.dir.join("out.bin");
    Session::new(Cancel::default())
        .restore(
            &RestoreOptions {
                identity_paths: vec![bundle, dir.paper.clone()],
                in_dirs: vec![options.out_dir.clone()],
                out_path: out.clone(),
            },
            &mut Vec::new(),
        )
        .expect("restore with the paper identity");
    assert!(read_file(&out) == payload, "the payload differs");
    assert!(report.ciphertext_len > 3000);
}

/// A status writer that keeps the number of plugin starts at its first
/// write.
struct AtWarning {
    fake: FakePlugin,
    spawns: Option<usize>,
    text: Vec<u8>,
}

impl Write for AtWarning {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.spawns.is_none() {
            self.spawns = Some(self.fake.spawns());
        }
        self.text.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// TestSplitSolePluginWarningBeforePlugin: a split to one plugin recipient
// gives the Go warning, byte for byte, before any plugin starts. The
// warning is the first status line.
#[test]
fn test_split_sole_plugin_warning_before_plugin() {
    let dir = PluginDir::new();
    let fake = FakePlugin::default();
    let bundle = dir.bind(&fake, &[&dir.stub], &[ENVTEST_RECIPIENT]);
    let before = fake.spawns();
    let options = dir.options(&bundle, b"warn", "out");
    let mut status = AtWarning {
        fake: fake.clone(),
        spawns: None,
        text: Vec::new(),
    };
    // The pin does not unwrap with the stub in this build. The warning
    // comes first.
    let _ = fake.session().split(&options, &mut status);
    assert_eq!(
        status.spawns,
        Some(before),
        "a plugin started before the warning"
    );
    assert!(
        status.text.starts_with(SOLE_WARNING.as_bytes()),
        "{}",
        String::from_utf8_lossy(&status.text)
    );
    assert!(fake.spawns() > before, "the split did not start the plugin");
}

// The warning is for one plugin recipient only: a plugin and a native
// recipient give no warning, and the status lines are the lines of a split
// with native recipients.
#[test]
fn test_split_plugin_and_native_recipient_gives_no_warning() {
    let dir = PluginDir::new();
    let fake = FakePlugin::default();
    let bundle = dir.bind(
        &fake,
        &[&dir.paper],
        &[ENVTEST_RECIPIENT, &dir.paper_recipient],
    );
    let options = dir.options(&bundle, b"no warning", "out");
    let mut status = Vec::new();
    let report = fake.session().split(&options, &mut status).expect("split");
    assert_eq!(
        String::from_utf8(status).expect("UTF-8"),
        format!(
            "encrypted {} bytes\nwrote 5 shards to {}\n",
            report.ciphertext_len,
            options.out_dir.display()
        )
    );
}

// With -recipient, the warning is for the -recipient set: one plugin
// recipient warns, also with a bundle of a native recorded set, and the
// disjoint warning comes after it, as in Go.
#[test]
fn test_split_recipient_of_one_plugin_warns_before_the_disjoint_warning() {
    let dir = PluginDir::new();
    let fake = FakePlugin::default();
    let bundle = dir.bind(&fake, &[&dir.paper], &[&dir.paper_recipient]);
    let mut options = dir.options(&bundle, b"warn", "out");
    options.recipients = vec![OsString::from(ENVTEST_RECIPIENT)];
    let mut status = Vec::new();
    fake.session().split(&options, &mut status).expect("split");
    let text = String::from_utf8(status).expect("UTF-8");
    let disjoint = "recipient set shares no string with the bundle; a bundle identity will not \
                    restore this payload\n";
    assert!(
        text.starts_with(&format!("{SOLE_WARNING}{disjoint}encrypted ")),
        "{text}"
    );
}

// A plugin that does not start fails the split at the seal of the payload,
// after -out is made, as in Go with no plugin on PATH. -out stays empty.
#[test]
fn test_split_with_no_plugin_fails_after_out_is_made() {
    let dir = PluginDir::new();
    let fake = FakePlugin::default();
    let bundle = dir.bind(
        &fake,
        &[&dir.paper],
        &[ENVTEST_RECIPIENT, &dir.paper_recipient],
    );
    let options = dir.options(&bundle, b"no plugin", "out");
    let error = Session::new(Cancel::default())
        .split(&options, &mut Vec::new())
        .expect_err("no plugin");
    assert_eq!(
        error.to_string(),
        "failed to wrap key for recipient #0: envtest plugin: couldn't start plugin: this run \
         has no plugin transport"
    );
    assert!(names(&options.out_dir).is_empty(), "a file was made");
    assert_eq!(mode(&options.out_dir), 0o700);
}

// bind -add-recipient with the Go-written bundle that records a plugin
// recipient: the paper identity unwraps the pin, and the seed is wrapped to
// the plugin, the paper and the new recipient, with one start of the
// plugin.
#[test]
fn test_bind_add_recipient_wraps_to_a_recorded_plugin_recipient() {
    let dir = PluginDir::new();
    let paper = dir.dir.join("fixture-paper.txt");
    write_split_identity(
        &fixture("v2-plugin-and-native/paper.identity.bech32data"),
        &paper,
    );
    let bundle = dir.dir.join("bundle.txt");
    fs::copy(fixture("v2-plugin-and-native/bundle.txt"), &bundle).expect("copy");
    let replace = BindMode::ReplaceIdentity {
        bundle_path: bundle.clone(),
        identity_paths: vec![paper],
    };
    Session::new(Cancel::default())
        .bind(&BindOptions { mode: replace }, &mut Vec::new())
        .expect("replace the identity");
    let recorded = envelope_key::Bundle::read(&bundle)
        .expect("read")
        .recipients()
        .to_vec();
    let fake = FakePlugin::default();
    let add = BindMode::AddRecipient {
        bundle_path: bundle.clone(),
        recipients: vec![OsString::from(&dir.paper_recipient)],
    };
    let report = fake
        .session()
        .bind(&BindOptions { mode: add }, &mut Vec::new())
        .expect("add a recipient");
    assert_eq!(
        report.recipients,
        [
            recorded.as_slice(),
            std::slice::from_ref(&dir.paper_recipient)
        ]
        .concat()
    );
    assert_eq!(
        fake.seen().spawns,
        [("envfixture".to_owned(), Phase::Recipient)]
    );
}

// A Ctrl-C in the wrap of the manifest: the signal stops the plugin, so the
// seal of the manifest fails. The token is set, so the split gives the
// cancel, and the abort removes each shard. -out stays, empty (I-15).
#[test]
fn test_split_signal_in_the_manifest_wrap_is_a_cancel() {
    let dir = PluginDir::new();
    let bundle = dir.bind(
        &FakePlugin::default(),
        &[&dir.paper],
        &[ENVTEST_RECIPIENT, &dir.paper_recipient],
    );
    let options = dir.options(&bundle, &opaque(3000), "shards");
    // The start 0 wraps the payload, and the start 1 wraps the manifest.
    let fake = FakePlugin::signal_at(1);
    let error = fake
        .session()
        .split(&options, &mut Vec::new())
        .expect_err("a signal");
    assert!(matches!(error, Error::Canceled), "{error:?}");
    assert_eq!(fake.spawns(), 2, "the payload and the manifest");
    assert!(names(&options.out_dir).is_empty(), "a file stays in -out");
    assert_eq!(mode(&options.out_dir), 0o700);
}

// A Ctrl-C in the wrap of the payload: the split gives the cancel, writes
// no shard, and does not start the plugin again.
#[test]
fn test_split_signal_in_the_payload_wrap_is_a_cancel() {
    let dir = PluginDir::new();
    let bundle = dir.bind(
        &FakePlugin::default(),
        &[&dir.paper],
        &[ENVTEST_RECIPIENT, &dir.paper_recipient],
    );
    let options = dir.options(&bundle, &opaque(3000), "shards");
    let fake = FakePlugin::signal_at(0);
    let error = fake
        .session()
        .split(&options, &mut Vec::new())
        .expect_err("a signal");
    assert!(matches!(error, Error::Canceled), "{error:?}");
    assert_eq!(fake.spawns(), 1, "the manifest wrap started a plugin");
    assert!(names(&options.out_dir).is_empty(), "a file stays in -out");
}

// A Ctrl-C in the wrap of the pin of bind create: the bind gives the cancel
// and writes no bundle.
#[test]
fn test_bind_create_signal_in_the_pin_wrap_is_a_cancel() {
    let dir = PluginDir::new();
    let out = dir.dir.join("bundle.txt");
    let mode = BindMode::Create {
        identity_paths: vec![dir.stub.clone(), dir.paper.clone()],
        recipients: vec![
            OsString::from(ENVTEST_RECIPIENT),
            OsString::from(&dir.paper_recipient),
        ],
        out_path: out.clone(),
    };
    let fake = FakePlugin::signal_at(0);
    let error = fake
        .session()
        .bind(&BindOptions { mode }, &mut Vec::new())
        .expect_err("a signal");
    assert!(matches!(error, Error::Canceled), "{error:?}");
    assert_eq!(fake.spawns(), 1);
    assert!(!out.exists(), "a bundle was written");
}

// A Ctrl-C in the wrap of the seed of bind -add-recipient: the bind gives
// the cancel and does not change the bundle.
#[test]
fn test_bind_add_recipient_signal_in_the_wrap_is_a_cancel() {
    let dir = PluginDir::new();
    let bundle = dir.bind(
        &FakePlugin::default(),
        &[&dir.paper],
        &[&dir.paper_recipient],
    );
    let before = read_file(&bundle);
    let add = BindMode::AddRecipient {
        bundle_path: bundle.clone(),
        recipients: vec![OsString::from(ENVTEST_RECIPIENT)],
    };
    let fake = FakePlugin::signal_at(0);
    let error = fake
        .session()
        .bind(&BindOptions { mode: add }, &mut Vec::new())
        .expect_err("a signal");
    assert!(matches!(error, Error::Canceled), "{error:?}");
    assert_eq!(fake.spawns(), 1);
    assert!(read_file(&bundle) == before, "the bundle changed");
    assert!(!dir.dir.join("bundle.txt.tmp").exists(), "a tmp file stays");
}

// A -recipient set of a plugin, an X25519 and a hybrid recipient: the check
// before -out passes and starts no plugin. The split makes -out and wraps
// in list order, as Go does. A plugin that does not start fails at #0, and
// a plugin that wraps comes before the mix of the natives. -out stays
// empty, with mode 0700.
#[test]
fn test_split_mixed_set_with_a_plugin_gets_the_go_order() {
    let dir = PluginDir::new();
    let bundle = dir.bind(
        &FakePlugin::default(),
        &[&dir.paper],
        &[&dir.paper_recipient],
    );
    let mut options = dir.options(&bundle, b"mixed", "out");
    let hybrid = hybrid_recipient();
    options.recipients = [ENVTEST_RECIPIENT, &dir.paper_recipient, &hybrid]
        .map(OsString::from)
        .to_vec();
    let error = Session::new(Cancel::default())
        .split(&options, &mut Vec::new())
        .expect_err("no plugin");
    assert_eq!(
        error.to_string(),
        "failed to wrap key for recipient #0: envtest plugin: couldn't start plugin: this run \
         has no plugin transport"
    );
    assert!(options.out_dir.is_dir(), "-out was not made");
    assert!(names(&options.out_dir).is_empty(), "a file was made");
    assert_eq!(mode(&options.out_dir), 0o700);

    let fake = FakePlugin::default();
    let error = fake
        .session()
        .split(&options, &mut Vec::new())
        .expect_err("a mixed set");
    assert_eq!(error.to_string(), MIXED);
    assert_eq!(fake.spawns(), 1, "the plugin did not wrap first");
    assert!(names(&options.out_dir).is_empty(), "a file was made");
}
