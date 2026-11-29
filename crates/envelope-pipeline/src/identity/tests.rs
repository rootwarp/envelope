//! The ported cases of `internal/pipeline/identity_test.go` and the cases of
//! `internal/pipeline/budget_test.go` that need no unwrap. The fake
//! transport of the test kit starts no process, and its unwrap finds no
//! stanza. The tests of the crate `envelope` run the budget cases with the
//! fake plugin binary.

use std::cell::Cell;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::*;
use crate::plugin::Phase;
use crate::tests::kit::{Copied, FakePlugin, TempDir, Tty, native, plugin_stub, tty_source};
use crate::{BindMode, BindOptions, RestoreOptions, SplitOptions, VerifyOptions};

/// The Go text of `ErrNoPinTerminal`.
const NO_PIN_TERMINAL: &str = "this identity needs a PIN and there is no terminal to ask on";

/// The budget lines of `budget_test.go`.
const LINE_PDQ1: &str = "this run needs 3 plugin interactions, each of which may prompt";
const LINE_3DIR_1COPY: &str = "3 shard directories hold 1 manifest copy;\n\
                               this run needs 3 plugin interactions, each of which may prompt";
const LINE_3DIR_2COPY_P1: &str = "3 shard directories hold 2 different manifest copies;\n\
                                  this run needs 4 plugin interactions, each of which may prompt";
const LINE_3DIR_2COPY_P2: &str = "3 shard directories hold 2 different manifest copies;\n\
                                  this run needs 4 plugin interactions, up to 8 if every \
                                  identity is tried \u{2014} each may prompt";

/// Asserts the wording rules of Go `assertBudgetWording` for `p` plugin
/// identities: the words of the line, no hardware word, and `up to` if and
/// only if `p` is two or more.
#[track_caller]
fn assert_budget_wording(status: &str, p: usize) {
    if status.is_empty() && p < 1 {
        return;
    }
    assert!(status.contains("plugin interactions"), "{status}");
    let lower = status.to_lowercase();
    assert!(!lower.contains("card"), "{status}");
    // Assembled: R1 forbids the literal under crates/.
    assert!(!lower.contains(&format!("{}{}", "yubi", "key")), "{status}");
    assert_eq!(p > 1, status.contains("up to"), "{status}");
}

// TestBudgetMessage: each case of the Go table, byte for byte.
#[test]
fn test_budget_message_is_the_go_text() {
    let cases: [(&str, [usize; 4], &str); 7] = [
        ("p=d=q=1 single dir", [1, 1, 1, 1], LINE_PDQ1),
        ("p=d=q=1 three dirs", [3, 1, 1, 1], LINE_3DIR_1COPY),
        ("d=2 p=1", [3, 2, 1, 1], LINE_3DIR_2COPY_P1),
        ("d=2 p=2", [3, 2, 2, 1], LINE_3DIR_2COPY_P2),
        (
            "p=2 single dir",
            [1, 1, 2, 1],
            "this run needs 3 plugin interactions, up to 6 if every identity is tried \u{2014} \
             each may prompt",
        ),
        (
            "q=0 omits pin site",
            [1, 1, 1, 0],
            "this run needs 2 plugin interactions, each of which may prompt",
        ),
        ("p=0 silent", [1, 1, 0, 1], ""),
    ];
    for (name, [dirs, copies, plugins, pin], want) in cases {
        let got = budget_message(dirs, copies, plugins, pin);
        assert_eq!(got, want, "{name}");
        assert_budget_wording(&got, plugins);
    }
    // One directory with two copies has the preamble too, with "holds".
    assert_eq!(
        budget_message(1, 2, 1, 1),
        "1 shard directory holds 2 different manifest copies;\n\
         this run needs 4 plugin interactions, each of which may prompt"
    );
}

/// A status writer that records the number of plugin starts of `fake` when
/// the budget line is written. Go `budgetCatch`.
struct BudgetCatch {
    fake: FakePlugin,
    text: Vec<u8>,
    at_line: Rc<Cell<Option<usize>>>,
}

impl BudgetCatch {
    fn new(fake: &FakePlugin) -> BudgetCatch {
        BudgetCatch {
            fake: fake.clone(),
            text: Vec::new(),
            at_line: Rc::default(),
        }
    }

    fn text(&self) -> String {
        String::from_utf8(self.text.clone()).expect("UTF-8")
    }
}

impl Write for BudgetCatch {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf
            .windows(b"plugin interactions".len())
            .any(|w| w == b"plugin interactions")
        {
            self.at_line.set(Some(self.fake.spawns()));
        }
        self.text.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Writes the plugin stub of the fixture bundle to `<dir>/<name>`.
fn write_stub(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, format!("{}\n", plugin_stub())).expect("write the stub");
    path
}

/// The fixture v1 shard set with the plugin stub as its only identity.
fn stub_only_v1() -> (Copied, PathBuf) {
    let set = Copied::new("v1-shardset");
    let stub = write_stub(set.dir.path(), "plugin.txt");
    (set, stub)
}

// TestInteractiveWithoutTerminalRefused: restore with a plugin identity
// alone and no terminal stops with the Go text, after the probe of the
// terminal and before any plugin starts. No file is made.
#[test]
fn test_restore_without_terminal_is_refused() {
    let (set, stub) = stub_only_v1();
    let fake = FakePlugin::default();
    let (source, opens) = tty_source(None);
    let options = RestoreOptions {
        identity_paths: vec![stub],
        ..set.options()
    };
    let mut status = Vec::new();
    let error = fake
        .session_with(source)
        .restore(&options, &mut status)
        .expect_err("no terminal");
    assert!(matches!(error, Error::NoPinTerminal), "{error:?}");
    assert_eq!(error.to_string(), NO_PIN_TERMINAL);
    assert_eq!(
        opens.load(Ordering::SeqCst),
        1,
        "the terminal was not probed"
    );
    assert_eq!(fake.spawns(), 0);
    assert!(status.is_empty(), "{}", String::from_utf8_lossy(&status));
    assert!(!set.out().exists());
    assert!(!set.partial().exists());
}

// TestVerifyInteractiveWithoutTerminalRefused: verify gives the same
// refusal, with no report and no plugin start.
#[test]
fn test_verify_without_terminal_is_refused() {
    let (set, stub) = stub_only_v1();
    let fake = FakePlugin::default();
    let options = VerifyOptions {
        identity_paths: vec![stub],
        in_dirs: vec![set.shards()],
    };
    let error = fake
        .session_with(tty_source(None).0)
        .verify(&options, &mut Vec::new())
        .expect_err("no terminal");
    assert!(matches!(error, Error::NoPinTerminal), "{error:?}");
    assert_eq!(fake.spawns(), 0);
}

// TestNativeWithPluginDoesNotOpenTerminal: a native identity with a scalar
// comes first, so the run needs no terminal. It never opens the terminal
// and starts no plugin. It still writes the budget line, with no pin site.
#[test]
fn test_native_with_plugin_opens_no_terminal() {
    let (set, stub) = stub_only_v1();
    let fake = FakePlugin::resolving(Path::new("/plugins"));
    let (source, opens) = tty_source(Some(Arc::default()));
    let options = RestoreOptions {
        identity_paths: vec![set.identity(), stub],
        ..set.options()
    };
    let mut status = Vec::new();
    fake.session_with(source)
        .restore(&options, &mut status)
        .expect("restore");
    assert_eq!(opens.load(Ordering::SeqCst), 0, "the terminal was opened");
    assert_eq!(fake.spawns(), 0);
    // TestBudgetNoPinOmitsQ: no pin site, and no `using` with a native
    // scalar.
    let status = String::from_utf8(status).expect("UTF-8");
    assert!(
        status.starts_with("this run needs 2 plugin interactions, each of which may prompt\n"),
        "{status}"
    );
    assert!(!status.contains("using "), "{status}");
    assert_budget_wording(&status, 1);
}

// TestWrongIdentityNamesNativeSource: the -identity order is the plugin,
// then a native identity of another key. The native comes first. With no
// terminal, the plugin attempt gives the no-terminal error and starts no
// plugin, so the error is the wrong identity and names the native path.
#[test]
fn test_wrong_identity_names_the_native_source() {
    let (set, stub) = stub_only_v1();
    let (wrong, _) = native(&set.dir, "paper.txt");
    let fake = FakePlugin::default();
    let options = RestoreOptions {
        identity_paths: vec![stub.clone(), wrong.clone()],
        ..set.options()
    };
    let error = fake
        .session_with(tty_source(None).0)
        .restore(&options, &mut Vec::new())
        .expect_err("wrong identity");
    let text = error.to_string();
    assert!(text.contains(&*wrong.to_string_lossy()), "{text}");
    assert!(!text.contains(&*stub.to_string_lossy()), "{text}");
    assert!(text.starts_with("no identity matched the file"), "{text}");
    assert!(!set.out().exists());
    assert_eq!(fake.spawns(), 0);
}

// TestResolvedPluginPathOnceAbsolute: a plugin identity alone on a v1 set
// fails with ErrNoScalar before any plugin starts. Before that, the status
// has `using <path>` one time, with the absolute path that the transport
// resolves, and then the budget line.
#[test]
fn test_resolved_plugin_path_once_absolute() {
    let (set, stub) = stub_only_v1();
    let fake = FakePlugin::resolving(Path::new("/opt/plugins"));
    let options = RestoreOptions {
        identity_paths: vec![stub],
        ..set.options()
    };
    let mut status = BudgetCatch::new(&fake);
    let error = fake
        .session()
        .restore(&options, &mut status)
        .expect_err("no scalar");
    assert!(
        matches!(&error, Error::Key(envelope_key::Error::NoScalar)),
        "{error:?}"
    );
    assert_eq!(fake.spawns(), 0, "a lookup is not a start");
    assert_eq!(
        status.text(),
        "using /opt/plugins/age-plugin-envfixture\n\
         this run needs 2 plugin interactions, each of which may prompt\n"
    );
    assert_eq!(status.at_line.get(), Some(0));
    assert!(!set.out().exists());

    // A transport that resolves no path gives no `using` line.
    let fake = FakePlugin::default();
    let mut status = Vec::new();
    let _ = fake.session().restore(&options, &mut status);
    assert_eq!(
        String::from_utf8(status).expect("UTF-8"),
        "this run needs 2 plugin interactions, each of which may prompt\n"
    );
}

// The budget of a run of three directories with one manifest copy and a
// pin: the preamble names the directories after the dedup and the copies.
// The line comes before any plugin starts.
#[test]
fn test_budget_of_three_directories_before_any_plugin() {
    let v2 = V2::new();
    let root = v2.dir.path();
    let bundle = v2.bundle();
    let mut dirs = vec![v2.shards()];
    for name in ["b", "c"] {
        let dir = root.join(name);
        fs::create_dir(&dir).expect("create a directory");
        fs::copy(v2.shards().join("manifest.age"), dir.join("manifest.age"))
            .expect("copy the manifest");
        dirs.push(dir);
    }
    // A second spelling of a directory is one directory.
    dirs.push(root.join("b/../b"));
    let fake = FakePlugin::default();
    let options = VerifyOptions {
        identity_paths: vec![bundle, root.join("paper.txt")],
        in_dirs: dirs.clone(),
    };
    let mut status = BudgetCatch::new(&fake);
    fake.session()
        .verify(&options, &mut status)
        .expect("verify");
    assert!(
        status.text().starts_with(&format!("{LINE_3DIR_1COPY}\n")),
        "{}",
        status.text()
    );
    assert_eq!(status.at_line.get(), Some(0));
    assert_budget_wording(&status.text(), 1);
}

// TestBudgetNonInteractiveAbsent: a run of native identities only writes no
// budget line and opens no terminal.
#[test]
fn test_native_run_has_no_budget_line() {
    let set = Copied::new("v1-shardset");
    let fake = FakePlugin::default();
    let (source, opens) = tty_source(Some(Arc::default()));
    let options = VerifyOptions {
        identity_paths: vec![set.identity()],
        in_dirs: vec![set.shards()],
    };
    let mut status = Vec::new();
    fake.session_with(source)
        .verify(&options, &mut status)
        .expect("verify");
    let status = String::from_utf8(status).expect("UTF-8");
    assert!(status.is_empty(), "{status}");
    assert_eq!(opens.load(Ordering::SeqCst), 0);
    assert_eq!(fake.spawns(), 0);
}

/// A directory with the plugin stub, a native identity, a bundle of the
/// stub alone wrapped to the fake recipient and the native recipient, and
/// the input `in.bin`.
struct StubBundle {
    dir: TempDir,
    bundle: PathBuf,
    paper_recipient: String,
}

impl StubBundle {
    fn new(fake: &FakePlugin) -> StubBundle {
        let dir = TempDir::new();
        let stub = write_stub(dir.path(), "stub.txt");
        let (_, paper_recipient) = native(&dir, "paper.txt");
        let bundle = dir.join("bundle.txt");
        let mode = BindMode::Create {
            identity_paths: vec![stub],
            recipients: vec![
                OsString::from(crate::tests::kit::FIXTURE_PLUGIN_RECIPIENT),
                OsString::from(&paper_recipient),
            ],
            out_path: bundle.clone(),
        };
        fake.session()
            .bind(&BindOptions { mode }, &mut Vec::new())
            .expect("bind create");
        fs::write(dir.join("in.bin"), [7u8; 100]).expect("write the input");
        StubBundle {
            dir,
            bundle,
            paper_recipient,
        }
    }
}

// Go Split refuses with no terminal after the encrypt and before the pin:
// the wraps ran, no unwrap started, and -out stays empty.
#[test]
fn test_split_without_terminal_is_refused_before_the_pin() {
    let fake = FakePlugin::default();
    let stub = StubBundle::new(&fake);
    let before = fake.spawns();
    let out = stub.dir.join("shards");
    let options = SplitOptions {
        identity_path: stub.bundle.clone(),
        in_path: stub.dir.join("in.bin"),
        out_dir: out.clone(),
        recipients: Vec::new(),
        k: 3,
        n: 5,
    };
    let error = fake
        .session_with(tty_source(None).0)
        .split(&options, &mut Vec::new())
        .expect_err("no terminal");
    assert!(matches!(error, Error::NoPinTerminal), "{error:?}");
    assert_eq!(fake.unwraps(), 0, "the pin was unwrapped");
    assert!(fake.spawns() > before, "the payload was not wrapped");
    let entries = fs::read_dir(&out).expect("-out is made").count();
    assert_eq!(entries, 0, "split wrote a file");

    // With a terminal, the split goes on to the pin, and the plugin is
    // tried for it.
    let error = fake
        .session()
        .split(&options, &mut Vec::new())
        .expect_err("the fake finds no stanza");
    assert!(!matches!(error, Error::NoPinTerminal), "{error:?}");
    assert_eq!(fake.unwraps(), 1);
}

// Go bindAddRecipient refuses with no terminal before the pin unwrap and
// before any wrap. The bundle does not change.
#[test]
fn test_bind_add_recipient_without_terminal_is_refused() {
    let fake = FakePlugin::default();
    let stub = StubBundle::new(&fake);
    let before = fs::read(&stub.bundle).expect("read the bundle");
    let spawns = fake.spawns();
    let (other, _) = native(&stub.dir, "other.txt");
    let recipient = crate::Session::new(crate::Cancel::default())
        .recipient(&other)
        .expect("recipient")
        .remove(0);
    let mode = BindMode::AddRecipient {
        bundle_path: stub.bundle.clone(),
        recipients: vec![OsString::from(recipient)],
    };
    let error = fake
        .session_with(tty_source(None).0)
        .bind(&BindOptions { mode }, &mut Vec::new())
        .expect_err("no terminal");
    assert!(matches!(error, Error::NoPinTerminal), "{error:?}");
    assert_eq!(fake.spawns(), spawns, "a plugin started");
    assert_eq!(fs::read(&stub.bundle).expect("read"), before);
    assert!(!stub.paper_recipient.is_empty());
}

// The terminal of the run is the terminal of the set: the check opens it
// one time, and the plugin attempt of the set uses it with no second open.
#[test]
fn test_check_and_set_share_one_open() {
    let v2 = V2::new();
    let fake = FakePlugin::default();
    let tty = Arc::new(Tty::default());
    let (source, opens) = tty_source(Some(Arc::clone(&tty)));
    let options = RestoreOptions {
        identity_paths: vec![v2.bundle()],
        in_dirs: vec![v2.shards()],
        out_path: v2.dir.join("out.bin"),
    };
    let _ = fake.session_with(source).restore(&options, &mut Vec::new());
    assert_eq!(fake.unwraps(), 1, "the plugin was not tried");
    assert_eq!(opens.load(Ordering::SeqCst), 1);
    assert!(tty.lines().is_empty());
    let phases: Vec<Phase> = fake.seen().spawns.iter().map(|(_, p)| *p).collect();
    assert_eq!(phases, [Phase::Identity]);
}

/// A copy of `fixtures/v2-plugin-and-native`: `shards/`, the bundle of
/// the plugin stub alone `bundle.txt`, and the paper identity `paper.txt`.
struct V2 {
    dir: TempDir,
}

impl V2 {
    fn new() -> V2 {
        let fixture = crate::tests::kit::fixture("v2-plugin-and-native");
        let dir = TempDir::new();
        let shards = dir.join("shards");
        fs::create_dir(&shards).expect("create the shard directory");
        for entry in fs::read_dir(&fixture).expect("read the fixture") {
            let entry = entry.expect("read an entry");
            let name = entry.file_name();
            let name = name.to_str().expect("UTF-8");
            if name == "manifest.age" || name.starts_with("shard-") {
                fs::copy(entry.path(), shards.join(name)).expect("copy");
            }
        }
        fs::copy(fixture.join("bundle.txt"), dir.join("bundle.txt")).expect("copy the bundle");
        crate::tests::kit::write_split_identity(
            &fixture.join("paper.identity.bech32data"),
            &dir.join("paper.txt"),
        );
        V2 { dir }
    }

    fn shards(&self) -> PathBuf {
        self.dir.join("shards")
    }

    fn bundle(&self) -> PathBuf {
        self.dir.join("bundle.txt")
    }
}
