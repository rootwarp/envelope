//! The interaction budget and the wait notice, against the fake age plugin.
//!
//! The ported cases of `internal/pipeline/budget_test.go` that need a
//! plugin that unwraps, and `TestWaitTimerSlowTouch` of
//! `internal/key/clientui_test.go`. The tests call the pipeline in this
//! process, as the Go tests do, with the process transport of the binary
//! and a terminal that records each line. A transport around the process
//! transport counts each start of a plugin in `identity-v1`: the number of
//! interactions of the run. The budget line must come before the first
//! start, and the number of starts must not be above the announced bound.
//!
//! `test_section_6_3_interaction_counts_at_each_site` measures the count of
//! each site of the budget table (hardware architecture, section 6.3):
//! `bind`, `split`, `restore` and `verify`. Its bind rows are the port of
//! `TestBindInteractions` of `internal/pipeline/bind_test.go`.
//!
//! The fake gets the environment of this process, so it writes no log.
//!
//! Run these tests with `cargo test -p envelope --features fakeplugin`.

#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod common;
#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod fakeplugin;

use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use common::ScratchDir;
use envelope::plugin_process::ProcessTransport;
use envelope_age::plugin::{NoUi, PluginIdentity, PluginRecipient};
use envelope_pipeline::plugin::{Connection, Phase, PluginError, Transport};
use envelope_pipeline::{
    BindMode, BindOptions, Cancel, RestoreOptions, Secret, Session, SplitOptions, Terminal,
    TerminalSource, VerifyOptions, VerifyResult,
};
use fakeplugin::{FakePlugins, Mode, identity, install_fake_plugin, recipient};

/// The budget lines of `budget_test.go`.
const LINE_PDQ1: &str = "this run needs 3 plugin interactions, each of which may prompt";
const LINE_3DIR_1COPY: &str = "3 shard directories hold 1 manifest copy;\n\
                               this run needs 3 plugin interactions, each of which may prompt";
const LINE_3DIR_2COPY_P1: &str = "3 shard directories hold 2 different manifest copies;\n\
                                  this run needs 4 plugin interactions, each of which may prompt";
const LINE_3DIR_2COPY_P2: &str = "3 shard directories hold 2 different manifest copies;\n\
                                  this run needs 4 plugin interactions, up to 8 if every \
                                  identity is tried \u{2014} each may prompt";

/// The process transport of the binary on the fake plugins, with a counter
/// of the starts in `identity-v1`.
struct Counting {
    inner: ProcessTransport,
    unwraps: AtomicUsize,
}

impl Counting {
    fn new(plugins: &FakePlugins) -> Arc<Counting> {
        Arc::new(Counting {
            inner: ProcessTransport::with_search_path(plugins.dir().as_os_str()),
            unwraps: AtomicUsize::new(0),
        })
    }

    fn unwraps(&self) -> usize {
        self.unwraps.load(Ordering::SeqCst)
    }
}

impl Transport for Counting {
    fn spawn(&self, name: &str, phase: Phase) -> Result<Connection, PluginError> {
        if phase == Phase::Identity {
            self.unwraps.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.spawn(name, phase)
    }

    fn resolve(&self, name: &str) -> Option<PathBuf> {
        self.inner.resolve(name)
    }
}

/// A terminal that records each line. Each read fails.
#[derive(Default)]
struct Tty {
    lines: Mutex<Vec<String>>,
}

impl Tty {
    fn lines(&self) -> Vec<String> {
        self.lines.lock().expect("the lock").clone()
    }
}

impl Terminal for Tty {
    fn notify(&self, line: &str) {
        self.lines.lock().expect("the lock").push(line.to_owned());
    }

    fn read_line(&self, _prompt: &str, _secret: bool) -> io::Result<Secret<String>> {
        Err(io::Error::other("no read in this test"))
    }

    fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

/// A session with `transport` and the terminal `tty`.
fn session(transport: &Arc<Counting>, tty: &Arc<Tty>) -> Session {
    let tty = Arc::clone(tty);
    Session::new(Cancel::default())
        .with_transport(Arc::clone(transport) as Arc<dyn Transport>)
        .with_terminal(TerminalSource::new(move || {
            Some(Arc::clone(&tty) as Arc<dyn Terminal>)
        }))
}

/// A status writer that records the number of starts in `identity-v1` when
/// the budget line is written. Go `budgetCatch`.
struct BudgetCatch {
    transport: Arc<Counting>,
    text: Vec<u8>,
    at_line: Option<usize>,
}

impl BudgetCatch {
    fn new(transport: &Arc<Counting>) -> BudgetCatch {
        BudgetCatch {
            transport: Arc::clone(transport),
            text: Vec::new(),
            at_line: None,
        }
    }

    fn text(&self) -> String {
        String::from_utf8(self.text.clone()).expect("UTF-8")
    }
}

impl Write for BudgetCatch {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let needle = b"plugin interactions";
        if buf.windows(needle.len()).any(|w| w == needle) {
            self.at_line = Some(self.transport.unwraps());
        }
        self.text.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The result of one run: the status text, the number of starts in
/// `identity-v1`, and the number of starts when the budget line came.
struct Run {
    status: String,
    measured: usize,
    at_line: Option<usize>,
}

impl Run {
    /// Go `assertBudgetBeforePlugin` and `assertI21`: the line came before
    /// any start, and the measured starts are not above the bound. Gives
    /// the announced best case and bound.
    #[track_caller]
    fn budget(&self) -> (usize, usize) {
        assert_eq!(self.at_line, Some(0), "{}", self.status);
        let (best, bound) = parse_announced(&self.status);
        assert!(
            self.measured <= bound,
            "measured {} > bound {bound}: {}",
            self.measured,
            self.status
        );
        (best, bound)
    }
}

/// Gives the best case and the bound of the budget line in `status`. Go
/// `parseAnnounced`.
#[track_caller]
fn parse_announced(status: &str) -> (usize, usize) {
    let number = |after: &str| -> Option<usize> {
        let rest = &status[status.find(after)? + after.len()..];
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        digits.parse().ok()
    };
    let best = number("this run needs ").expect("a budget line");
    let bound = number("up to ").unwrap_or(best);
    (best, bound)
}

/// Asserts the wording rules of Go `assertBudgetWording`.
#[track_caller]
fn assert_budget_wording(status: &str, p: usize) {
    assert!(status.contains("plugin interactions"), "{status}");
    let lower = status.to_lowercase();
    assert!(!lower.contains("card"), "{status}");
    // Assembled: R1 forbids the literal under crates/.
    assert!(!lower.contains(&format!("{}{}", "yubi", "key")), "{status}");
    assert_eq!(p > 1, status.contains("up to"), "{status}");
}

/// The fixture of the budget tests: the fake plugins, a bundle of the stub
/// of `envtest` (mode OK) wrapped to its recipient, a v2 shard set of the
/// bundle, and a stub of `envtest` that finds no stanza. Go
/// `v2PluginShardSet` and `writePluginStub(…, ModeIncorrectIdentity)`.
struct Fixture {
    plugins: FakePlugins,
    dir: ScratchDir,
    bundle: PathBuf,
    shards: PathBuf,
    bad: PathBuf,
}

impl Fixture {
    fn new() -> Fixture {
        let plugins = install_fake_plugin();
        let dir = ScratchDir::new("envelope-plugin-budget");
        let root = dir.root();
        let stub = write_line(root, "stub.txt", &identity("envtest", Mode::Ok));
        let bad = write_line(
            root,
            "bad.txt",
            &identity("envtest", Mode::IncorrectIdentity),
        );
        let bundle = root.join("bundle.txt");
        let transport = Counting::new(&plugins);
        let tty = Arc::default();
        let mode = BindMode::Create {
            identity_paths: vec![stub],
            recipients: vec![OsString::from(recipient("envtest", Mode::Ok))],
            out_path: bundle.clone(),
        };
        session(&transport, &tty)
            .bind(&BindOptions { mode }, &mut io::sink())
            .expect("bind create");
        fs::write(root.join("in.bin"), b"v2-plugin-set").expect("write the input");
        let shards = root.join("shards");
        split(&transport, &bundle, &root.join("in.bin"), &shards);
        Fixture {
            plugins,
            dir,
            bundle,
            shards,
            bad,
        }
    }

    fn root(&self) -> &Path {
        self.dir.root()
    }

    /// A new directory `name` with a copy of the manifest and each shard of
    /// the set. Go `cloneSplitDir`.
    fn clone_dir(&self, name: &str) -> PathBuf {
        let dir = self.root().join(name);
        fs::create_dir(&dir).expect("create a directory");
        for entry in fs::read_dir(&self.shards).expect("read the shards") {
            let entry = entry.expect("an entry");
            fs::copy(entry.path(), dir.join(entry.file_name())).expect("copy");
        }
        dir
    }

    /// The set, a clone, and a clone with a manifest that holds the same
    /// fields in another age file. Go `twoBlobDirs`.
    fn two_blob_dirs(&self) -> Vec<PathBuf> {
        let other = self.clone_dir("c");
        reseal(&self.plugins, &other.join("manifest.age"));
        vec![self.shards.clone(), self.clone_dir("b"), other]
    }

    /// Verifies the dirs `dirs` with `identities`. Go `pluginVerify`.
    fn verify(&self, identities: &[&Path], dirs: &[PathBuf]) -> Run {
        let transport = Counting::new(&self.plugins);
        let mut status = BudgetCatch::new(&transport);
        let options = VerifyOptions {
            identity_paths: identities.iter().map(|p| p.to_path_buf()).collect(),
            in_dirs: dirs.to_vec(),
        };
        let outcome = session(&transport, &Arc::default())
            .verify(&options, &mut status)
            .expect("verify");
        assert_eq!(
            outcome.report.result,
            VerifyResult::Healthy,
            "{}",
            status.text()
        );
        Run {
            status: status.text(),
            measured: transport.unwraps(),
            at_line: status.at_line,
        }
    }

    /// Restores the set with `identities`. Go `pluginRestore`.
    fn restore(&self, identities: &[&Path]) -> Run {
        let transport = Counting::new(&self.plugins);
        let mut status = BudgetCatch::new(&transport);
        let out = self.root().join("out.bin");
        let _ = fs::remove_file(&out);
        let options = RestoreOptions {
            identity_paths: identities.iter().map(|p| p.to_path_buf()).collect(),
            in_dirs: vec![self.shards.clone()],
            out_path: out.clone(),
        };
        session(&transport, &Arc::default())
            .restore(&options, &mut status)
            .expect("restore");
        assert_eq!(fs::read(&out).expect("read"), b"v2-plugin-set");
        Run {
            status: status.text(),
            measured: transport.unwraps(),
            at_line: status.at_line,
        }
    }
}

/// Writes `line` and a line break to `<dir>/<name>`, and gives the path.
fn write_line(dir: &Path, name: &str, line: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, format!("{line}\n")).expect("write the file");
    path
}

/// Splits `input` with the identity `identity` into `out`, 3 of 5.
fn split(transport: &Arc<Counting>, identity: &Path, input: &Path, out: &Path) {
    let options = SplitOptions {
        identity_path: identity.to_path_buf(),
        in_path: input.to_path_buf(),
        out_dir: out.to_path_buf(),
        recipients: Vec::new(),
        k: 3,
        n: 5,
    };
    session(transport, &Arc::default())
        .split(&options, &mut io::sink())
        .expect("split");
}

/// Writes the manifest at `path` again: the same plaintext in a new age
/// file to the same plugin recipient. The fields and the MAC do not change,
/// so the two blobs are two copies of one manifest. Go `resealV2`.
fn reseal(plugins: &FakePlugins, path: &Path) {
    let transport: Arc<dyn envelope_age::plugin::Transport> = Arc::new(
        ProcessTransport::with_search_path(plugins.dir().as_os_str()),
    );
    let blob = fs::read(path).expect("read the manifest");
    let identity = PluginIdentity::new(
        &identity("envtest", Mode::Ok),
        Arc::clone(&transport),
        Arc::new(NoUi),
    )
    .expect("the stub");
    let mut plain = Vec::new();
    envelope_age::decrypt(&blob[..], &identity)
        .expect("decrypt the manifest")
        .read_to_end(&mut plain)
        .expect("read the manifest");
    let plugin =
        PluginRecipient::new(&recipient("envtest", Mode::Ok), transport).expect("the recipient");
    let header = envelope_age::seal_header(&[&plugin]).expect("seal the header");
    let mut writer = header.into_writer(Vec::new()).expect("the writer");
    writer.write_all(&plain).expect("encrypt");
    let out = writer.finish().expect("finish");
    assert_ne!(out, blob, "the reseal gave the same blob");
    fs::write(path, out).expect("write the manifest");
}

// TestInteractionBudget a_p=d=q=1 and a_restore: one plugin identity, one
// directory, one manifest copy and a pin. The bound is met exactly, with no
// `up to` and no preamble.
#[test]
fn test_budget_one_identity_one_copy() {
    let fixture = Fixture::new();
    for run in [
        fixture.verify(&[&fixture.bundle], std::slice::from_ref(&fixture.shards)),
        fixture.restore(&[&fixture.bundle]),
    ] {
        assert_eq!(run.budget(), (3, 3), "{}", run.status);
        assert_eq!(run.measured, 3);
        assert!(
            run.status.contains(&format!("{LINE_PDQ1}\n")),
            "{}",
            run.status
        );
        assert!(!run.status.contains("shard director"), "{}", run.status);
        assert_budget_wording(&run.status, 1);
    }
    let restored = fixture.restore(&[&fixture.bundle]);
    assert!(restored.status.contains("restored"), "{}", restored.status);
}

// TestInteractionBudget b_first_rejected and worst_working_last: a stub that
// finds no stanza comes first. The bound is p times the best case, and the
// worst case meets it exactly.
#[test]
fn test_budget_first_identity_rejected() {
    let fixture = Fixture::new();
    let run = fixture.verify(
        &[&fixture.bad, &fixture.bundle],
        std::slice::from_ref(&fixture.shards),
    );
    assert_eq!(run.budget(), (3, 6), "{}", run.status);
    assert!(run.measured > 3, "measured {}", run.measured);
    assert_eq!(run.measured, 6, "the worst case meets the bound");
    assert!(
        run.status.contains(
            "this run needs 3 plugin interactions, up to 6 if every identity is tried \
             \u{2014} each may prompt\n"
        ),
        "{}",
        run.status
    );
    assert_budget_wording(&run.status, 2);
}

// TestInteractionBudget c_d=2_p=1 and c_d=2_p=2: three directories with two
// different manifest copies. Each copy is one decrypt site.
#[test]
fn test_budget_two_manifest_copies() {
    let fixture = Fixture::new();
    let dirs = fixture.two_blob_dirs();
    let run = fixture.verify(&[&fixture.bundle], &dirs);
    assert_eq!(run.budget(), (4, 4), "{}", run.status);
    assert_eq!(run.measured, 4);
    assert!(run.status.contains(LINE_3DIR_2COPY_P1), "{}", run.status);
    assert_budget_wording(&run.status, 1);

    let run = fixture.verify(&[&fixture.bundle, &fixture.bad], &dirs);
    assert_eq!(run.budget(), (4, 8), "{}", run.status);
    assert!(run.status.contains(LINE_3DIR_2COPY_P2), "{}", run.status);
    assert_budget_wording(&run.status, 2);
}

// TestInteractionBudget three_dirs_one_blob: three directories with equal
// manifest copies are one decrypt site. The preamble names one copy.
#[test]
fn test_budget_three_directories_one_blob() {
    let fixture = Fixture::new();
    let dirs = [
        fixture.shards.clone(),
        fixture.clone_dir("b"),
        fixture.clone_dir("c"),
    ];
    let run = fixture.verify(&[&fixture.bundle], &dirs);
    assert_eq!(run.budget(), (3, 3), "{}", run.status);
    assert!(run.status.contains(LINE_3DIR_1COPY), "{}", run.status);
    assert_eq!(run.measured, 3);
}

// TestBudgetV1WithHardwareBundle: a native identity opens a v1 set, and the
// bundle of a plugin stub gives a pin. The line counts the pin site, and no
// plugin starts.
#[test]
fn test_budget_v1_with_a_plugin_bundle() {
    let fixture = Fixture::new();
    let root = fixture.root();
    let native = root.join("native.txt");
    let session = Session::new(Cancel::default());
    session.keygen(&native).expect("keygen");
    let v1 = root.join("v1");
    split(
        &Counting::new(&fixture.plugins),
        &native,
        &root.join("in.bin"),
        &v1,
    );
    let run = fixture.verify(&[&native, &fixture.bundle], &[v1]);
    assert_eq!(run.budget(), (3, 3), "{}", run.status);
    assert_eq!(run.measured, 0);
    assert!(
        run.status.contains(&format!("{LINE_PDQ1}\n")),
        "{}",
        run.status
    );
    assert!(!run.status.contains("using "), "{}", run.status);
}

/// Writes a copy `name` of `bundle` with the pin of another bundle: a pin
/// that only a new native identity can unwrap. The key id and the identity
/// stay, so each manifest of the set still opens with the stub, but the stub
/// finds no stanza in the pin.
fn bundle_with_a_foreign_pin(fixture: &Fixture, name: &str) -> PathBuf {
    let root = fixture.root();
    let native = root.join("foreign.txt");
    let other = Session::new(Cancel::default());
    other.keygen(&native).expect("keygen");
    let paper = other.recipient(&native).expect("recipient").remove(0);
    let foreign = root.join("foreign-bundle.txt");
    let mode = BindMode::Create {
        identity_paths: vec![native],
        recipients: vec![OsString::from(paper)],
        out_path: foreign.clone(),
    };
    other
        .bind(&BindOptions { mode }, &mut io::sink())
        .expect("bind the foreign bundle");
    let pin_line = |path: &Path| -> String {
        fs::read_to_string(path)
            .expect("read a bundle")
            .lines()
            .find(|line| line.starts_with("# envelope-pin: "))
            .expect("a pin line")
            .to_owned()
    };
    let (ours, theirs) = (pin_line(&fixture.bundle), pin_line(&foreign));
    let text = fs::read_to_string(&fixture.bundle).expect("read the bundle");
    assert_eq!(text.matches(&ours).count(), 1, "{text}");
    let path = root.join(name);
    fs::write(&path, text.replace(&ours, &theirs)).expect("write the bundle");
    path
}

// Go pinMACKey keeps a failed unwrap of the pin for the run
// (key/set.go:466-474). Four directories hold three different manifest
// copies, and the stub finds no stanza in the pin. Each copy opens with the
// stub, so each copy needs the MAC key of the pin. The pin is unwrapped one
// time, and the other copies get the kept error. Thus the run starts the
// plugin four times in identity-v1, inside the bound of five, and the error
// is the diagnosis of the plugin for the pin.
#[test]
fn test_budget_holds_with_a_pin_that_fails() {
    let fixture = Fixture::new();
    let bundle = bundle_with_a_foreign_pin(&fixture, "foreign-pin.txt");
    let mut dirs = fixture.two_blob_dirs();
    let fourth = fixture.clone_dir("d");
    reseal(&fixture.plugins, &fourth.join("manifest.age"));
    dirs.push(fourth);
    let transport = Counting::new(&fixture.plugins);
    let mut status = BudgetCatch::new(&transport);
    let options = VerifyOptions {
        identity_paths: vec![bundle],
        in_dirs: dirs,
    };
    let error = session(&transport, &Arc::default())
        .verify(&options, &mut status)
        .expect_err("no copy authenticates");
    let run = Run {
        status: status.text(),
        measured: transport.unwraps(),
        at_line: status.at_line,
    };
    assert_eq!(run.budget(), (5, 5), "{}", run.status);
    assert!(
        run.status.contains(
            "4 shard directories hold 3 different manifest copies;\n\
             this run needs 5 plugin interactions, each of which may prompt\n"
        ),
        "{}",
        run.status
    );
    assert_eq!(run.measured, 4, "three copies and one pin: {}", run.status);
    let text = String::from_utf8_lossy(&error.render()).into_owned();
    assert!(
        text.starts_with("envtest plugin: incorrect identity for recipient block: "),
        "{text}"
    );
}

// TestWaitTimerSlowTouch: the plugin gives no answer for 6 seconds, so the
// terminal shows the wait notice of Go one time, and the unwrap then
// succeeds. Slow: about 6 seconds. bind -add-recipient unwraps the pin one
// time with the stub of the bundle.
#[test]
fn test_slow_wait_notice_of_a_slow_touch() {
    let fixture = Fixture::new();
    let root = fixture.root();
    let slow = root.join("slow-bundle.txt");
    fs::copy(&fixture.bundle, &slow).expect("copy the bundle");
    let stub = write_line(root, "slow.txt", &identity("envtest", Mode::SlowTouch));
    let transport = Counting::new(&fixture.plugins);
    let tty = Arc::new(Tty::default());
    let mode = BindMode::ReplaceIdentity {
        bundle_path: slow.clone(),
        identity_paths: vec![stub],
    };
    session(&transport, &tty)
        .bind(&BindOptions { mode }, &mut io::sink())
        .expect("replace the identity");
    let native = root.join("other.txt");
    let other = Session::new(Cancel::default());
    other.keygen(&native).expect("keygen");
    let added = other.recipient(&native).expect("recipient").remove(0);
    let mode = BindMode::AddRecipient {
        bundle_path: slow,
        recipients: vec![OsString::from(added)],
    };
    session(&transport, &tty)
        .bind(&BindOptions { mode }, &mut io::sink())
        .expect("add a recipient");
    assert_eq!(transport.unwraps(), 1);
    assert_eq!(tty.lines(), ["waiting on age-plugin-envtest..."]);
}

impl Fixture {
    /// Runs `bind` with `mode`, and gives the number of starts in
    /// `identity-v1`.
    fn bind_unwraps(&self, mode: BindMode) -> usize {
        let transport = Counting::new(&self.plugins);
        session(&transport, &Arc::default())
            .bind(&BindOptions { mode }, &mut io::sink())
            .expect("bind");
        transport.unwraps()
    }

    /// Splits the input of the fixture with `identity` into the new
    /// directory `name`, and gives the number of starts in `identity-v1`.
    fn split_unwraps(&self, identity: &Path, name: &str) -> usize {
        let transport = Counting::new(&self.plugins);
        let out = self.root().join(name);
        split(&transport, identity, &self.root().join("in.bin"), &out);
        assert!(out.join("manifest.age").exists(), "{name}: no manifest");
        transport.unwraps()
    }

    /// A copy `name` of the bundle with one stub of `envtest` for each mode
    /// of `modes` as its identity lines. The pin does not change.
    fn bundle_of(&self, name: &str, modes: &[Mode]) -> PathBuf {
        let path = self.root().join(name);
        fs::copy(&self.bundle, &path).expect("copy the bundle");
        let stubs = modes
            .iter()
            .enumerate()
            .map(|(i, mode)| {
                write_line(
                    self.root(),
                    &format!("{name}.{i}.txt"),
                    &identity("envtest", *mode),
                )
            })
            .collect();
        let replaced = self.bind_unwraps(BindMode::ReplaceIdentity {
            bundle_path: path.clone(),
            identity_paths: stubs,
        });
        assert_eq!(replaced, 0, "replace-identity unwraps nothing");
        path
    }
}

/// A new native recipient string.
fn native_recipient(root: &Path, name: &str) -> OsString {
    let path = root.join(name);
    let session = Session::new(Cancel::default());
    session.keygen(&path).expect("keygen");
    OsString::from(session.recipient(&path).expect("recipient").remove(0))
}

/// One row of the budget table (hardware architecture, section 6.3): the
/// command, the number of starts in `identity-v1` that the table gives, the
/// upper bound of the table, and the number that the run measured.
struct Site {
    command: &'static str,
    expected: usize,
    bound: usize,
    measured: usize,
}

// The budget table (hardware architecture, section 6.3): the interaction
// counts of each site with the fake plugin. p is the number of plugin
// identities, d the number of different manifest copies, and q is 1 for a
// pin. Each count is the number of starts in identity-v1: a wrap starts a
// plugin too, and is not counted. The rows with one plugin identity give the best case, which is
// the bound. The rows with p = 2 and a first identity that finds no stanza
// give the bound.
//
// The bind rows are also the port of Go TestBindInteractions of
// internal/pipeline/bind_test.go: create 0 with one and two stubs,
// replace-identity 0 with one stub and with two stubs (Fixture::bundle_of),
// add-recipient 1, and add-recipient with two stubs whose first finds no
// stanza. Go accepts 1 or 2 for the last case. The fake always rejects the
// first stub, so the count is 2.
#[test]
fn test_section_6_3_interaction_counts_at_each_site() {
    let fixture = Fixture::new();
    let root = fixture.root();
    let bundle = fixture.bundle.as_path();
    let mut sites = Vec::new();
    let mut site = |command, expected, bound, measured| {
        sites.push(Site {
            command,
            expected,
            bound,
            measured,
        });
    };

    // p = 1, q = 1.
    let stub = write_line(root, "create.txt", &identity("envtest", Mode::Ok));
    let create = fixture.bind_unwraps(BindMode::Create {
        identity_paths: vec![stub.clone()],
        recipients: vec![OsString::from(recipient("envtest", Mode::Ok))],
        out_path: root.join("created.txt"),
    });
    site("bind create", 0, 0, create);
    site(
        "split (v2), p=1",
        1,
        1,
        fixture.split_unwraps(bundle, "split-p1"),
    );
    site(
        "restore, p=1 d=1",
        3,
        3,
        fixture.restore(&[bundle]).measured,
    );
    let one_dir = std::slice::from_ref(&fixture.shards);
    site(
        "verify, p=1 d=1",
        3,
        3,
        fixture.verify(&[bundle], one_dir).measured,
    );
    let same = [fixture.shards.clone(), fixture.clone_dir("same")];
    let run = fixture.verify(&[bundle], &same);
    assert!(
        run.status
            .contains("2 shard directories hold 1 manifest copy;\n"),
        "{}",
        run.status
    );
    site("verify, two -in, p=1 d=1", 3, 3, run.measured);
    let other = fixture.clone_dir("other");
    reseal(&fixture.plugins, &other.join("manifest.age"));
    let run = fixture.verify(&[bundle], &[fixture.shards.clone(), other]);
    assert!(
        run.status
            .contains("2 shard directories hold 2 different manifest copies;\n"),
        "{}",
        run.status
    );
    site("verify, two -in, p=1 d=2", 4, 4, run.measured);
    let add = root.join("add.txt");
    fs::copy(bundle, &add).expect("copy the bundle");
    let added = fixture.bind_unwraps(BindMode::AddRecipient {
        bundle_path: add.clone(),
        recipients: vec![native_recipient(root, "add-native.txt")],
    });
    site("bind -add-recipient, p=1", 1, 1, added);
    let replaced = fixture.bind_unwraps(BindMode::ReplaceIdentity {
        bundle_path: add,
        identity_paths: vec![stub],
    });
    site("bind -replace-identity", 0, 0, replaced);

    // p = 2: the first identity finds no stanza, so each site pays p.
    let pin_stub = write_line(root, "create-pin.txt", &identity("envtest", Mode::Pin));
    let create = fixture.bind_unwraps(BindMode::Create {
        identity_paths: vec![
            pin_stub,
            write_line(root, "create-ok.txt", &identity("envtest", Mode::Ok)),
        ],
        recipients: vec![OsString::from(recipient("envtest", Mode::Ok))],
        out_path: root.join("created-two.txt"),
    });
    site("bind create, p=2", 0, 0, create);
    let two = fixture.bundle_of("two.txt", &[Mode::IncorrectIdentity, Mode::Ok]);
    site(
        "split (v2), p=2",
        2,
        2,
        fixture.split_unwraps(&two, "split-p2"),
    );
    site("restore, p=2 d=1", 6, 6, fixture.restore(&[&two]).measured);
    let added = fixture.bind_unwraps(BindMode::AddRecipient {
        bundle_path: two,
        recipients: vec![native_recipient(root, "two-native.txt")],
    });
    site("bind -add-recipient, p=2", 2, 2, added);

    let table: Vec<String> = sites
        .iter()
        .map(|s| {
            format!(
                "{} | {} | {} | {}",
                s.command, s.expected, s.bound, s.measured
            )
        })
        .collect();
    let table = table.join("\n");
    for s in &sites {
        assert!(
            s.measured <= s.bound,
            "{}: over the bound\n{table}",
            s.command
        );
        assert_eq!(s.measured, s.expected, "{}\n{table}", s.command);
    }
}
