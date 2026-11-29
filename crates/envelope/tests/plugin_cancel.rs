//! A cancel during a plugin attempt, against the fake age plugin.
//!
//! The ports of `internal/pipeline/plugin_cancel_test.go` and of
//! `TestPluginChildSharesProcessGroup` of
//! `internal/pipeline/plugin_cancel_unix_test.go`. The tests call the
//! pipeline in this process, as the Go tests do, with the process transport
//! of the binary on the fake plugins and with the cancel token of the
//! session. The fake gets its three log files, so each test reads the PID
//! log: no plugin is alive after the run.
//!
//! One more test sets the token while the fake waits for a touch
//! (`SlowTouch`). The transport then stops the plugin, so the run does not
//! wait the 6 seconds of the touch.
//!
//! Run these tests with `cargo test -p envelope --features fakeplugin`.

#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod common;
#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod fakeplugin;

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use common::ScratchDir;
use envelope::plugin_process::ProcessTransport;
use envelope_pipeline::plugin::{Connection, Phase, PluginError, Transport};
use envelope_pipeline::{
    BindMode, BindOptions, Cancel, Error, RestoreOptions, Secret, Session, SplitOptions, Terminal,
    TerminalSource, VerifyOptions,
};
use fakeplugin::{FakePlugins, Mode, PIN, identity, install_fake_plugin, recipient};

/// The text of a run that has no terminal for a plugin identity.
const NO_PIN_TERMINAL: &str = "this identity needs a PIN and there is no terminal to ask on";

/// The PIN of the fake as text.
fn pin() -> &'static str {
    std::str::from_utf8(PIN).expect("an ASCII PIN")
}

/// A session with the process transport on the fake plugins, with the
/// three logs of the fake, the cancel token `cancel` and the terminal
/// source `terminal`.
fn session(plugins: &FakePlugins, cancel: &Arc<AtomicBool>, terminal: TerminalSource) -> Session {
    session_of(transport(plugins, cancel), cancel, terminal)
}

/// The process transport on the fake plugins, with the three logs of the
/// fake and the cancel token `cancel`.
fn transport(plugins: &FakePlugins, cancel: &Arc<AtomicBool>) -> ProcessTransport {
    transport_with(plugins, plugins.env(), cancel)
}

/// The process transport on the fake plugins, with the three logs of the
/// fake, the count file `counter` of [`Mode::LateTouch`] and the cancel
/// token `cancel`.
fn counting_transport(
    plugins: &FakePlugins,
    counter: &Path,
    cancel: &Arc<AtomicBool>,
) -> ProcessTransport {
    transport_with(plugins, plugins.env_with_unwraps(counter), cancel)
}

/// The process transport on the fake plugins, with the variables `env`
/// and the cancel token `cancel`.
fn transport_with(
    plugins: &FakePlugins,
    env: Vec<(&'static str, OsString)>,
    cancel: &Arc<AtomicBool>,
) -> ProcessTransport {
    env_transport(plugins, env).with_cancel(Arc::clone(cancel))
}

/// The process transport on the fake plugins, with the three logs of the
/// fake and no cancel token. A plugin of this transport runs to its end
/// after a cancel.
fn transport_without_cancel(plugins: &FakePlugins) -> ProcessTransport {
    env_transport(plugins, plugins.env())
}

/// The process transport on the fake plugins, with the variables `env`
/// and no cancel token.
fn env_transport(plugins: &FakePlugins, env: Vec<(&'static str, OsString)>) -> ProcessTransport {
    let env = env
        .into_iter()
        .map(|(key, value)| (OsString::from(key), value))
        .collect();
    ProcessTransport::with_search_path(plugins.dir().as_os_str()).with_env(env)
}

/// The session with `transport`, the cancel token `cancel` and the
/// terminal source `terminal`. A session cannot go to another thread, so a
/// test thread makes its own session with this function.
fn session_of(
    transport: ProcessTransport,
    cancel: &Arc<AtomicBool>,
    terminal: TerminalSource,
) -> Session {
    Session::new(Cancel::new(Arc::clone(cancel)))
        .with_transport(Arc::new(transport))
        .with_terminal(terminal)
}

/// The terminal source that gives `terminal`.
fn source(terminal: Arc<dyn Terminal>) -> TerminalSource {
    TerminalSource::new(move || Some(Arc::clone(&terminal)))
}

/// A terminal that gives the PIN to each read. Go `stubTerm`.
struct PinTerminal;

impl Terminal for PinTerminal {
    fn notify(&self, _line: &str) {}

    fn read_line(&self, _prompt: &str, _secret: bool) -> io::Result<Secret<String>> {
        Ok(Secret::new(pin().to_owned()))
    }

    fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

/// A terminal whose first read sets the cancel token and fails, as a
/// Ctrl-C at the prompt. Each later read gives the PIN. Go
/// `cancelReadTerm`.
struct CancelReadTerminal {
    cancel: Arc<AtomicBool>,
    reads: AtomicUsize,
    /// The index of the read that cancels.
    cancel_at: usize,
    /// The file that the read that cancels looks for, or `None`.
    probe: Option<PathBuf>,
    /// Set if the file `probe` existed at the cancel.
    probe_seen: AtomicBool,
}

impl CancelReadTerminal {
    fn new(cancel: &Arc<AtomicBool>) -> Arc<CancelReadTerminal> {
        CancelReadTerminal::at(cancel, 0, None)
    }

    /// The terminal whose read of index `cancel_at` cancels. That read
    /// first looks for the file `probe`. Each other read gives the PIN.
    fn at(
        cancel: &Arc<AtomicBool>,
        cancel_at: usize,
        probe: Option<PathBuf>,
    ) -> Arc<CancelReadTerminal> {
        Arc::new(CancelReadTerminal {
            cancel: Arc::clone(cancel),
            reads: AtomicUsize::new(0),
            cancel_at,
            probe,
            probe_seen: AtomicBool::new(false),
        })
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    /// Tells if the file of [`CancelReadTerminal::at`] existed at the
    /// cancel.
    fn probe_seen(&self) -> bool {
        self.probe_seen.load(Ordering::SeqCst)
    }
}

impl Terminal for CancelReadTerminal {
    fn notify(&self, _line: &str) {}

    fn read_line(&self, _prompt: &str, _secret: bool) -> io::Result<Secret<String>> {
        if self.reads.fetch_add(1, Ordering::SeqCst) == self.cancel_at {
            let seen = self.probe.as_deref().is_some_and(Path::exists);
            self.probe_seen.store(seen, Ordering::SeqCst);
            self.cancel.store(true, Ordering::SeqCst);
            return Err(io::Error::other("prompt interrupted"));
        }
        Ok(Secret::new(pin().to_owned()))
    }

    fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

/// Writes `line` and a line break to `<dir>/<name>`, and gives the path.
fn write_line(dir: &Path, name: &str, line: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, format!("{line}\n")).expect("write the file");
    path
}

/// Makes the bundle `bundle.txt` in `root` with one stub of `envtest` for
/// each mode of `modes`, wrapped to the recipient of `envtest`. Go
/// `Bind(BindCreate)` with `writePluginStub`.
fn bind_bundle(plugins: &FakePlugins, root: &Path, modes: &[Mode]) -> PathBuf {
    let stubs = modes
        .iter()
        .enumerate()
        .map(|(i, mode)| write_line(root, &format!("stub-{i}.txt"), &identity("envtest", *mode)))
        .collect();
    let bundle = root.join("bundle.txt");
    let options = BindOptions {
        mode: BindMode::Create {
            identity_paths: stubs,
            recipients: vec![OsString::from(recipient("envtest", Mode::Ok))],
            out_path: bundle.clone(),
        },
    };
    let cancel = Arc::default();
    session(plugins, &cancel, source(Arc::new(PinTerminal)))
        .bind(&options, &mut io::sink())
        .expect("bind create");
    bundle
}

/// Copies `fixtures/geometry/3-5`, a native shard set, into `<root>/shards`.
/// Go `splitFixture`.
fn copy_shards(root: &Path) -> PathBuf {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/geometry/3-5");
    let shards = root.join("shards");
    fs::create_dir(&shards).expect("create the shard directory");
    for entry in fs::read_dir(&fixture).expect("read the fixture") {
        let entry = entry.expect("an entry");
        let file = entry.file_name();
        let file = file.to_str().expect("UTF-8");
        if file == "manifest.age" || file.starts_with("shard-") {
            fs::copy(entry.path(), shards.join(file)).expect("copy");
        }
    }
    shards
}

/// The split options of `input` into `out` with `identity`, 3 of 5.
fn split_options(identity: &Path, input: &Path, out: &Path) -> SplitOptions {
    SplitOptions {
        identity_path: identity.to_path_buf(),
        in_path: input.to_path_buf(),
        out_dir: out.to_path_buf(),
        recipients: Vec::new(),
        k: 3,
        n: 5,
    }
}

/// The number of unwraps of the fake: each attempt of a plugin identity
/// adds one identity in `identity-v1`.
fn unwraps(plugins: &FakePlugins) -> usize {
    plugins
        .protocol_log()
        .iter()
        .filter(|line| *line == "identity-v1 add-identity")
        .count()
}

/// Asserts that no process of the PID log of the fake is alive.
#[track_caller]
fn assert_no_plugin_left(plugins: &FakePlugins) {
    for pid in plugins.pids() {
        let pid = rustix::process::Pid::from_raw(i32::try_from(pid).expect("a PID fits in i32"))
            .expect("a positive PID");
        assert_eq!(
            rustix::process::test_kill_process(pid),
            Err(rustix::io::Errno::SRCH),
            "the plugin {pid:?} is alive"
        );
    }
}

/// Asserts that neither `out` nor `<out>.partial` exists. Go
/// `assertNoOutOrPartial`.
#[track_caller]
fn assert_no_out_or_partial(out: &Path) {
    assert!(!out.exists(), "{out:?} exists");
    let mut partial = out.as_os_str().to_owned();
    partial.push(".partial");
    assert!(!Path::new(&partial).exists(), "{partial:?} exists");
}

/// Asserts that `dir` has no shard, no `manifest.age` and no
/// `manifest.age.tmp`. Go `assertNoShardOrManifest`.
#[track_caller]
fn assert_no_shard_or_manifest(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let name = entry.expect("an entry").file_name();
        let name = name.to_string_lossy();
        assert!(
            !(name.starts_with("shard-") || name.starts_with("manifest.age")),
            "{name} is left in {dir:?}"
        );
    }
}

// Go TestRestoreCancelledPromptStopsPluginWalk: a bundle of two PIN stubs.
// The Ctrl-C at the first prompt stops the walk: one plugin start, one
// prompt, a cancel error, and no -out and no .partial.
#[test]
fn test_restore_cancelled_prompt_stops_the_plugin_walk() {
    let plugins = install_fake_plugin();
    let dir = ScratchDir::new("envelope-plugin-cancel");
    let root = dir.root();
    let bundle = bind_bundle(&plugins, root, &[Mode::Pin, Mode::Pin]);
    let shards = copy_shards(root);
    let before = plugins.invocations().len();
    let cancel = Arc::new(AtomicBool::new(false));
    let tty = CancelReadTerminal::new(&cancel);
    let out = root.join("out.bin");
    let options = RestoreOptions {
        identity_paths: vec![bundle],
        in_dirs: vec![shards.clone()],
        out_path: out.clone(),
    };
    let error = session(&plugins, &cancel, source(tty.clone()))
        .restore(&options, &mut io::sink())
        .expect_err("a cancel");
    assert_eq!(
        error.to_string(),
        format!(
            "context canceled: {}",
            shards.join("manifest.age").display()
        )
    );
    assert_eq!(plugins.invocations().len() - before, 1);
    assert_eq!(tty.reads(), 1);
    assert_no_out_or_partial(&out);
    assert_no_plugin_left(&plugins);
}

// Go TestSplitCancelledPromptStopsPluginWalk: the pin unwrap of the split
// stops at the Ctrl-C of the first prompt, with no second attempt.
#[test]
fn test_split_cancelled_prompt_stops_the_plugin_walk() {
    let plugins = install_fake_plugin();
    let dir = ScratchDir::new("envelope-plugin-cancel");
    let root = dir.root();
    let bundle = bind_bundle(&plugins, root, &[Mode::Pin, Mode::Pin]);
    let input = write_line(root, "in.bin", "cancel-walk");
    let before = unwraps(&plugins);
    let cancel = Arc::new(AtomicBool::new(false));
    let tty = CancelReadTerminal::new(&cancel);
    let out = root.join("shards");
    let error = session(&plugins, &cancel, source(tty.clone()))
        .split(&split_options(&bundle, &input, &out), &mut io::sink())
        .expect_err("a cancel");
    assert!(error.to_string().contains("context canceled"), "{error}");
    assert_eq!(unwraps(&plugins) - before, 1);
    assert_eq!(tty.reads(), 1);
    assert_no_shard_or_manifest(&out);
    assert_no_plugin_left(&plugins);
}

// Go TestBindCancelledPromptStopsPluginWalk: bind -add-recipient unwraps
// the pin. The Ctrl-C at the first prompt stops it after one plugin start.
// The bundle does not change.
#[test]
fn test_bind_cancelled_prompt_stops_the_plugin_walk() {
    let plugins = install_fake_plugin();
    let dir = ScratchDir::new("envelope-plugin-cancel");
    let root = dir.root();
    let bundle = bind_bundle(&plugins, root, &[Mode::Pin, Mode::Pin]);
    let original = fs::read(&bundle).expect("read the bundle");
    let paper = root.join("paper.txt");
    Session::new(Cancel::default())
        .keygen(&paper)
        .expect("keygen");
    let native = Session::new(Cancel::default())
        .recipient(&paper)
        .expect("recipient")
        .remove(0);
    let before = plugins.invocations().len();
    let cancel = Arc::new(AtomicBool::new(false));
    let tty = CancelReadTerminal::new(&cancel);
    let options = BindOptions {
        mode: BindMode::AddRecipient {
            bundle_path: bundle.clone(),
            recipients: vec![OsString::from(native)],
        },
    };
    let error = session(&plugins, &cancel, source(tty.clone()))
        .bind(&options, &mut io::sink())
        .expect_err("a cancel");
    assert!(matches!(error, Error::Canceled), "{error:?}");
    assert_eq!(plugins.invocations().len() - before, 1);
    assert_eq!(tty.reads(), 1);
    assert_eq!(fs::read(&bundle).expect("read the bundle"), original);
    assert_no_plugin_left(&plugins);
}

/// A terminal whose read sets the cancel token and then gives the PIN, as a
/// Ctrl-C just after the operator typed the PIN. Go `promptCancelTerm`.
struct PromptCancelTerminal {
    cancel: Arc<AtomicBool>,
    reads: AtomicUsize,
}

impl Terminal for PromptCancelTerminal {
    fn notify(&self, _line: &str) {}

    fn read_line(&self, _prompt: &str, _secret: bool) -> io::Result<Secret<String>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.cancel.store(true, Ordering::SeqCst);
        Ok(Secret::new(pin().to_owned()))
    }

    fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

// Go TestBindCancelDuringPromptCommitsNothing (bind_cancel_test.go): the
// token is set at the PIN prompt of the pin unwrap of bind -add-recipient.
// In Go, the plugin still gets the PIN, so the unwrap succeeds and the wrap
// fails. In Rust, the stdin of the process transport sends no byte after a
// cancel, so the plugin does not get the PIN and the unwrap fails. The bind
// gives the cancel in both binaries. It commits nothing: the bundle does
// not change, and no <bundle>.tmp is left. The two tests after this test
// set the token after a good unwrap.
#[test]
fn test_bind_cancel_during_the_prompt_commits_nothing() {
    let plugins = install_fake_plugin();
    let dir = ScratchDir::new("envelope-plugin-cancel");
    let root = dir.root();
    let bundle = bind_bundle(&plugins, root, &[Mode::Pin]);
    let original = fs::read(&bundle).expect("read the bundle");
    let paper = root.join("paper.txt");
    let native = Session::new(Cancel::default());
    native.keygen(&paper).expect("keygen");
    let added = native.recipient(&paper).expect("recipient").remove(0);
    let cancel = Arc::new(AtomicBool::new(false));
    let tty = Arc::new(PromptCancelTerminal {
        cancel: Arc::clone(&cancel),
        reads: AtomicUsize::new(0),
    });
    let options = BindOptions {
        mode: BindMode::AddRecipient {
            bundle_path: bundle.clone(),
            recipients: vec![OsString::from(added)],
        },
    };
    let error = session(&plugins, &cancel, source(tty.clone()))
        .bind(&options, &mut io::sink())
        .expect_err("a cancel");
    assert!(matches!(error, Error::Canceled), "{error:?}");
    assert_eq!(tty.reads.load(Ordering::SeqCst), 1);
    assert_eq!(fs::read(&bundle).expect("read the bundle"), original);
    let mut tmp = bundle.into_os_string();
    tmp.push(".tmp");
    assert!(!Path::new(&tmp).exists(), "{tmp:?} is left");
    assert_no_plugin_left(&plugins);
}

/// The process transport of the fake plugins with a count of the starts of
/// each phase. The start in `recipient-v1` sets the cancel token before the
/// transport starts the plugin, as a Ctrl-C after a good pin unwrap of
/// bind -add-recipient, at the wrap of the new pin.
struct CancelAtWrap {
    inner: ProcessTransport,
    cancel: Arc<AtomicBool>,
    unwraps: AtomicUsize,
    wraps: AtomicUsize,
}

impl Transport for CancelAtWrap {
    fn spawn(&self, name: &str, phase: Phase) -> Result<Connection, PluginError> {
        match phase {
            Phase::Identity => self.unwraps.fetch_add(1, Ordering::SeqCst),
            Phase::Recipient => {
                self.cancel.store(true, Ordering::SeqCst);
                self.wraps.fetch_add(1, Ordering::SeqCst)
            }
        };
        self.inner.spawn(name, phase)
    }

    fn resolve(&self, name: &str) -> Option<PathBuf> {
        self.inner.resolve(name)
    }
}

/// Runs bind -add-recipient of a native recipient on a bundle of one PIN
/// stub, with `inner` in a [`CancelAtWrap`] on the token `cancel`. The PIN
/// of the terminal is correct, so the pin unwrap succeeds. The run must
/// give the cancel after one start in each phase, and commit nothing.
fn assert_cancel_at_wrap_commits_nothing(
    plugins: &FakePlugins,
    cancel: &Arc<AtomicBool>,
    inner: ProcessTransport,
) {
    let dir = ScratchDir::new("envelope-plugin-cancel");
    let root = dir.root();
    let bundle = bind_bundle(plugins, root, &[Mode::Pin]);
    let original = fs::read(&bundle).expect("read the bundle");
    let paper = root.join("paper.txt");
    let native = Session::new(Cancel::default());
    native.keygen(&paper).expect("keygen");
    let added = native.recipient(&paper).expect("recipient").remove(0);
    let transport = Arc::new(CancelAtWrap {
        inner,
        cancel: Arc::clone(cancel),
        unwraps: AtomicUsize::new(0),
        wraps: AtomicUsize::new(0),
    });
    let options = BindOptions {
        mode: BindMode::AddRecipient {
            bundle_path: bundle.clone(),
            recipients: vec![OsString::from(added)],
        },
    };
    let error = Session::new(Cancel::new(Arc::clone(cancel)))
        .with_transport(Arc::clone(&transport) as Arc<dyn Transport>)
        .with_terminal(source(Arc::new(PinTerminal)))
        .bind(&options, &mut io::sink())
        .expect_err("a cancel");
    assert!(matches!(error, Error::Canceled), "{error:?}");
    assert_eq!(transport.unwraps.load(Ordering::SeqCst), 1);
    assert_eq!(transport.wraps.load(Ordering::SeqCst), 1);
    assert_eq!(fs::read(&bundle).expect("read the bundle"), original);
    let mut tmp = bundle.into_os_string();
    tmp.push(".tmp");
    assert!(!Path::new(&tmp).exists(), "{tmp:?} is left");
    assert_no_plugin_left(plugins);
}

// The token is set after a good pin unwrap of bind -add-recipient, at the
// start of the wrap of the new pin to the recorded plugin recipient. The
// process transport starts no plugin after the cancel, so the wrap fails.
// The bind gives the cancel and not the error of the start.
#[test]
fn test_bind_cancel_at_the_wrap_after_a_good_unwrap_commits_nothing() {
    let plugins = install_fake_plugin();
    let cancel = Arc::new(AtomicBool::new(false));
    assert_cancel_at_wrap_commits_nothing(&plugins, &cancel, transport(&plugins, &cancel));
}

// The token is set after a good pin unwrap, as in the test before this
// test, but the transport has no token. Thus, the wrap succeeds, and the
// cancel check of the rename stops the bind.
#[test]
fn test_bind_cancel_after_a_good_wrap_stops_the_rename() {
    let plugins = install_fake_plugin();
    let cancel = Arc::new(AtomicBool::new(false));
    assert_cancel_at_wrap_commits_nothing(&plugins, &cancel, transport_without_cancel(&plugins));
}

// Go TestProgrammaticCancelRefusedBeforePlugin: with no terminal, a run
// with a plugin identity stops before any plugin starts, with the
// no-terminal error and not a cancel, in less than 5 s. The restore makes
// no -out and no .partial. The split makes no shard and no manifest.
#[test]
fn test_programmatic_cancel_refused_before_plugin() {
    let plugins = install_fake_plugin();
    let dir = ScratchDir::new("envelope-plugin-cancel");
    let root = dir.root();
    let stub = write_line(root, "stub.txt", &identity("envtest", Mode::Pin));
    let shards = copy_shards(root);
    let no_terminal = || TerminalSource::new(|| None);

    let out = root.join("out.bin");
    let options = RestoreOptions {
        identity_paths: vec![stub],
        in_dirs: vec![shards],
        out_path: out.clone(),
    };
    let started = Instant::now();
    let cancel = Arc::new(AtomicBool::new(false));
    let error = session(&plugins, &cancel, no_terminal())
        .restore(&options, &mut io::sink())
        .expect_err("no terminal");
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(matches!(error, Error::NoPinTerminal), "{error:?}");
    assert_eq!(error.to_string(), NO_PIN_TERMINAL);
    assert_no_out_or_partial(&out);
    assert!(plugins.invocations().is_empty(), "a plugin started");

    let bundle = bind_bundle(&plugins, root, &[Mode::Pin]);
    let input = write_line(root, "in.bin", "cancel-limit");
    let before = unwraps(&plugins);
    let out = root.join("split");
    let started = Instant::now();
    let error = session(&plugins, &cancel, no_terminal())
        .split(&split_options(&bundle, &input, &out), &mut io::sink())
        .expect_err("no terminal");
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(matches!(error, Error::NoPinTerminal), "{error:?}");
    assert_no_shard_or_manifest(&out);
    assert_eq!(unwraps(&plugins), before, "a plugin unwrapped");
    assert_no_plugin_left(&plugins);
}

/// A terminal that holds its first read until the test releases it. Go
/// `gateTerm`.
#[derive(Default)]
struct GateTerminal {
    /// The first read started, and the test released the reads.
    state: Mutex<Gate>,
    changed: Condvar,
}

/// The state of a [`GateTerminal`].
#[derive(Default)]
struct Gate {
    started: bool,
    released: bool,
}

impl GateTerminal {
    fn wait_started(&self, limit: Duration) -> bool {
        let state = self.state.lock().expect("the lock");
        let (state, _) = self
            .changed
            .wait_timeout_while(state, limit, |state| !state.started)
            .expect("the lock");
        state.started
    }

    fn release(&self) {
        self.state.lock().expect("the lock").released = true;
        self.changed.notify_all();
    }
}

impl Terminal for GateTerminal {
    fn notify(&self, _line: &str) {}

    fn read_line(&self, _prompt: &str, _secret: bool) -> io::Result<Secret<String>> {
        let mut state = self.state.lock().expect("the lock");
        state.started = true;
        self.changed.notify_all();
        let _state = self
            .changed
            .wait_while(state, |state| !state.released)
            .expect("the lock");
        Ok(Secret::new(pin().to_owned()))
    }

    fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

// Go TestPluginChildSharesProcessGroup: while the plugin waits at the PIN
// prompt, it is alive and it is in the process group of this process. Thus
// a Ctrl-C of the terminal reaches it (I-17). After the release, the split
// succeeds, and no plugin is alive.
#[test]
fn test_plugin_child_shares_the_process_group() {
    let plugins = install_fake_plugin();
    let dir = ScratchDir::new("envelope-plugin-cancel");
    let root = dir.root();
    let bundle = bind_bundle(&plugins, root, &[Mode::Pin]);
    let input = write_line(root, "in.bin", "pgid");
    let before = plugins.pids().len();
    let tty = Arc::new(GateTerminal::default());
    let (done, result) = mpsc::channel();
    let split = {
        let cancel = Arc::default();
        let transport = transport(&plugins, &cancel);
        let tty = Arc::clone(&tty);
        let options = split_options(&bundle, &input, &root.join("shards"));
        thread::spawn(move || {
            let session = session_of(transport, &cancel, source(tty));
            let _ = done.send(session.split(&options, &mut io::sink()).map(drop));
        })
    };
    assert!(
        tty.wait_started(Duration::from_secs(30)),
        "no PIN prompt after 30 s"
    );
    let ours = rustix::process::getpgrp();
    let live: Vec<_> = plugins.pids()[before..]
        .iter()
        .map(|&pid| {
            rustix::process::Pid::from_raw(i32::try_from(pid).expect("a PID fits in i32"))
                .expect("a positive PID")
        })
        .filter(|&pid| rustix::process::test_kill_process(pid).is_ok())
        .collect();
    assert!(!live.is_empty(), "no live plugin at the PIN prompt");
    for pid in live {
        assert_eq!(
            rustix::process::getpgid(Some(pid)),
            Ok(ours),
            "a terminal Ctrl-C does not reach {pid:?}"
        );
    }
    tty.release();
    let outcome = result
        .recv_timeout(Duration::from_secs(30))
        .expect("the split did not finish after the PIN");
    outcome.expect("split");
    split.join().expect("the split thread");
    assert_no_plugin_left(&plugins);
}

// A cancel while the plugin waits for a touch (SlowTouch, 6 s), with no
// prompt: the watcher of the transport stops the plugin, so the restore
// fails in much less than the 6 s of the touch. The restore makes no -out
// and no .partial, and no plugin is alive.
#[test]
fn test_cancel_at_a_touch_wait_stops_the_plugin() {
    let plugins = install_fake_plugin();
    let dir = ScratchDir::new("envelope-plugin-cancel");
    let root = dir.root();
    let bundle = bind_bundle(&plugins, root, &[Mode::SlowTouch]);
    let shards = copy_shards(root);
    let before = plugins.pids().len();
    let cancel = Arc::new(AtomicBool::new(false));
    let out = root.join("out.bin");
    let options = RestoreOptions {
        identity_paths: vec![bundle],
        in_dirs: vec![shards.clone()],
        out_path: out.clone(),
    };
    let (done, result) = mpsc::channel();
    let restore = {
        let transport = transport(&plugins, &cancel);
        let cancel = Arc::clone(&cancel);
        thread::spawn(move || {
            let session = session_of(transport, &cancel, source(Arc::new(PinTerminal)));
            let _ = done.send(session.restore(&options, &mut io::sink()).map(drop));
        })
    };
    // The plugin logs its PID, and then the identity, before the touch.
    let start = Instant::now();
    while plugins.protocol_log().is_empty() || plugins.pids().len() == before {
        assert!(start.elapsed() < Duration::from_secs(30), "no plugin start");
        thread::sleep(Duration::from_millis(5));
    }
    thread::sleep(Duration::from_millis(300));
    let canceled = Instant::now();
    cancel.store(true, Ordering::SeqCst);
    let outcome = result
        .recv_timeout(Duration::from_secs(30))
        .expect("the restore did not finish");
    let waited = canceled.elapsed();
    restore.join().expect("the restore thread");
    assert!(waited < Duration::from_secs(3), "{waited:?}");
    let error = outcome.expect_err("a cancel");
    assert_eq!(
        error.to_string(),
        format!(
            "age plugin protocol error: age-plugin-envtest: {}",
            shards.join("manifest.age").display()
        )
    );
    assert_no_out_or_partial(&out);
    assert_no_plugin_left(&plugins);
}

/// Makes the shard set `<root>/shards` of a split with a bundle of one
/// stub of `mode`. Gives the bundle and the shard directory.
fn plugin_shard_set(plugins: &FakePlugins, root: &Path, mode: Mode) -> (PathBuf, PathBuf) {
    let bundle = bind_bundle(plugins, root, &[mode]);
    let input = write_line(root, "in.bin", "payload-cancel");
    let shards = root.join("shards");
    let cancel = Arc::default();
    session(plugins, &cancel, source(Arc::new(PinTerminal)))
        .split(&split_options(&bundle, &input, &shards), &mut io::sink())
        .expect("split");
    (bundle, shards)
}

/// The number of unwraps in the count file `counter` of
/// [`Mode::LateTouch`].
fn counted(counter: &Path) -> usize {
    fs::read_to_string(counter).map_or(0, |text| text.lines().count())
}

/// Runs `run` with a session of `transport`, the cancel token `cancel` and
/// the terminal of the PIN, on a thread of its own. When the fake waits for
/// the touch of the third unwrap of `counter`, the test sets the token.
/// Gives the result of `run`, the time from the cancel to the result, and
/// if `probe` existed at the cancel.
fn cancel_at_the_late_touch<T: Send + 'static>(
    transport: ProcessTransport,
    cancel: &Arc<AtomicBool>,
    counter: &Path,
    probe: &Path,
    run: impl FnOnce(&Session) -> T + Send + 'static,
) -> (T, Duration, bool) {
    let (done, result) = mpsc::channel();
    let worker = {
        let cancel = Arc::clone(cancel);
        thread::spawn(move || {
            let session = session_of(transport, &cancel, source(Arc::new(PinTerminal)));
            let _ = done.send(run(&session));
        })
    };
    // The fake counts the unwrap before it waits for the touch.
    let start = Instant::now();
    while counted(counter) < 3 {
        assert!(start.elapsed() < Duration::from_secs(30), "no third unwrap");
        thread::sleep(Duration::from_millis(5));
    }
    thread::sleep(Duration::from_millis(300));
    let seen = probe.exists();
    let canceled = Instant::now();
    cancel.store(true, Ordering::SeqCst);
    let outcome = result
        .recv_timeout(Duration::from_secs(30))
        .expect("the run did not finish");
    let waited = canceled.elapsed();
    worker.join().expect("the run thread");
    (outcome, waited, seen)
}

/// The error of a cancel in the plugin unwrap of the payload: the client
/// reads the end of the stream of the stopped plugin.
const PAYLOAD_STOPPED: &str = "payload: age plugin protocol error: age-plugin-envtest";

/// The names of the entries of `dir`, sorted.
fn entries(dir: &Path) -> Vec<OsString> {
    let mut names: Vec<_> = fs::read_dir(dir)
        .expect("read the directory")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    names.sort();
    names
}

// A cancel while the plugin waits for the touch of the unwrap of the
// payload (LateTouch): the restore made its .partial before that unwrap.
// The transport stops the plugin, and the restore removes the .partial. It
// makes no -out, no plugin is alive, and the restore ends in much less
// than the 6 s of the touch.
#[test]
fn test_cancel_at_the_touch_of_the_payload_removes_the_partial() {
    let plugins = install_fake_plugin();
    let dir = ScratchDir::new("envelope-plugin-cancel");
    let root = dir.root();
    let (bundle, shards) = plugin_shard_set(&plugins, root, Mode::LateTouch);
    let counter = root.join("unwraps.log");
    let cancel = Arc::new(AtomicBool::new(false));
    let out = root.join("out.bin");
    let options = RestoreOptions {
        identity_paths: vec![bundle],
        in_dirs: vec![shards],
        out_path: out.clone(),
    };
    let (outcome, waited, seen) = cancel_at_the_late_touch(
        counting_transport(&plugins, &counter, &cancel),
        &cancel,
        &counter,
        &root.join("out.bin.partial"),
        move |session| session.restore(&options, &mut io::sink()),
    );
    assert!(seen, "no .partial at the touch of the payload");
    assert!(waited < Duration::from_secs(3), "{waited:?}");
    let error = outcome.expect_err("a cancel");
    assert_eq!(error.to_string(), PAYLOAD_STOPPED);
    assert_no_out_or_partial(&out);
    assert_no_plugin_left(&plugins);
}

// A cancel while the plugin waits for the touch of the unwrap of the
// payload of a verify: the verify gives no report, only the error. It
// makes no file, and no plugin is alive.
#[test]
fn test_cancel_at_the_touch_of_the_payload_of_a_verify_gives_no_report() {
    let plugins = install_fake_plugin();
    let dir = ScratchDir::new("envelope-plugin-cancel");
    let root = dir.root();
    let (bundle, shards) = plugin_shard_set(&plugins, root, Mode::LateTouch);
    let counter = root.join("unwraps.log");
    fs::write(&counter, b"").expect("create the count file");
    let before = entries(root);
    let cancel = Arc::new(AtomicBool::new(false));
    let options = VerifyOptions {
        identity_paths: vec![bundle],
        in_dirs: vec![shards],
    };
    let (outcome, waited, _) = cancel_at_the_late_touch(
        counting_transport(&plugins, &counter, &cancel),
        &cancel,
        &counter,
        &root.join("out.bin.partial"),
        move |session| session.verify(&options, &mut io::sink()).map(drop),
    );
    assert!(waited < Duration::from_secs(3), "{waited:?}");
    match outcome {
        Err(error) => assert_eq!(error.to_string(), PAYLOAD_STOPPED),
        Ok(()) => panic!("a report after a cancel"),
    }
    assert_eq!(entries(root), before);
    assert_no_plugin_left(&plugins);
}

// A Ctrl-C at the PIN prompt of the unwrap of the payload: the restore
// asks for the PIN of the pin, of manifest.age and of the payload. At the
// third prompt, the .partial exists. The restore then removes it and makes
// no -out, and no plugin is alive.
#[test]
fn test_cancel_at_the_prompt_of_the_payload_removes_the_partial() {
    let plugins = install_fake_plugin();
    let dir = ScratchDir::new("envelope-plugin-cancel");
    let root = dir.root();
    let (bundle, shards) = plugin_shard_set(&plugins, root, Mode::Pin);
    let cancel = Arc::new(AtomicBool::new(false));
    let out = root.join("out.bin");
    let tty = CancelReadTerminal::at(&cancel, 2, Some(root.join("out.bin.partial")));
    let options = RestoreOptions {
        identity_paths: vec![bundle],
        in_dirs: vec![shards],
        out_path: out.clone(),
    };
    let error = session(&plugins, &cancel, source(tty.clone()))
        .restore(&options, &mut io::sink())
        .expect_err("a cancel");
    assert_eq!(tty.reads(), 3);
    assert!(tty.probe_seen(), "no .partial at the prompt of the payload");
    assert_eq!(error.to_string(), PAYLOAD_STOPPED);
    assert_no_out_or_partial(&out);
    assert_no_plugin_left(&plugins);
}
