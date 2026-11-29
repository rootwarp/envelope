//! The PIN prompt of a plugin identity, against the fake age plugin.
//!
//! The fake asks for the PIN `424242` in the modes PIN and WrongPIN. Two
//! kinds of test:
//!
//! - In this process, with the process transport of the binary and a
//!   terminal that gives the replies. These are the ports of
//!   `TestClientUIPIN` of `internal/key/clientui_test.go` and of the
//!   WrongPIN mode of `test/fakeplugin`: a multi-line plugin error becomes
//!   one line.
//! - The binary on a pseudo-terminal (pty) of the test. The binary runs in
//!   a new session with the pty as its controlling terminal, so its
//!   `/dev/tty` is the pty. The test reads the prompts at the master end,
//!   waits until echo is off, and types the PIN or a Ctrl-C, or sends a
//!   signal to the binary only. These are the exit of the milestone, item
//!   18 of `docs/hardware-checklist.md` with the fake (a marker in the
//!   payload and the PIN of the fake are in no output, no log and no
//!   shard), and the ports of the SIGINT tests of
//!   `cmd/envelope/plugin_signal_test.go`.
//! - The commands of the hardware sections of `docs/usage.md`, each on a
//!   pty with the fake in place of the plugin of the document. The module
//!   `docs` reads the `sh` blocks, as for the README.
//!
//! Run these tests with `cargo test -p envelope --features fakeplugin`.

#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod common;
mod docs;
#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod fakeplugin;
#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod new_session;
mod pty;

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::ScratchDir;
use envelope::plugin_process::ProcessTransport;
use envelope_pipeline::plugin::Transport;
use envelope_pipeline::{
    BindMode, BindOptions, Cancel, RestoreOptions, Secret, Session, SplitOptions, Terminal,
    TerminalSource,
};
use fakeplugin::{FakePlugins, Mode, PIN, identity, install_fake_plugin, recipient};
use pty::{DEADLINE, echo_on, open_pty, stty_shows_echo, wait_echo};

/// The Rust binary.
const RUST: &str = env!("CARGO_BIN_EXE_envelope");

/// The prompt of the fake in the modes PIN and WrongPIN.
const PROMPT: &str = "enter PIN";

/// The marker of the payload of item 18.
const MARKER: &str = "envelope-checklist-18-marker";

/// The byte of Ctrl-C (VINTR) on a new pty.
const CTRL_C: u8 = 0x03;

/// The times of the second signal of [`Answer::TwoSignals`]. Each time is
/// shorter than the 50 ms poll of the cancel flag.
const SECOND_SIGNALS: [SecondSignal; 5] = [
    SecondSignal::AtOnce,
    SecondSignal::After(Duration::ZERO),
    SecondSignal::After(Duration::from_micros(100)),
    SecondSignal::After(Duration::from_micros(500)),
    SecondSignal::After(Duration::from_millis(5)),
];

/// The runs of the binary for each time of [`SECOND_SIGNALS`].
const SECOND_SIGNAL_ROUNDS: usize = 4;

#[test]
fn new_session_helper() {
    new_session::helper();
}

/// The PIN of the fake as text.
fn pin() -> &'static str {
    std::str::from_utf8(PIN).expect("an ASCII PIN")
}

/// The payload: the marker in 3000 bytes that do not repeat in a short
/// period.
fn payload() -> Vec<u8> {
    let mut state: u32 = 0x1234_5678;
    let mut bytes: Vec<u8> = (0..3000)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_le_bytes()[0]
        })
        .collect();
    bytes.splice(1000..1000, MARKER.bytes());
    bytes
}

/// Writes `line` and a line break to `<dir>/<name>`, and gives the path.
fn write_line(dir: &Path, name: &str, line: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, format!("{line}\n")).expect("write the file");
    path
}

/// A terminal that gives the PIN to each read and records each call. Go
/// `uiTerm`.
#[derive(Default)]
struct PinTerminal {
    /// Each prompt and the secret flag of its read.
    prompts: Mutex<Vec<(String, bool)>>,
    /// Each line of a notice.
    lines: Mutex<Vec<String>>,
    /// The text on the terminal: the prompts and the notices. A secret
    /// reply does not show.
    out: Mutex<String>,
}

impl PinTerminal {
    fn prompts(&self) -> Vec<(String, bool)> {
        self.prompts.lock().expect("the lock").clone()
    }

    fn captured(&self) -> String {
        self.out.lock().expect("the lock").clone()
    }
}

impl Terminal for PinTerminal {
    fn notify(&self, line: &str) {
        self.lines.lock().expect("the lock").push(line.to_owned());
        self.out
            .lock()
            .expect("the lock")
            .push_str(&format!("{line}\n"));
    }

    fn read_line(&self, prompt: &str, secret: bool) -> io::Result<Secret<String>> {
        self.prompts
            .lock()
            .expect("the lock")
            .push((prompt.to_owned(), secret));
        let mut out = self.out.lock().expect("the lock");
        out.push_str(prompt);
        if !secret {
            out.push_str(&format!("{}\n", pin()));
        }
        Ok(Secret::new(pin().to_owned()))
    }

    fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

/// A session with the process transport on the fake plugins and the
/// terminal `tty`.
fn session(plugins: &FakePlugins, tty: &Arc<PinTerminal>) -> Session {
    let tty = Arc::clone(tty);
    let transport: Arc<dyn Transport> = Arc::new(ProcessTransport::with_search_path(
        plugins.dir().as_os_str(),
    ));
    Session::new(Cancel::default())
        .with_transport(transport)
        .with_terminal(TerminalSource::new(move || {
            Some(Arc::clone(&tty) as Arc<dyn Terminal>)
        }))
}

/// Makes the bundle `bundle.txt` in `root` with the stub of `envtest` in
/// `mode` as its only identity, wrapped to the recipient of `envtest`.
fn bind_bundle(plugins: &FakePlugins, root: &Path, mode: Mode) -> PathBuf {
    let stub = write_line(root, "stub.txt", &identity("envtest", mode));
    let bundle = root.join("bundle.txt");
    let options = BindOptions {
        mode: BindMode::Create {
            identity_paths: vec![stub],
            recipients: vec![OsString::from(recipient("envtest", Mode::Ok))],
            out_path: bundle.clone(),
        },
    };
    session(plugins, &Arc::default())
        .bind(&options, &mut io::sink())
        .expect("bind create");
    bundle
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

/// Asserts that `text` holds no part of the PIN. Go `assertPINNotLeaked`.
#[track_caller]
fn assert_no_pin(text: &str, what: &str) {
    assert!(!text.contains(pin()), "the PIN is in {what}");
}

// Go TestClientUIPIN: the split asks for the PIN one time (the pin of the
// bundle), and the restore three times (the manifest, the pin and the
// payload). Each prompt is the prompt of the plugin, as a secret. The
// restore gives the payload. The PIN is in no text on the terminal, in no
// notice and in no status line.
#[test]
fn test_client_ui_pin() {
    assert!(PIN.len() >= 6, "a PIN of less than 6 bytes");
    let plugins = install_fake_plugin();
    let dir = ScratchDir::new("envelope-plugin-pin");
    let root = dir.root();
    let bundle = bind_bundle(&plugins, root, Mode::Pin);
    fs::write(root.join("in.bin"), payload()).expect("write the input");
    let tty = Arc::new(PinTerminal::default());
    let mut status = Vec::new();
    let shards = root.join("shards");
    session(&plugins, &tty)
        .split(
            &split_options(&bundle, &root.join("in.bin"), &shards),
            &mut status,
        )
        .expect("split");
    assert_eq!(tty.prompts(), [(PROMPT.to_owned(), true)]);
    let options = RestoreOptions {
        identity_paths: vec![bundle],
        in_dirs: vec![shards],
        out_path: root.join("out.bin"),
    };
    session(&plugins, &tty)
        .restore(&options, &mut status)
        .expect("restore");
    assert_eq!(fs::read(root.join("out.bin")).expect("read"), payload());
    assert_eq!(tty.prompts(), vec![(PROMPT.to_owned(), true); 4]);
    assert_no_pin(&tty.captured(), "the terminal");
    assert_no_pin(&tty.lines.lock().expect("the lock").join("\n"), "a notice");
    assert_no_pin(&String::from_utf8_lossy(&status), "the status");
}

// The WrongPIN mode of the fake: the plugin reads the PIN and fails with a
// text of two lines. The error of the split has one line, the first line
// of the plugin text, and no PIN.
#[test]
fn test_wrong_pin_error_is_one_line() {
    let plugins = install_fake_plugin();
    let dir = ScratchDir::new("envelope-plugin-pin");
    let root = dir.root();
    let bundle = bind_bundle(&plugins, root, Mode::WrongPin);
    fs::write(root.join("in.bin"), payload()).expect("write the input");
    let tty = Arc::new(PinTerminal::default());
    let error = session(&plugins, &tty)
        .split(
            &split_options(&bundle, &root.join("in.bin"), &root.join("shards")),
            &mut io::sink(),
        )
        .expect_err("a wrong PIN");
    let text = error.to_string();
    assert_eq!(
        text,
        format!(
            "identity bundle pin: age plugin failed: age-plugin-envtest ({}): envtest plugin: \
             incorrect PIN for this identity",
            bundle.display()
        )
    );
    assert_eq!(tty.prompts(), [(PROMPT.to_owned(), true)]);
    assert_no_pin(&text, "the error");
    assert_no_pin(&tty.captured(), "the terminal");
}

/// What the user does at each PIN prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// Types the PIN and Enter.
    Pin,
    /// Types Ctrl-C at the first prompt.
    CtrlC,
    /// Sends SIGTERM to the binary at the first prompt.
    Sigterm,
    /// Sends SIGINT to the binary only, not to the process group, at the
    /// first prompt.
    Sigint,
    /// Sends SIGTERM to the binary at the first prompt, and then SIGINT.
    /// SIGINT is a different signal, so it does not merge with a SIGTERM
    /// that the binary did not get yet.
    TwoSignals(SecondSignal),
    /// Types the PIN at each prompt before the prompt of this index, from
    /// 0. At that prompt, sends this signal to the binary only.
    SignalAt(usize, rustix::process::Signal),
}

/// When the SIGINT of [`Answer::TwoSignals`] comes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecondSignal {
    /// This time after the SIGTERM.
    After(Duration),
    /// With the SIGTERM: the test stops the binary with SIGSTOP, sends the
    /// two signals and continues the binary. Thus the binary runs the
    /// handlers of the two signals one after the other, before the watcher
    /// can restore the terminal modes.
    AtOnce,
}

/// Sends `signal` to the process `pid`.
fn send(pid: rustix::process::Pid, signal: rustix::process::Signal) {
    rustix::process::kill_process(pid, signal).expect("send a signal");
}

/// The result of a run of a binary on a pty.
struct TerminalRun {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    /// Each byte that the terminal showed.
    transcript: String,
    /// The number of PIN prompts.
    prompts: usize,
    /// The output of `stty -a` after the run.
    stty: String,
    /// Set if `<dir>/out.bin.partial` existed when the test sent the
    /// signal of [`Answer::SignalAt`].
    partial_at_signal: bool,
}

/// Runs `binary` with `args` in `dir` on a new pty, with the fake plugins
/// on `PATH` and stdin from `/dev/null`. At each PIN prompt, the test
/// waits until echo is off, then does `answer`.
fn on_terminal(
    plugins: &FakePlugins,
    binary: &Path,
    dir: &Path,
    args: &[&str],
    answer: Answer,
) -> TerminalRun {
    let pty = open_pty();
    let probe = pty.probe();
    assert!(echo_on(&probe), "the pty starts with echo off");
    let mut running = new_session::start_on_terminal(binary, args, dir, &plugins.env(), pty.path());
    let mut answered = 0;
    let mut partial_at_signal = false;
    let start = Instant::now();
    loop {
        let prompts = pty.transcript().matches(PROMPT).count();
        if prompts > answered {
            let last = match answer {
                Answer::Pin => usize::MAX,
                Answer::SignalAt(at, _) => at,
                _ => 0,
            };
            assert!(
                answered <= last,
                "a prompt after the Ctrl-C: {}",
                pty.transcript()
            );
            // The binary turns echo off after the prompt.
            wait_echo(&probe, false);
            match answer {
                Answer::Pin => pty.type_text(format!("{}\n", pin()).as_bytes()),
                Answer::SignalAt(at, _) if answered < at => {
                    pty.type_text(format!("{}\n", pin()).as_bytes());
                }
                Answer::SignalAt(_, signal) => {
                    partial_at_signal = dir.join("out.bin.partial").exists();
                    let pid = i32::try_from(running.program_pid()).expect("a PID fits in i32");
                    send(
                        rustix::process::Pid::from_raw(pid).expect("a positive PID"),
                        signal,
                    );
                }
                Answer::CtrlC => pty.type_text(&[CTRL_C]),
                Answer::Sigterm | Answer::Sigint | Answer::TwoSignals(_) => {
                    use rustix::process::Signal;
                    let pid = i32::try_from(running.program_pid()).expect("a PID fits in i32");
                    let pid = rustix::process::Pid::from_raw(pid).expect("a positive PID");
                    match answer {
                        Answer::TwoSignals(SecondSignal::AtOnce) => {
                            send(pid, Signal::STOP);
                            send(pid, Signal::TERM);
                            send(pid, Signal::INT);
                            send(pid, Signal::CONT);
                        }
                        Answer::TwoSignals(SecondSignal::After(after)) => {
                            send(pid, Signal::TERM);
                            if !after.is_zero() {
                                std::thread::sleep(after);
                            }
                            // The binary can stop before the second signal.
                            let _ = rustix::process::kill_process(pid, Signal::INT);
                        }
                        Answer::Sigint => send(pid, Signal::INT),
                        _ => send(pid, Signal::TERM),
                    }
                }
            }
            answered += 1;
            continue;
        }
        if running.exited() {
            break;
        }
        assert!(
            start.elapsed() < DEADLINE,
            "no exit after {DEADLINE:?}: {}",
            pty.transcript()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let (code, out, stty) = running.finish_with_modes(DEADLINE);
    let transcript = pty.transcript();
    TerminalRun {
        code,
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        prompts: transcript.matches(PROMPT).count(),
        transcript,
        stty: stty.expect("the modes after the run"),
        partial_at_signal,
    }
}

/// Runs `binary` with `args` in `dir`, with the fake plugins on `PATH` and
/// stdin from `/dev/null`.
#[expect(
    clippy::disallowed_types,
    reason = "a test runs the binaries with the fake plugin"
)]
fn run(plugins: &FakePlugins, binary: &Path, dir: &Path, args: &[&str]) -> Output {
    let mut command = std::process::Command::new(binary);
    plugins
        .apply(&mut command)
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .expect("run the binary")
}

/// The Go binary of this tree. The first call builds it from the Go module
/// in `legacy/` into the temporary directory of the target.
#[expect(clippy::disallowed_types, reason = "a test builds the Go binary")]
fn go_binary() -> &'static Path {
    static GO: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    GO.get_or_init(|| {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("envelope-go-plugin-pin");
        let out = std::process::Command::new("go")
            .args([OsStr::new("build"), OsStr::new("-o"), path.as_os_str()])
            .arg("./cmd/envelope")
            .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../legacy"))
            .stdin(Stdio::null())
            .output()
            .expect("run go build");
        assert!(
            out.status.success(),
            "go build: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        path
    })
}

/// Asserts that no process of the PID log of the fake is alive.
#[track_caller]
fn assert_no_plugin_left(plugins: &FakePlugins) {
    for pid in plugins.pids() {
        let pid = i32::try_from(pid).expect("a PID fits in i32");
        let pid = rustix::process::Pid::from_raw(pid).expect("a positive PID");
        assert_eq!(
            rustix::process::test_kill_process(pid),
            Err(rustix::io::Errno::SRCH),
            "the plugin {pid:?} is alive"
        );
    }
}

/// The files under `dir`, at each depth.
fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).expect("read a directory") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            files.extend(files_under(&path));
        } else {
            files.push(path);
        }
    }
    files
}

/// Asserts that no text of `texts` and no file of `files` holds `needle`.
#[track_caller]
fn assert_nowhere(needle: &str, texts: &[(&str, &str)], files: &[PathBuf]) {
    for (what, text) in texts {
        assert!(!text.contains(needle), "{needle:?} is in {what}");
    }
    for file in files {
        let bytes = fs::read(file).expect("read a file");
        assert!(
            !bytes.windows(needle.len()).any(|w| w == needle.as_bytes()),
            "{needle:?} is in {}",
            file.display()
        );
    }
}

/// A shard set of [`payload`] that the Rust binary split on a pty with a
/// bundle of the stub of `envtest` in PIN mode: the scratch directory, and
/// the split run.
fn pin_shard_set(plugins: &FakePlugins) -> (ScratchDir, TerminalRun) {
    let dir = ScratchDir::new("envelope-plugin-pin");
    let root = dir.root();
    write_line(root, "stub.txt", &identity("envtest", Mode::Pin));
    let plugin = recipient("envtest", Mode::Ok);
    let bind = [
        "bind",
        "-identity",
        "stub.txt",
        "-recipient",
        &plugin,
        "-out",
        "bundle.txt",
    ];
    let out = run(plugins, Path::new(RUST), root, &bind);
    assert_eq!(
        out.status.code(),
        Some(0),
        "bind: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    fs::write(root.join("in.bin"), payload()).expect("write the input");
    let split = [
        "split",
        "-identity",
        "bundle.txt",
        "-in",
        "in.bin",
        "-out",
        "shards",
    ];
    let run = on_terminal(plugins, Path::new(RUST), root, &split, Answer::Pin);
    assert_eq!(run.code, Some(0), "split: {}", run.stderr);
    (dir, run)
}

// The exit of the milestone and item 18 of the hardware checklist, with
// the fake: the split asks for the PIN one time, and the restore three
// times. The user types the PIN with echo off. After each run, `stty -a`
// shows echo on. The restore gives the payload. The marker of the payload
// and the PIN are in no stream, not on the terminal, in no log of the fake
// and in no shard. The PIN is also not in the restored file. No plugin is
// alive after the runs.
#[test]
fn test_pin_prompt_hides_the_pin_and_restores() {
    let plugins = install_fake_plugin();
    let (dir, split) = pin_shard_set(&plugins);
    let root = dir.root();
    let restore = [
        "restore",
        "-identity",
        "bundle.txt",
        "-in",
        "shards",
        "-out",
        "out.bin",
    ];
    let run = on_terminal(&plugins, Path::new(RUST), root, &restore, Answer::Pin);
    assert_eq!(run.code, Some(0), "restore: {}", run.stderr);
    assert_eq!(fs::read(root.join("out.bin")).expect("read"), payload());
    assert_eq!((split.prompts, run.prompts), (1, 3), "{}", run.transcript);
    for each in [&split, &run] {
        assert!(stty_shows_echo(&each.stty), "{}", each.stty);
        assert_eq!(each.stdout, "");
        // The prompt and the line break after the secret, for each prompt.
        assert_eq!(
            each.transcript,
            format!("{PROMPT}\r\n").repeat(each.prompts),
            "the terminal"
        );
    }
    let mut files = files_under(&root.join("shards"));
    files.push(root.join("bundle.txt"));
    files.extend(
        files_under(plugins.dir())
            .into_iter()
            .filter(|path| path.extension().is_some_and(|extension| extension == "log")),
    );
    let texts = [
        ("the stderr of the split", split.stderr.as_str()),
        ("the terminal of the split", split.transcript.as_str()),
        ("the stdout of the restore", run.stdout.as_str()),
        ("the stderr of the restore", run.stderr.as_str()),
        ("the terminal of the restore", run.transcript.as_str()),
    ];
    assert_nowhere(MARKER, &texts, &files);
    files.push(root.join("out.bin"));
    assert_nowhere(pin(), &texts, &files);
    assert!(
        !plugins.protocol_log().is_empty(),
        "the fake wrote no protocol log"
    );
    assert_no_plugin_left(&plugins);
}

// A wrong PIN on a terminal: each binary asks one time, the plugin fails
// with a text of two lines, and the error has only its first line. The
// exit code, the streams and the text on the terminal of the two binaries
// are the same. The PIN is in none of them.
#[test]
fn test_wrong_pin_on_a_terminal_is_the_go_text() {
    let plugins = install_fake_plugin();
    let (dir, _) = pin_shard_set(&plugins);
    let root = dir.root();
    write_line(root, "wrong.txt", &identity("envtest", Mode::WrongPin));
    let replace = [
        "bind",
        "-bundle",
        "bundle.txt",
        "-replace-identity",
        "wrong.txt",
    ];
    let out = run(&plugins, Path::new(RUST), root, &replace);
    assert_eq!(out.status.code(), Some(0), "bind -replace-identity");
    let restore = [
        "restore",
        "-identity",
        "bundle.txt",
        "-in",
        "shards",
        "-out",
        "out.bin",
    ];
    let mut runs = Vec::new();
    for binary in [Path::new(RUST), go_binary()] {
        let run = on_terminal(&plugins, binary, root, &restore, Answer::Pin);
        assert_eq!(run.code, Some(1), "{binary:?}: {}", run.stderr);
        assert_eq!(run.prompts, 1, "{binary:?}: {}", run.transcript);
        assert!(stty_shows_echo(&run.stty), "{binary:?}: {}", run.stty);
        assert!(!root.join("out.bin").exists(), "{binary:?}");
        assert!(!root.join("out.bin.partial").exists(), "{binary:?}");
        for text in [&run.stdout, &run.stderr, &run.transcript] {
            assert_no_pin(text, "a stream or the terminal");
        }
        runs.push(run);
    }
    let (rust, go) = (&runs[0], &runs[1]);
    let line = "age plugin failed: age-plugin-envtest (bundle.txt): envtest plugin: incorrect \
                PIN for this identity: shards/manifest.age\n";
    assert!(rust.stderr.ends_with(line), "{}", rust.stderr);
    assert!(!rust.stderr.contains("tries remaining"), "{}", rust.stderr);
    assert_eq!(rust.stderr, go.stderr);
    assert_eq!(rust.stdout, go.stdout);
    assert_eq!(rust.transcript, go.transcript);
    assert_no_plugin_left(&plugins);
}

// The exit of the milestone: a Ctrl-C at the PIN prompt. The terminal
// sends SIGINT to the binary and to the plugin, which are in the process
// group of the terminal. Each binary restores the terminal modes, so
// `stty -a` shows echo on, and writes no line break after the prompt. The
// run fails with exit code 1, and it makes no output file and no
// `.partial`. No plugin is alive after the run. The stderr of the two
// binaries is the same: the client sends nothing to the stopped plugin, and
// the end of its stream is the protocol error of Go.
#[test]
fn test_ctrl_c_at_the_pin_prompt_restores_echo() {
    let plugins = install_fake_plugin();
    let (dir, _) = pin_shard_set(&plugins);
    let root = dir.root();
    let restore = [
        "restore",
        "-identity",
        "bundle.txt",
        "-in",
        "shards",
        "-out",
        "out.bin",
    ];
    let mut stderrs = Vec::new();
    for binary in [Path::new(RUST), go_binary()] {
        let run = on_terminal(&plugins, binary, root, &restore, Answer::CtrlC);
        stderrs.push(run.stderr.clone());
        assert_eq!(run.transcript, PROMPT, "{binary:?}");
        assert!(stty_shows_echo(&run.stty), "{binary:?}: {}", run.stty);
        assert_eq!(run.code, Some(1), "{binary:?}: {}", run.stderr);
        assert_eq!(run.stdout, "", "{binary:?}");
        let left: Vec<String> = fs::read_dir(root)
            .expect("read the directory")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|name| name.starts_with("out.bin"))
            .collect();
        assert!(left.is_empty(), "{binary:?}: {left:?}");
        assert_no_pin(&run.stderr, "the stderr");
        assert_no_plugin_left(&plugins);
    }
    let (rust, go) = (&stderrs[0], &stderrs[1]);
    assert!(rust.ends_with(STOPPED_LINE), "{rust}");
    assert_eq!(rust, go);
}

/// The last stderr line of a restore whose plugin stopped at the prompt of
/// the unwrap of `manifest.age`.
const STOPPED_LINE: &str = "age plugin protocol error: age-plugin-envtest: shards/manifest.age\n";

// FR-RY-04: SIGTERM or SIGINT to the binary only, at the PIN prompt. The
// plugin gets no signal from the terminal. The binary restores the terminal
// modes, sends nothing more to the plugin and stops it. The run stops with
// exit code 1 and the protocol error of the stopped plugin, with no output
// file. No plugin is alive after the run. The Go binary answers `fail`, and
// the plugin then gives its own error (known-differences.md).
#[test]
fn test_signal_to_the_binary_at_the_pin_prompt_restores_echo() {
    let plugins = install_fake_plugin();
    let (dir, _) = pin_shard_set(&plugins);
    let root = dir.root();
    let restore = [
        "restore",
        "-identity",
        "bundle.txt",
        "-in",
        "shards",
        "-out",
        "out.bin",
    ];
    for answer in [Answer::Sigterm, Answer::Sigint] {
        let run = on_terminal(&plugins, Path::new(RUST), root, &restore, answer);
        assert_eq!(run.transcript, PROMPT, "{answer:?}");
        assert!(stty_shows_echo(&run.stty), "{answer:?}: {}", run.stty);
        assert_eq!(run.code, Some(1), "{answer:?}: {}", run.stderr);
        assert!(
            run.stderr.ends_with(STOPPED_LINE),
            "{answer:?}: {}",
            run.stderr
        );
        assert_eq!(run.stdout, "", "{answer:?}");
        assert!(!root.join("out.bin").exists(), "{answer:?}");
        assert!(!root.join("out.bin.partial").exists(), "{answer:?}");
        assert_no_pin(&run.stderr, "the stderr");
        assert_no_plugin_left(&plugins);
    }
}

// Go TestSIGINTPluginPromptSplit: SIGINT to the binary only, at the PIN
// prompt of the pin unwrap of a split. The split stops with exit code 1,
// echo is on, `-out` has no shard and no manifest, and no plugin is alive.
#[test]
fn test_sigint_at_the_pin_prompt_of_a_split_leaves_no_shard() {
    let plugins = install_fake_plugin();
    let (dir, _) = pin_shard_set(&plugins);
    let root = dir.root();
    let split = [
        "split",
        "-identity",
        "bundle.txt",
        "-in",
        "in.bin",
        "-out",
        "again",
    ];
    let run = on_terminal(&plugins, Path::new(RUST), root, &split, Answer::Sigint);
    assert_eq!(run.transcript, PROMPT);
    assert!(stty_shows_echo(&run.stty), "{}", run.stty);
    assert_eq!(run.code, Some(1), "{}", run.stderr);
    assert_eq!(run.stdout, "");
    let left: Vec<PathBuf> = match fs::read_dir(root.join("again")) {
        Ok(entries) => entries
            .map(|entry| entry.expect("an entry").path())
            .collect(),
        Err(_) => Vec::new(),
    };
    assert!(left.is_empty(), "{left:?}");
    assert_no_pin(&run.stderr, "the stderr");
    assert_no_plugin_left(&plugins);
}

// FR-RY-04: a second signal at the PIN prompt, at the same time as the
// first, or 0 s, 100 us, 500 us or 5 ms after it, as a script that sends
// two signals does. The prompt holds the arming of the default action until
// the restore of the terminal modes, so no second signal can stop the
// binary while echo is off. After each run, `stty -a` shows echo on. The
// second signal stops the binary after the restore, or the binary stops
// with exit code 1. The test does 4 runs for each time.
#[test]
fn test_second_signal_at_the_pin_prompt_finds_echo_on() {
    let plugins = install_fake_plugin();
    let (dir, _) = pin_shard_set(&plugins);
    let root = dir.root();
    let restore = [
        "restore",
        "-identity",
        "bundle.txt",
        "-in",
        "shards",
        "-out",
        "out.bin",
    ];
    let rounds = SECOND_SIGNALS
        .iter()
        .flat_map(|second| std::iter::repeat_n(*second, SECOND_SIGNAL_ROUNDS));
    for (round, second) in rounds.enumerate() {
        let round = format!("{} ({second:?})", round + 1);
        let run = on_terminal(
            &plugins,
            Path::new(RUST),
            root,
            &restore,
            Answer::TwoSignals(second),
        );
        assert!(
            stty_shows_echo(&run.stty),
            "run {round}: echo is off after the second signal: {}",
            run.stty
        );
        assert!(
            matches!(run.code, None | Some(1)),
            "run {round}: {:?} {}",
            run.code,
            run.stderr
        );
        assert_eq!(run.transcript, PROMPT, "run {round}");
        assert_no_pin(&run.stderr, "the stderr");
    }
    wait_no_plugin_left(&plugins);
}

/// Waits until no process of the PID log of the fake is alive. A plugin
/// stops at the end of its input, after the signal stopped the binary.
#[track_caller]
fn wait_no_plugin_left(plugins: &FakePlugins) {
    let start = Instant::now();
    for pid in plugins.pids() {
        let pid = i32::try_from(pid).expect("a PID fits in i32");
        let pid = rustix::process::Pid::from_raw(pid).expect("a positive PID");
        while rustix::process::test_kill_process(pid) != Err(rustix::io::Errno::SRCH) {
            assert!(start.elapsed() < DEADLINE, "the plugin {pid:?} is alive");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// The last stderr line of a run whose plugin stopped at the prompt of the
/// unwrap of the payload.
const PAYLOAD_STOPPED_LINE: &str = "payload: age plugin protocol error: age-plugin-envtest\n";

/// The index of the PIN prompt of the unwrap of the payload of a restore
/// or a verify: after the prompts of the pin and of `manifest.age`.
const PAYLOAD_PROMPT: usize = 2;

// FR-RY-04 at the PIN prompt of the unwrap of the payload: SIGTERM or
// SIGINT to the binary only. The restore made its `.partial` before that
// prompt. The binary restores the terminal modes and stops the plugin. The
// run stops with exit code 1 and the protocol error of the stopped plugin.
// The restore removes its `.partial` and makes no `-out`, and no plugin is
// alive.
#[test]
fn test_signal_at_the_pin_prompt_of_the_payload_removes_the_partial() {
    use rustix::process::Signal;
    let plugins = install_fake_plugin();
    let (dir, _) = pin_shard_set(&plugins);
    let root = dir.root();
    let restore = [
        "restore",
        "-identity",
        "bundle.txt",
        "-in",
        "shards",
        "-out",
        "out.bin",
    ];
    for signal in [Signal::TERM, Signal::INT] {
        let answer = Answer::SignalAt(PAYLOAD_PROMPT, signal);
        let run = on_terminal(&plugins, Path::new(RUST), root, &restore, answer);
        assert_eq!(run.prompts, PAYLOAD_PROMPT + 1, "{signal:?}");
        assert!(
            run.partial_at_signal,
            "{signal:?}: no .partial at the signal"
        );
        assert!(stty_shows_echo(&run.stty), "{signal:?}: {}", run.stty);
        assert_eq!(run.code, Some(1), "{signal:?}: {}", run.stderr);
        assert!(
            run.stderr.ends_with(PAYLOAD_STOPPED_LINE),
            "{signal:?}: {}",
            run.stderr
        );
        assert_eq!(run.stdout, "", "{signal:?}");
        assert!(!root.join("out.bin").exists(), "{signal:?}");
        assert!(!root.join("out.bin.partial").exists(), "{signal:?}");
        assert_no_pin(&run.stderr, "the stderr");
        assert_no_plugin_left(&plugins);
    }
}

// SIGINT to the binary only at the PIN prompt of the unwrap of the payload
// of a verify: exit code 1, the protocol error of the stopped plugin and no
// report. Echo is on, and no plugin is alive.
#[test]
fn test_signal_at_the_pin_prompt_of_the_payload_of_a_verify_gives_no_report() {
    let plugins = install_fake_plugin();
    let (dir, _) = pin_shard_set(&plugins);
    let root = dir.root();
    let verify = ["verify", "-identity", "bundle.txt", "-in", "shards"];
    let answer = Answer::SignalAt(PAYLOAD_PROMPT, rustix::process::Signal::INT);
    let run = on_terminal(&plugins, Path::new(RUST), root, &verify, answer);
    assert_eq!(run.prompts, PAYLOAD_PROMPT + 1);
    assert!(stty_shows_echo(&run.stty), "{}", run.stty);
    assert_eq!(run.code, Some(1), "{}", run.stderr);
    assert!(run.stderr.ends_with(PAYLOAD_STOPPED_LINE), "{}", run.stderr);
    assert_eq!(run.stdout, "");
    assert_no_pin(&run.stderr, "the stderr");
    assert_no_plugin_left(&plugins);
}

/// The start of the name of each plugin binary.
const PLUGIN_PREFIX: &str = "age-plugin-";

/// The plugin of the commands of `docs/usage.md` in this test.
const DOC_FAKE: &str = "envtest";

/// A shell for the `sh` lines of the hardware sections of `docs/usage.md`.
/// It knows the few forms of line that the sections use, and a line of
/// another form fails the test. Each `envelope` command runs with the Rust
/// binary on a new pty, and the test types the PIN of the fake at each
/// prompt. The fake `envtest` takes the place of the plugin of the
/// document:
///
/// - The recipient `age1<plugin>1…` of the document is the fake recipient
///   in the mode OK, and the recipient `age1…` is the recipient of a new
///   native identity.
/// - A command of the plugin of the document that writes a stub writes a
///   stub of the fake in the mode PIN. Each other command of the plugin
///   lists or prints a version, and does nothing here.
struct DocShell<'a> {
    plugins: &'a FakePlugins,
    root: &'a Path,
    /// The name of the plugin of the document.
    plugin: &'a str,
    /// The values of `NAME=…` lines.
    vars: HashMap<String, String>,
    /// The directory of `mkdir -p <dir> && cd <dir>`, which is `root` here.
    demo: Option<String>,
    /// Each `envelope` command and the number of its PIN prompts.
    runs: Vec<(String, usize)>,
    /// The number of new native identities for `age1…`.
    spares: usize,
}

impl<'a> DocShell<'a> {
    fn new(plugins: &'a FakePlugins, root: &'a Path, plugin: &'a str) -> DocShell<'a> {
        DocShell {
            plugins,
            root,
            plugin,
            vars: HashMap::new(),
            demo: None,
            runs: Vec::new(),
            spares: 0,
        }
    }

    /// The path of a word of the document in the scratch directory.
    fn path(&self, word: &str) -> PathBuf {
        match &self.demo {
            Some(demo) if word.starts_with(demo.as_str()) => {
                self.root.join(word[demo.len()..].trim_start_matches('/'))
            }
            _ => self.root.join(word),
        }
    }

    /// The value of a word of the document: a variable, a placeholder that
    /// ends with `…`, or the word.
    fn word(&mut self, word: &str) -> String {
        let word = word
            .strip_prefix('"')
            .and_then(|w| w.strip_suffix('"'))
            .unwrap_or(word);
        if let Some(name) = word.strip_prefix('$') {
            return self
                .vars
                .get(name)
                .unwrap_or_else(|| panic!("the document uses ${name} before it sets it"))
                .clone();
        }
        if word == format!("age1{}1…", self.plugin) {
            return recipient(DOC_FAKE, Mode::Ok);
        }
        if word == "age1…" {
            self.spares += 1;
            let spare = format!(".spare-{}.txt", self.spares);
            let out = run(
                self.plugins,
                Path::new(RUST),
                self.root,
                &["keygen", "-out", &spare],
            );
            assert_eq!(out.status.code(), Some(0), "keygen of {spare}");
            let out = run(
                self.plugins,
                Path::new(RUST),
                self.root,
                &["recipient", "-identity", &spare],
            );
            assert_eq!(out.status.code(), Some(0), "recipient of {spare}");
            return String::from_utf8(out.stdout)
                .expect("UTF-8")
                .trim()
                .to_owned();
        }
        assert!(
            !word.ends_with('…'),
            "a placeholder that the test does not know: {word}"
        );
        word.to_owned()
    }

    /// Runs `envelope` with the words `args` on a new pty, and gives its
    /// stdout. The run must succeed.
    fn envelope(&mut self, args: &[&str]) -> String {
        let args: Vec<String> = args.iter().map(|arg| self.word(arg)).collect();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let run = on_terminal(self.plugins, Path::new(RUST), self.root, &args, Answer::Pin);
        // Before a message that holds the stderr.
        assert_no_pin(&run.stderr, "the stderr");
        assert_no_pin(&run.transcript, "the terminal");
        assert_eq!(
            run.code,
            Some(0),
            "envelope {}: {}",
            args.join(" "),
            run.stderr
        );
        self.runs
            .push((format!("envelope {}", args[0]), run.prompts));
        run.stdout
    }

    /// Runs one line of a `sh` block.
    fn line(&mut self, line: &str) {
        let line = line.split_once(" #").map_or(line, |(code, _)| code).trim();
        if let Some((name, value)) = line.split_once('=')
            && !name.is_empty()
            && name.chars().all(|c| c.is_ascii_uppercase() || c == '_')
        {
            let value = match value.strip_prefix("$(").and_then(|v| v.strip_suffix(')')) {
                Some(command) => {
                    let words: Vec<&str> = command.split_whitespace().collect();
                    let ["envelope", args @ ..] = words.as_slice() else {
                        panic!("a command substitution that the test does not know: {line}");
                    };
                    self.envelope(args).trim().to_owned()
                }
                None => self.word(value),
            };
            self.vars.insert(name.to_owned(), value);
            return;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.as_slice() {
            ["mkdir", "-p", dir, "&&", "cd", again] if dir == again => {
                self.demo = Some((*dir).to_owned());
            }
            ["dd", "if=/dev/urandom", of, bs, count] => {
                let number = |word: &str, key: &str| -> usize {
                    word.strip_prefix(key)
                        .and_then(|n| n.parse().ok())
                        .unwrap_or_else(|| panic!("dd: {word}"))
                };
                let len = number(bs, "bs=") * number(count, "count=");
                let of = of.strip_prefix("of=").expect("dd: of=");
                let bytes: Vec<u8> = payload().into_iter().cycle().take(len).collect();
                fs::write(self.path(of), bytes).expect("write the input");
            }
            ["rm", files @ ..] => {
                for file in files {
                    fs::remove_file(self.path(file)).expect("rm");
                }
            }
            ["cp", from, to] => {
                fs::copy(self.path(from), self.path(to)).expect("cp");
            }
            ["cmp", a, b, "&&", "echo", "identical"] => {
                let a = fs::read(self.path(a)).expect("cmp: read");
                let b = fs::read(self.path(b)).expect("cmp: read");
                assert!(a == b, "cmp: {line}");
            }
            ["envelope", args @ ..] => {
                self.envelope(args);
            }
            [program, args @ ..] if program.strip_prefix(PLUGIN_PREFIX) == Some(self.plugin) => {
                let command = PluginCommand::parse(line, args);
                let options: Vec<&str> = command.options.iter().map(|(flag, _)| *flag).collect();
                let known = |allowed: &[&str]| options.iter().all(|flag| allowed.contains(flag));
                match (command.command, command.out) {
                    ("--version" | "--list" | "--list-all", None) if options.is_empty() => {}
                    ("--generate", Some(file)) if known(GENERATE_OPTIONS) => {
                        write_line(self.root, file, &identity(DOC_FAKE, Mode::Pin));
                    }
                    ("--identity", Some(file)) if known(IDENTITY_OPTIONS) => {
                        write_line(self.root, file, &second_stub());
                    }
                    _ => panic!("a plugin command that the test does not know: {line}"),
                }
            }
            _ => panic!("docs/usage.md has a command that the test does not know: {line}"),
        }
    }
}

/// The flags of the plugin of the document, version 0.5, that select the
/// command. Each command of the plugin has exactly one of them.
const PLUGIN_COMMANDS: &[&str] = &[
    "--generate",
    "--identity",
    "--list",
    "--list-all",
    "--version",
];

/// The options that `--generate` of the plugin of the document accepts.
const GENERATE_OPTIONS: &[&str] = &[
    "--name",
    "--pin-policy",
    "--serial",
    "--slot",
    "--touch-policy",
];

/// The options that `--identity` of the plugin of the document accepts.
const IDENTITY_OPTIONS: &[&str] = &["--serial", "--slot"];

/// Gives true if `value` is a valid value of the option `flag` of the
/// plugin of the document, version 0.5. Gives `None` for a flag that is not
/// an option of the plugin.
fn plugin_option_value_ok(flag: &str, value: &str) -> Option<bool> {
    let digits = !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
    match flag {
        "--pin-policy" => Some(matches!(value, "always" | "once" | "never")),
        "--touch-policy" => Some(matches!(value, "always" | "cached" | "never")),
        "--slot" => Some(digits && value.parse::<u8>().is_ok_and(|n| (1..=20).contains(&n))),
        // The plugin reads the serial as a `u32`.
        "--serial" => Some(digits && value.parse::<u32>().is_ok()),
        "--name" => Some(!value.is_empty() && !value.starts_with('-')),
        _ => None,
    }
}

/// A command of the plugin of the document, as version 0.5 of the plugin
/// reads its arguments.
struct PluginCommand<'w> {
    /// The flag of `PLUGIN_COMMANDS`.
    command: &'w str,
    /// Each option and its value, in the order of the line.
    options: Vec<(&'w str, &'w str)>,
    /// The file of `> file`, if the line has one.
    out: Option<&'w str>,
}

impl<'w> PluginCommand<'w> {
    /// Parses the arguments `args` of the plugin on the line `line`. An
    /// unknown flag, an option with no value or with a value that the
    /// plugin refuses, a repeated option, no command or two commands fail
    /// the test.
    fn parse(line: &str, args: &[&'w str]) -> PluginCommand<'w> {
        let (args, out) = match args {
            [rest @ .., ">", file] => (rest, Some(*file)),
            _ => (args, None),
        };
        let mut command = None;
        let mut options: Vec<(&'w str, &'w str)> = Vec::new();
        let mut words = args.iter();
        while let Some(&flag) = words.next() {
            if PLUGIN_COMMANDS.contains(&flag) {
                assert!(command.is_none(), "two plugin commands: {line}");
                command = Some(flag);
                continue;
            }
            let value = words
                .next()
                .copied()
                .unwrap_or_else(|| panic!("the plugin option {flag} has no value: {line}"));
            match plugin_option_value_ok(flag, value) {
                Some(true) => {}
                Some(false) => panic!("the plugin refuses {flag} {value}: {line}"),
                None => panic!("a flag that the plugin does not have: {flag}: {line}"),
            }
            assert!(
                options.iter().all(|(seen, _)| *seen != flag),
                "the plugin option {flag} is repeated: {line}"
            );
            options.push((flag, value));
        }
        let command = command.unwrap_or_else(|| panic!("no plugin command: {line}"));
        PluginCommand {
            command,
            options,
            out,
        }
    }
}

/// A second stub of the fake in the mode PIN, as the stub of a replacement
/// key: other data after the mode byte.
fn second_stub() -> String {
    envelope_age::plugin::encode_identity(DOC_FAKE, &[Mode::Pin as u8, 2])
        .expect("a valid plugin name")
        .expose()
        .to_string()
}

/// A scratch directory for one `sh` block of the hardware sections, with
/// the files of a user of the document: `stub.txt`, `new-stub.txt`,
/// `paper.txt`, `secret.bin` and `bundle.txt`, and also a shard set in
/// `shards/` if the block uses it and does not write it. The bundle records
/// the plugin recipient and the paper recipient. With `with_bundle` false
/// the directory has no `bundle.txt`, and the block must start with the
/// create of `bundle.txt`. The caller chooses this by the place of the
/// block in the document, not by its text. Thus each other block that
/// creates the bundle again stops with `identity file already exists`.
fn block_dir(plugins: &FakePlugins, block: &[String], with_bundle: bool) -> ScratchDir {
    let dir = ScratchDir::new("envelope-plugin-pin-docs");
    let root = dir.root();
    let text = block.join("\n");
    write_line(root, "stub.txt", &identity(DOC_FAKE, Mode::Pin));
    write_line(root, "new-stub.txt", &second_stub());
    fs::write(root.join("secret.bin"), payload()).expect("write the input");
    let out = run(
        plugins,
        Path::new(RUST),
        root,
        &["keygen", "-out", "paper.txt"],
    );
    assert_eq!(out.status.code(), Some(0), "keygen");
    let out = run(
        plugins,
        Path::new(RUST),
        root,
        &["recipient", "-identity", "paper.txt"],
    );
    let paper = String::from_utf8(out.stdout)
        .expect("UTF-8")
        .trim()
        .to_owned();
    let creates_bundle = block.first().is_some_and(|line| {
        line.starts_with("envelope bind -identity") && line.contains("-out bundle.txt")
    });
    if !with_bundle {
        assert!(
            creates_bundle,
            "a block with no bundle must create it: {text}"
        );
    } else {
        let plugin = recipient(DOC_FAKE, Mode::Ok);
        let bind = [
            "bind",
            "-identity",
            "stub.txt",
            "-recipient",
            &plugin,
            "-recipient",
            &paper,
            "-out",
            "bundle.txt",
        ];
        let out = run(plugins, Path::new(RUST), root, &bind);
        assert_eq!(
            out.status.code(),
            Some(0),
            "bind: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    if text.contains("shards/") && !text.contains("-out shards/") {
        let split = [
            "split",
            "-identity",
            "bundle.txt",
            "-in",
            "secret.bin",
            "-out",
            "shards/",
        ];
        let run = on_terminal(plugins, Path::new(RUST), root, &split, Answer::Pin);
        // Before a message that holds the stderr.
        assert_no_pin(&run.stderr, "the stderr");
        assert_no_pin(&run.transcript, "the terminal");
        assert_eq!(run.code, Some(0), "split: {}", run.stderr);
    }
    dir
}

/// The `envelope-mac-key-id` line of the bundle `text`.
fn mac_key_id(text: &[u8]) -> String {
    String::from_utf8_lossy(text)
        .lines()
        .find(|line| line.starts_with("# envelope-mac-key-id:"))
        .expect("a mac-key-id line")
        .to_owned()
}

/// The commands of `runs` as text, with the number of PIN prompts.
fn run_list(runs: &[(String, usize)]) -> Vec<(&str, usize)> {
    runs.iter()
        .map(|(command, prompts)| (command.as_str(), *prompts))
        .collect()
}

// The acceptance of the docs: each command that the hardware sections of
// docs/usage.md quote parses and succeeds with the Rust binary and the fake
// plugin, on a pty that gives the PIN. The example of a hardware key runs
// as one session in one directory, in the order of the document. Each
// other block runs in its own directory. The number of PIN prompts of each
// command is the number of plugin interactions that the document gives:
// three for a restore or a verify with the bundle alone, one for a split
// and for -add-recipient, and none for the paper identity.
#[test]
fn test_usage_hardware_commands_run_with_the_fake() {
    let plugins = install_fake_plugin();
    let usage = docs::read("docs/usage.md");
    // The section of the example is the last section of level 2 before the
    // first command of the plugin. Thus the test names neither the plugin
    // nor the key.
    let first = usage
        .lines()
        .find(|line| line.starts_with(PLUGIN_PREFIX))
        .expect("docs/usage.md has a command of the plugin");
    let plugin = first[PLUGIN_PREFIX.len()..]
        .split_whitespace()
        .next()
        .expect("the plugin name");
    let heading = usage
        .lines()
        .take_while(|line| *line != first)
        .filter(|line| line.starts_with("## "))
        .last()
        .expect("the section of the example");

    let dir = ScratchDir::new("envelope-plugin-pin-docs");
    let mut shell = DocShell::new(&plugins, dir.root(), plugin);
    for line in docs::sh_blocks(&usage, heading).concat() {
        shell.line(&line);
    }
    assert_eq!(
        run_list(&shell.runs),
        [
            ("envelope keygen", 0),
            ("envelope recipient", 0),
            ("envelope bind", 0),
            ("envelope recipient", 0),
            ("envelope split", 1),
            ("envelope restore", 3),
            ("envelope restore", 0),
        ],
        "the commands of {heading:?}"
    );

    let mut blocks = docs::sh_blocks(&usage, "## Hardware identities");
    blocks.extend(docs::sh_blocks(&usage, "## Prompts and touches"));
    let mut runs = Vec::new();
    let last = blocks.len().saturating_sub(1);
    for (index, block) in blocks.iter().enumerate() {
        // Only the first block, the create of the bundle, starts with no
        // bundle.
        let dir = block_dir(&plugins, block, index != 0);
        let bundle = dir.root().join("bundle.txt");
        let before = fs::read(&bundle).ok();
        let mut shell = DocShell::new(&plugins, dir.root(), plugin);
        for line in block {
            shell.line(line);
        }
        if index == last {
            // Split with no card: the block works on a copy, so the bundle
            // of the user does not change, and the copy keeps the seed.
            let after = fs::read(&bundle).expect("the bundle after the block");
            assert!(
                before.as_deref() == Some(after.as_slice()),
                "the block with no card changed bundle.txt"
            );
            let copy = fs::read(dir.root().join("paper-bundle.txt")).expect("the copy");
            assert_eq!(
                mac_key_id(&copy),
                mac_key_id(&after),
                "the copy has another mac-key-id"
            );
        }
        runs.push(shell.runs);
    }
    let runs: Vec<Vec<(&str, usize)>> = runs.iter().map(|block| run_list(block)).collect();
    assert_eq!(
        runs,
        [
            // bind: create, add a recipient, replace the identity line.
            vec![("envelope bind", 0)],
            vec![("envelope bind", 1)],
            vec![("envelope bind", 0)],
            // The replacement drill.
            vec![
                ("envelope bind", 0),
                ("envelope verify", 3),
                ("envelope restore", 3),
            ],
            // split with a bundle.
            vec![("envelope split", 1)],
            // Split with no card, with a copy of the existing bundle.
            vec![
                ("envelope bind", 0),
                ("envelope split", 0),
                ("envelope restore", 0),
            ],
        ],
        "the commands of the hardware sections"
    );
    assert_no_plugin_left(&plugins);
}
