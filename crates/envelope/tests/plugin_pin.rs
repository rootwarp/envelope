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
//!
//! Run these tests with `cargo test -p envelope --features fakeplugin`.

#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod common;
#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod fakeplugin;
#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod new_session;
mod pty;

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
