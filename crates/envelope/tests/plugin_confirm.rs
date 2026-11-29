//! The confirmations and the wait notice of a plugin identity, against the
//! fake age plugin, on a pseudo-terminal (pty) of the test.
//!
//! The fake asks to insert the card in the mode InsertForever, until the
//! client answers no. Each binary runs in a new session with the pty as its
//! controlling terminal, so its `/dev/tty` is the pty. The test reads each
//! byte that the terminal shows, and types nothing. These are item 10 of
//! `docs/hardware-checklist.md` with the fake (an absent key never blocks a
//! present one), the insert cap, and the wait notice. The terminal text,
//! the streams and the exit code of the Rust binary are those of the Go
//! binary.
//!
//! One test sends a signal while the fake waits for a touch (SlowTouch): a
//! Ctrl-C at the terminal, or SIGINT or SIGTERM to the binary only. The
//! Rust binary stops the plugin and the run, with no file and no plugin
//! left.
//!
//! Run these tests with `cargo test -p envelope --features fakeplugin`.

#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod common;
#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod fakeplugin;
#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod new_session;
#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod pty;

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::{Duration, Instant};

use common::ScratchDir;
use fakeplugin::{FakePlugins, Mode, identity, install_fake_plugin, recipient};
use pty::{DEADLINE, open_pty};

/// The Rust binary.
const RUST: &str = env!("CARGO_BIN_EXE_envelope");

/// The notice of the confirmation of the fake when more identities are
/// untried, and the line break of the terminal.
const SKIP_LINE: &str = "insert the card (plugged in / skip)\r\n";

/// The notice of the confirmation of the fake on the last identity.
const INSERT_LINE: &str = "insert the card\r\n";

/// The restore of the shard set with the bundle `bundle`.
fn restore(bundle: &str) -> [&str; 7] {
    [
        "restore",
        "-identity",
        bundle,
        "-in",
        "shards",
        "-out",
        "out.bin",
    ]
}

#[test]
fn new_session_helper() {
    new_session::helper();
}

/// The input of each split: 3000 bytes that do not repeat in a short
/// period.
fn payload() -> Vec<u8> {
    let mut state: u32 = 0x0bad_cafe;
    (0..3000)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_le_bytes()[0]
        })
        .collect()
}

/// The Go binary of this tree. The first call builds it from the Go module
/// in `legacy/` into the temporary directory of the target.
#[expect(clippy::disallowed_types, reason = "a test builds the Go binary")]
fn go_binary() -> &'static Path {
    static GO: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    GO.get_or_init(|| {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("envelope-go-plugin-confirm");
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

/// Asserts the exit code 0 of `out`.
#[track_caller]
fn assert_ok(out: &Output, what: &str) {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{what}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The result of a run of a binary on a pty.
#[derive(Debug)]
struct TerminalRun {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    /// Each byte that the terminal showed.
    transcript: String,
    /// The time from the start to the exit.
    elapsed: Duration,
}

/// Runs `binary` with `args` in `dir` on a new pty, with the fake plugins
/// on `PATH` and stdin from `/dev/null`. The test types nothing.
fn on_terminal(plugins: &FakePlugins, binary: &Path, dir: &Path, args: &[&str]) -> TerminalRun {
    let pty = open_pty();
    // The probe keeps the slave end open, so the master end can read each
    // byte after the exit of the binary.
    let _probe = pty.probe();
    let start = Instant::now();
    let mut running = new_session::start_on_terminal(binary, args, dir, &plugins.env(), pty.path());
    while !running.exited() {
        pty.pump();
        assert!(
            start.elapsed() < DEADLINE,
            "no exit after {DEADLINE:?}: {}",
            pty.transcript()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let elapsed = start.elapsed();
    let (code, out) = running.finish(DEADLINE);
    TerminalRun {
        code,
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        transcript: pty.transcript(),
        elapsed,
    }
}

/// Runs the Rust binary and the Go binary on a pty with `args` in `dir`,
/// and asserts that the exit code, the streams and the terminal text are
/// the same. Gives the run of the Rust binary, then the run of the Go
/// binary. `clean` runs before each run.
fn both_on_terminal(
    plugins: &FakePlugins,
    dir: &Path,
    args: &[&str],
    clean: impl Fn(),
) -> (TerminalRun, TerminalRun) {
    clean();
    let rust = on_terminal(plugins, Path::new(RUST), dir, args);
    clean();
    let go = on_terminal(plugins, go_binary(), dir, args);
    assert_eq!(rust.code, go.code, "{rust:?}\n{go:?}");
    assert_eq!(rust.stdout, go.stdout);
    assert_eq!(rust.stderr, go.stderr);
    assert_eq!(rust.transcript, go.transcript);
    (rust, go)
}

/// A scratch directory with a shard set `shards` of [`payload`], that the
/// Rust binary split with a bundle `bundle.txt` of the stub of `envtest`
/// (mode OK).
fn shard_set(plugins: &FakePlugins) -> ScratchDir {
    let dir = ScratchDir::new("envelope-plugin-confirm");
    let root = dir.root();
    fs::write(
        root.join("stub.txt"),
        format!("{}\n", identity("envtest", Mode::Ok)),
    )
    .expect("write the stub");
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
    assert_ok(&run(plugins, Path::new(RUST), root, &bind), "bind");
    fs::write(root.join("secret.bin"), payload()).expect("write the input");
    // The pin unwraps through the plugin, so the split needs a terminal.
    let split = [
        "split",
        "-identity",
        "bundle.txt",
        "-in",
        "secret.bin",
        "-out",
        "shards",
    ];
    let run = on_terminal(plugins, Path::new(RUST), root, &split);
    assert_eq!(run.code, Some(0), "split: {}", run.stderr);
    dir
}

/// Writes a copy `name` of `bundle.txt` in `root` with an identity line of
/// `envtest` for each mode of `modes`, in order.
fn bundle_with(plugins: &FakePlugins, root: &Path, name: &str, modes: &[Mode]) {
    fs::copy(root.join("bundle.txt"), root.join(name)).expect("copy the bundle");
    let mut args = vec!["bind".to_owned(), "-bundle".to_owned(), name.to_owned()];
    for (i, mode) in modes.iter().enumerate() {
        let file = format!("{name}.{i}.txt");
        fs::write(
            root.join(&file),
            format!("{}\n", identity("envtest", *mode)),
        )
        .expect("write the identity");
        args.extend(["-replace-identity".to_owned(), file]);
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    assert_ok(&run(plugins, Path::new(RUST), root, &args), "bind");
}

/// Removes the output of a restore in `root`.
fn remove_out(root: &Path) {
    for name in ["out.bin", "out.bin.partial"] {
        let _ = fs::remove_file(root.join(name));
    }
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

/// The stderr lines of a restore with plugin identities only, before any
/// plugin starts.
fn plugin_notices(plugins: &FakePlugins) -> String {
    format!(
        "using {}\nthis run needs 3 plugin interactions, each of which may prompt\n",
        plugins.path("envtest").display()
    )
}

// Item 10 of the hardware checklist, with the fake: the first identity of
// the bundle is an absent key (InsertForever), and the second is present
// (OK). Each binary restores the payload with exit code 0. Each unwrap
// (the manifest, the pin and the payload) offers the skip for the absent
// key one time and gets no at once, so the run asks for no PIN.
// With the present key first, the absent key is never asked. The terminal
// text and the streams of the two binaries are the same.
#[test]
fn test_absent_key_never_blocks_a_present_one() {
    let plugins = install_fake_plugin();
    let dir = shard_set(&plugins);
    let root = dir.root();
    bundle_with(
        &plugins,
        root,
        "absent-first.txt",
        &[Mode::InsertForever, Mode::Ok],
    );
    bundle_with(
        &plugins,
        root,
        "present-first.txt",
        &[Mode::Ok, Mode::InsertForever],
    );
    for (bundle, transcript) in [
        ("absent-first.txt", SKIP_LINE.repeat(3)),
        ("present-first.txt", String::new()),
    ] {
        let (rust, go) = both_on_terminal(&plugins, root, &restore(bundle), || remove_out(root));
        for run in [&rust, &go] {
            assert_eq!(run.code, Some(0), "{bundle}: {}", run.stderr);
            assert_eq!(run.transcript, transcript, "{bundle}");
            assert!(!run.transcript.contains("PIN"), "{bundle}");
            assert_eq!(run.stdout, "");
            assert_eq!(
                run.stderr,
                format!(
                    "using {}\nthis run needs 3 plugin interactions, up to 6 if every identity \
                     is tried — each may prompt\nrestored 3000 bytes to out.bin\n",
                    plugins.path("envtest").display()
                ),
                "{bundle}"
            );
        }
        assert_eq!(fs::read(root.join("out.bin")).expect("read"), payload());
    }
    assert_no_plugin_left(&plugins);
}

// The insert cap: an absent key alone. Each binary shows the prompt of the
// plugin three times, with a pause of one second before rounds 2 and 3,
// and then answers no. The restore of the manifest fails with exit code 1,
// with the diagnosis of the plugin and the cap error, and makes no output
// file. The terminal text and the streams of the two binaries are the
// same.
#[test]
fn test_absent_key_alone_gives_up_after_three_attempts() {
    let plugins = install_fake_plugin();
    let dir = shard_set(&plugins);
    let root = dir.root();
    bundle_with(&plugins, root, "absent.txt", &[Mode::InsertForever]);
    let (rust, go) = both_on_terminal(&plugins, root, &restore("absent.txt"), || remove_out(root));
    let want = format!(
        "{}envtest plugin: incorrect identity for recipient block\ngave up waiting for \
         age-plugin-envtest after 3 attempts: shards/manifest.age\n",
        plugin_notices(&plugins)
    );
    for run in [&rust, &go] {
        assert_eq!(run.code, Some(1));
        assert_eq!(run.stderr, want);
        assert_eq!(run.transcript, INSERT_LINE.repeat(3));
        assert!(run.elapsed >= Duration::from_secs(2), "{:?}", run.elapsed);
    }
    assert!(!root.join("out.bin").exists());
    assert!(!root.join("out.bin.partial").exists());
    assert_no_plugin_left(&plugins);
}

// The touch notice: the plugin waits 6 seconds before its answer
// (SlowTouch), in the pin unwrap of `bind -add-recipient`. Each binary
// shows `waiting on age-plugin-envtest...` on the terminal one time, and
// the bind succeeds. The terminal text and the streams of the two binaries
// are the same.
#[test]
fn test_wait_notice_is_the_go_text() {
    let plugins = install_fake_plugin();
    let dir = shard_set(&plugins);
    let root = dir.root();
    let out = run(
        &plugins,
        Path::new(RUST),
        root,
        &["keygen", "-out", "paper.txt"],
    );
    assert_ok(&out, "keygen");
    let out = run(
        &plugins,
        Path::new(RUST),
        root,
        &["recipient", "-identity", "paper.txt"],
    );
    assert_ok(&out, "recipient");
    let paper = String::from_utf8(out.stdout).expect("UTF-8");
    bundle_with(&plugins, root, "slow.orig", &[Mode::SlowTouch]);
    let args = [
        "bind",
        "-bundle",
        "slow.txt",
        "-add-recipient",
        paper.trim_end(),
    ];
    // Each binary changes the bundle, so each run gets a new copy.
    let (rust, _) = both_on_terminal(&plugins, root, &args, || {
        fs::copy(root.join("slow.orig"), root.join("slow.txt")).expect("copy the bundle");
    });
    assert_eq!(rust.code, Some(0), "{}", rust.stderr);
    assert_eq!(rust.transcript, "waiting on age-plugin-envtest...\r\n");
    assert_no_plugin_left(&plugins);
}

/// A signal at a touch wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TouchSignal {
    /// A Ctrl-C at the terminal: SIGINT to the binary and to the plugin.
    CtrlC,
    /// SIGINT to the binary only.
    Sigint,
    /// SIGTERM to the binary only.
    Sigterm,
}

/// The byte of Ctrl-C (VINTR) on a new pty.
const CTRL_C: u8 = 0x03;

/// The last stderr line of a restore whose plugin stopped in the unwrap of
/// `manifest.age`.
const STOPPED_LINE: &str = "age plugin protocol error: age-plugin-envtest: shards/manifest.age\n";

/// The number of unwraps of the fake: each attempt of a plugin identity
/// adds one identity in `identity-v1`.
fn unwraps(plugins: &FakePlugins) -> usize {
    plugins
        .protocol_log()
        .iter()
        .filter(|line| *line == "identity-v1 add-identity")
        .count()
}

/// Runs `binary` with `args` in `dir` on a new pty, as [`on_terminal`]
/// does. When the fake waits for the touch of its first unwrap, the test
/// sends `signal`. Gives the run, with the time from the signal to the
/// exit in `elapsed`, and the output of `stty -a` after the run.
fn signal_at_the_touch(
    plugins: &FakePlugins,
    binary: &Path,
    dir: &Path,
    args: &[&str],
    signal: TouchSignal,
) -> (TerminalRun, String) {
    let touch = Touch {
        unwrap: 1,
        env: plugins.env(),
    };
    let (run, stty, _) = signal_at_the_touch_of(plugins, binary, dir, args, signal, &touch);
    (run, stty)
}

/// The unwrap of a touch wait, and the environment of the run.
struct Touch {
    /// The number of the unwrap in the run, from 1.
    unwrap: usize,
    /// The environment of the binary.
    env: Vec<(&'static str, std::ffi::OsString)>,
}

/// [`signal_at_the_touch`] at the touch wait of the unwrap `touch.unwrap`
/// of the run, with the environment `touch.env`. Also gives if
/// `<dir>/out.bin.partial` existed at the signal.
fn signal_at_the_touch_of(
    plugins: &FakePlugins,
    binary: &Path,
    dir: &Path,
    args: &[&str],
    signal: TouchSignal,
    touch: &Touch,
) -> (TerminalRun, String, bool) {
    let before = unwraps(plugins);
    let pty = open_pty();
    let _probe = pty.probe();
    let start = Instant::now();
    let mut running = new_session::start_on_terminal(binary, args, dir, &touch.env, pty.path());
    // The fake logs the identity, then it sends its grease and waits 6 s.
    while unwraps(plugins) < before + touch.unwrap {
        pty.pump();
        assert!(!running.exited(), "an exit before the touch");
        assert!(start.elapsed() < DEADLINE, "no unwrap after {DEADLINE:?}");
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(300));
    let partial = dir.join("out.bin.partial").exists();
    let signaled = Instant::now();
    match signal {
        TouchSignal::CtrlC => pty.type_text(&[CTRL_C]),
        TouchSignal::Sigint | TouchSignal::Sigterm => {
            let pid = i32::try_from(running.program_pid()).expect("a PID fits in i32");
            let pid = rustix::process::Pid::from_raw(pid).expect("a positive PID");
            let kind = if signal == TouchSignal::Sigint {
                rustix::process::Signal::INT
            } else {
                rustix::process::Signal::TERM
            };
            rustix::process::kill_process(pid, kind).expect("send a signal");
        }
    }
    while !running.exited() {
        pty.pump();
        assert!(
            signaled.elapsed() < DEADLINE,
            "no exit after {DEADLINE:?}: {}",
            pty.transcript()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let elapsed = signaled.elapsed();
    let (code, out, stty) = running.finish_with_modes(DEADLINE);
    let run = TerminalRun {
        code,
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        transcript: pty.transcript(),
        elapsed,
    };
    (run, stty.expect("the modes after the run"), partial)
}

// The exit of the milestone at a touch wait: the plugin waits 6 seconds
// (SlowTouch) in the unwrap of `manifest.age` of a restore, and the test
// sends a signal 0.3 s after the start of the unwrap. For a Ctrl-C, the
// terminal also stops the plugin. For a SIGINT or a SIGTERM to the binary
// only, the binary stops the plugin. Each run stops in less than 3 s after
// the signal, with exit code 1 and the protocol error of the stopped
// plugin. It makes no `-out` and no `.partial`, echo is on, and no plugin
// is alive. For a Ctrl-C, the stderr of the Go binary is the same. The Go
// binary waits for the plugin after a SIGINT or a SIGTERM to it only
// (known-differences.md).
#[test]
fn test_signal_at_a_touch_wait_stops_the_plugin() {
    let plugins = install_fake_plugin();
    let dir = shard_set(&plugins);
    let root = dir.root();
    bundle_with(&plugins, root, "slow.txt", &[Mode::SlowTouch]);
    let mut stderrs = Vec::new();
    let runs = [
        (Path::new(RUST), TouchSignal::CtrlC),
        (Path::new(RUST), TouchSignal::Sigint),
        (Path::new(RUST), TouchSignal::Sigterm),
        (go_binary(), TouchSignal::CtrlC),
    ];
    for (binary, signal) in runs {
        let what = format!("{binary:?} {signal:?}");
        remove_out(root);
        let (run, stty) = signal_at_the_touch(&plugins, binary, root, &restore("slow.txt"), signal);
        assert!(run.elapsed < Duration::from_secs(3), "{what}: {run:?}");
        assert_eq!(run.code, Some(1), "{what}: {}", run.stderr);
        assert!(run.stderr.ends_with(STOPPED_LINE), "{what}: {}", run.stderr);
        assert_eq!(run.stdout, "", "{what}");
        assert!(pty::stty_shows_echo(&stty), "{what}: {stty}");
        assert!(!root.join("out.bin").exists(), "{what}");
        assert!(!root.join("out.bin.partial").exists(), "{what}");
        assert_no_plugin_left(&plugins);
        if signal == TouchSignal::CtrlC {
            stderrs.push(run.stderr);
        }
    }
    assert_eq!(stderrs[0], stderrs[1]);
}

/// The last stderr line of a run whose plugin stopped in the unwrap of the
/// payload.
const PAYLOAD_STOPPED_LINE: &str = "payload: age plugin protocol error: age-plugin-envtest\n";

/// The touch wait of the third unwrap of a run with the bundle `late.txt`
/// ([`Mode::LateTouch`]): the unwrap of the payload. Each call gives a new
/// count file in `root`.
fn payload_touch(plugins: &FakePlugins, root: &Path) -> Touch {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let counter = root.join(format!(
        "unwraps-{}.log",
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    Touch {
        unwrap: 3,
        env: plugins.env_with_unwraps(&counter),
    }
}

// The exit of the milestone at the touch wait of the payload: the plugin
// waits (LateTouch) in the unwrap of the payload of a restore, after the
// restore made its `.partial`. For a Ctrl-C, a SIGINT and a SIGTERM, the
// run stops in less than 3 s with exit code 1 and the error of the stopped
// plugin. The restore removes its `.partial` and makes no `-out`. Echo is
// on, and no plugin is alive. For a Ctrl-C, the stderr of the Go binary is
// the same.
#[test]
fn test_signal_at_the_touch_of_the_payload_removes_the_partial() {
    let plugins = install_fake_plugin();
    let dir = shard_set(&plugins);
    let root = dir.root();
    bundle_with(&plugins, root, "late.txt", &[Mode::LateTouch]);
    let mut stderrs = Vec::new();
    let runs = [
        (Path::new(RUST), TouchSignal::CtrlC),
        (Path::new(RUST), TouchSignal::Sigint),
        (Path::new(RUST), TouchSignal::Sigterm),
        (go_binary(), TouchSignal::CtrlC),
    ];
    for (binary, signal) in runs {
        let what = format!("{binary:?} {signal:?}");
        remove_out(root);
        let touch = payload_touch(&plugins, root);
        let (run, stty, partial) =
            signal_at_the_touch_of(&plugins, binary, root, &restore("late.txt"), signal, &touch);
        assert!(partial, "{what}: no .partial at the touch of the payload");
        assert!(run.elapsed < Duration::from_secs(3), "{what}: {run:?}");
        assert_eq!(run.code, Some(1), "{what}: {}", run.stderr);
        assert!(
            run.stderr.ends_with(PAYLOAD_STOPPED_LINE),
            "{what}: {}",
            run.stderr
        );
        assert_eq!(run.stdout, "", "{what}");
        assert!(pty::stty_shows_echo(&stty), "{what}: {stty}");
        assert!(!root.join("out.bin").exists(), "{what}");
        assert!(!root.join("out.bin.partial").exists(), "{what}");
        assert_no_plugin_left(&plugins);
        if signal == TouchSignal::CtrlC {
            stderrs.push(run.stderr);
        }
    }
    assert_eq!(stderrs[0], stderrs[1]);
}

// A SIGTERM to the binary only at the touch wait of the payload of a
// verify: the run stops in less than 3 s with exit code 1, the error of
// the stopped plugin and no report. Echo is on, and no plugin is alive.
#[test]
fn test_signal_at_the_touch_of_the_payload_of_a_verify_gives_no_report() {
    let plugins = install_fake_plugin();
    let dir = shard_set(&plugins);
    let root = dir.root();
    bundle_with(&plugins, root, "late.txt", &[Mode::LateTouch]);
    let verify = ["verify", "-identity", "late.txt", "-in", "shards"];
    let touch = payload_touch(&plugins, root);
    let (run, stty, _) = signal_at_the_touch_of(
        &plugins,
        Path::new(RUST),
        root,
        &verify,
        TouchSignal::Sigterm,
        &touch,
    );
    assert!(run.elapsed < Duration::from_secs(3), "{run:?}");
    assert_eq!(run.code, Some(1), "{}", run.stderr);
    assert!(run.stderr.ends_with(PAYLOAD_STOPPED_LINE), "{}", run.stderr);
    assert_eq!(run.stdout, "");
    assert!(pty::stty_shows_echo(&stty), "{stty}");
    assert_no_plugin_left(&plugins);
}
