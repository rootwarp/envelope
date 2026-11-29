//! `restore` and `verify` of the binary with plugin identities, against the
//! fake age plugin.
//!
//! The exit of the milestone:
//!
//!     envelope bind    -identity stub.txt -recipient age1envtest1... \
//!                      -recipient <paper> -out bundle.txt
//!     envelope split   -identity bundle.txt -in secret.bin -out shards/
//!     envelope restore -identity bundle.txt -in shards/ -out restored.bin
//!
//! The only identity of the bundle is the plugin stub, so each unwrap goes
//! through the plugin: one start for each unwrap, in `identity-v1`. The
//! committed Go fixture `fixtures/v2-plugin-and-native` restores through
//! the fake as `envfixture`.
//!
//! A set of plugin identities only needs a terminal. Each binary stops
//! with no terminal before a plugin starts. Thus the runs of these tests
//! that need a terminal get a pseudo-terminal from script(1), and the runs
//! with no terminal run in a new session (module `new_session`). Before a
//! plugin starts, each binary prints `using <path>` and the budget line on
//! stderr. The diagnoses and these lines of both binaries are the same,
//! byte for byte, for each mode of the fake.
//!
//! Run these tests with `cargo test -p envelope --features fakeplugin`.

#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod common;
#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod fakeplugin;
#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod new_session;

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::{Duration, Instant};

use common::ScratchDir;
use fakeplugin::{FakePlugins, Mode, identity, install_fake_plugin, recipient};

/// The Rust binary.
const RUST: &str = env!("CARGO_BIN_EXE_envelope");

/// The deadline of one command under script(1).
const TERMINAL_TIMEOUT: Duration = Duration::from_secs(60);

/// The Go binary of this tree. The first call builds it from the Go module
/// in `legacy/` into the temporary directory of the target. The name is
/// not the name of the other test binaries, because they can run at the
/// same time.
#[expect(clippy::disallowed_types, reason = "a test builds the Go binary")]
fn go_binary() -> &'static Path {
    static GO: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    GO.get_or_init(|| {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("envelope-go-plugin-decrypt");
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
/// stdin from /dev/null.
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

/// The exit code, the stdout and the stderr of a run under script(1).
struct TerminalRun {
    code: i32,
    stdout: String,
    stderr: String,
}

/// Runs `binary` with `args` in `dir` under script(1), which gives the run a
/// pseudo-terminal, with the fake plugins on `PATH`. The stdout and the
/// stderr of the binary go to files, so they do not mix with the output of
/// the terminal. stdin stays open until the end, so script(1) sees no early
/// end of the input.
fn run_on_a_terminal(
    plugins: &FakePlugins,
    binary: &Path,
    dir: &Path,
    args: &[&str],
) -> TerminalRun {
    run_on_a_terminal_with_path(plugins, binary, dir, args, plugins.dir().as_os_str())
}

/// Runs `binary` as [`run_on_a_terminal`] does, with `path` as its full
/// `PATH` in place of the plugin directory.
#[expect(
    clippy::disallowed_types,
    reason = "a test runs the Go binary under script(1)"
)]
fn run_on_a_terminal_with_path(
    plugins: &FakePlugins,
    binary: &Path,
    dir: &Path,
    args: &[&str],
    path: &OsStr,
) -> TerminalRun {
    let out = dir.join("terminal.out");
    let err = dir.join("terminal.err");
    let code = dir.join("terminal.code");
    let mut line = quote(binary.as_os_str().to_str().expect("a UTF-8 path"));
    for arg in args {
        line.push(' ');
        line.push_str(&quote(arg));
    }
    let body = format!(
        "{line} >{} 2>{}\necho $? >{}\n",
        quote(out.to_str().expect("UTF-8")),
        quote(err.to_str().expect("UTF-8")),
        quote(code.to_str().expect("UTF-8"))
    );
    let script = dir.join("terminal.sh");
    fs::write(&script, body).expect("write the script");
    let script = script.to_str().expect("UTF-8").to_owned();
    let mut command = std::process::Command::new(script_binary());
    if cfg!(target_os = "linux") {
        command.args([
            "-q",
            "-e",
            "-c",
            &format!("/bin/sh {}", quote(&script)),
            "/dev/null",
        ]);
    } else {
        command.args(["-q", "/dev/null", "/bin/sh", &script]);
    }
    plugins
        .apply(&mut command)
        .env("PATH", path)
        .env("SHELL", "/bin/sh")
        .env("TERM", "dumb")
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = command.spawn().expect("start script(1)");
    let stdin = child.stdin.take();
    let start = Instant::now();
    loop {
        if child.try_wait().expect("wait for script(1)").is_some() {
            break;
        }
        if start.elapsed() > TERMINAL_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            panic!("no exit of script(1) after {TERMINAL_TIMEOUT:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(stdin);
    let read = |path: &Path| {
        let text = fs::read_to_string(path).expect("a result of the binary");
        let _ = fs::remove_file(path);
        text
    };
    let code = read(&code);
    TerminalRun {
        code: code.trim().parse().expect("an exit code"),
        stdout: read(&out),
        stderr: read(&err),
    }
}

/// Runs the Rust binary with `args` in `dir` under script(1).
fn rust_on_a_terminal(plugins: &FakePlugins, dir: &Path, args: &[&str]) -> TerminalRun {
    run_on_a_terminal(plugins, Path::new(RUST), dir, args)
}

/// Asserts that `run` has the exit code 0, no stdout and the stderr
/// `stderr`.
#[track_caller]
fn assert_terminal_run(run: &TerminalRun, stderr: &str, what: &str) {
    assert_eq!(run.code, 0, "{what}: {}", run.stderr);
    assert_eq!(run.stdout, "", "{what}");
    assert_eq!(run.stderr, stderr, "{what}");
}

/// The stderr lines of a restore or a verify with the plugin `name` of
/// `plugins` alone, one directory, one manifest copy and a pin: `using
/// <path>` and the budget line.
fn plugin_notices(plugins: &FakePlugins, name: &str) -> String {
    format!(
        "using {}\nthis run needs 3 plugin interactions, each of which may prompt\n",
        plugins.path(name).display()
    )
}

/// The Go text of `ErrNoPinTerminal`.
const NO_PIN_TERMINAL: &str = "this identity needs a PIN and there is no terminal to ask on\n";

#[test]
fn new_session_helper() {
    new_session::helper();
}

/// The path of script(1).
fn script_binary() -> &'static str {
    ["/usr/bin/script", "/bin/script"]
        .into_iter()
        .find(|path| Path::new(path).exists())
        .expect("script(1) is installed")
}

/// Quotes `text` for /bin/sh.
fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Asserts that no stream of `out` holds a part of an identity line of
/// `lines` after its last separator, or the prefix of an identity line.
#[track_caller]
fn assert_no_identity_text(texts: &[&str], lines: &[String]) {
    for text in texts {
        assert!(
            !text.contains("AGE-PLUGIN-"),
            "a stream holds a plugin line"
        );
        assert!(
            !text.contains(concat!("AGE-SECRET-", "KEY-")),
            "a stream holds an identity line"
        );
        for line in lines {
            let (_, data) = line.rsplit_once('1').expect("a separator");
            assert!(!text.contains(data), "a stream holds the data of a line");
        }
    }
}

/// The input of each split: 3000 bytes that do not repeat in a short
/// period.
fn payload() -> Vec<u8> {
    let mut state: u32 = 0x8765_4321;
    (0..3000)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_le_bytes()[0]
        })
        .collect()
}

/// A scratch directory with the plugin stub `stub.txt` of the fake plugin
/// `envtest` (mode OK), the paper identity `paper.txt`, a bundle
/// `bundle.txt` with the stub as its only identity line, and a shard set
/// `shards` of [`payload`] that the Rust binary split with the bundle.
struct Demo {
    dir: ScratchDir,
    stub: String,
}

impl Demo {
    fn new(plugins: &FakePlugins) -> Demo {
        let dir = ScratchDir::new("envelope-plugin-decrypt");
        let root = dir.root();
        let stub = identity("envtest", Mode::Ok);
        fs::write(root.join("stub.txt"), format!("{stub}\n")).expect("write the stub");
        let rust = Path::new(RUST);
        let out = run(plugins, rust, root, &["keygen", "-out", "paper.txt"]);
        assert_eq!(out.status.code(), Some(0), "keygen: {}", stderr(&out));
        let out = run(
            plugins,
            rust,
            root,
            &["recipient", "-identity", "paper.txt"],
        );
        assert_eq!(out.status.code(), Some(0), "recipient: {}", stderr(&out));
        let paper = String::from_utf8(out.stdout).expect("UTF-8");
        let plugin = recipient("envtest", Mode::Ok);
        let out = run(
            plugins,
            rust,
            root,
            &[
                "bind",
                "-identity",
                "stub.txt",
                "-recipient",
                &plugin,
                "-recipient",
                paper.trim_end(),
                "-out",
                "bundle.txt",
            ],
        );
        assert_eq!(out.status.code(), Some(0), "bind: {}", stderr(&out));
        fs::write(root.join("secret.bin"), payload()).expect("write the input");
        // The pin unwraps through the plugin, so the split needs a terminal.
        let out = rust_on_a_terminal(
            plugins,
            root,
            &[
                "split",
                "-identity",
                "bundle.txt",
                "-in",
                "secret.bin",
                "-out",
                "shards",
            ],
        );
        assert_eq!(out.code, 0, "split: {}", out.stderr);
        Demo { dir, stub }
    }

    fn root(&self) -> &Path {
        self.dir.root()
    }

    /// Writes a copy `name` of the bundle with the plugin identities of
    /// `modes`, each `(plugin name, mode)`, as its identity lines. Gives
    /// the lines.
    fn bundle_with(
        &self,
        plugins: &FakePlugins,
        name: &str,
        modes: &[(&str, Mode)],
    ) -> Vec<String> {
        fs::copy(self.root().join("bundle.txt"), self.root().join(name)).expect("copy the bundle");
        let mut args = vec!["bind", "-bundle", name];
        let mut files = Vec::new();
        let mut lines = Vec::new();
        for (i, (plugin, mode)) in modes.iter().enumerate() {
            let line = identity(plugin, *mode);
            let file = format!("{name}.{i}.txt");
            fs::write(self.root().join(&file), format!("{line}\n")).expect("write the identity");
            files.push(file);
            lines.push(line);
        }
        for file in &files {
            args.extend(["-replace-identity", file.as_str()]);
        }
        let out = run(plugins, Path::new(RUST), self.root(), &args);
        assert_eq!(out.status.code(), Some(0), "bind: {}", stderr(&out));
        lines
    }
}

/// The number of starts of the fake in `identity-v1`.
fn unwraps(plugins: &FakePlugins) -> usize {
    plugins
        .protocol_log()
        .iter()
        .filter(|line| line.starts_with("identity-v1 "))
        .count()
}

/// Asserts that no process of the PID log of the fake is alive.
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

// The exit of the milestone: a bundle whose only identity is the plugin
// stub. split unwraps the pin through the plugin, and restore and verify
// open the set through the plugin. Each unwrap starts the plugin one time,
// in identity-v1, through the process transport of the binary: the
// manifest, the pin and the payload. restore and verify print `using
// <path>` and the budget line first. No stream holds the identity line.
#[test]
fn test_restore_and_verify_through_the_plugin() {
    let plugins = install_fake_plugin();
    let demo = Demo::new(&plugins);
    let root = demo.root();
    assert_eq!(unwraps(&plugins), 1, "split unwraps the pin one time");

    let out = rust_on_a_terminal(
        &plugins,
        root,
        &[
            "restore",
            "-identity",
            "bundle.txt",
            "-in",
            "shards",
            "-out",
            "restored.bin",
        ],
    );
    let notices = plugin_notices(&plugins, "envtest");
    assert_terminal_run(
        &out,
        &format!("{notices}restored 3000 bytes to restored.bin\n"),
        "restore",
    );
    assert!(
        fs::read(root.join("restored.bin")).expect("read") == payload(),
        "the restored file differs"
    );
    assert_eq!(unwraps(&plugins), 4, "restore unwraps three times");
    assert_no_identity_text(
        &[&out.stdout, &out.stderr],
        std::slice::from_ref(&demo.stub),
    );

    let out = rust_on_a_terminal(
        &plugins,
        root,
        &["verify", "-identity", "bundle.txt", "-in", "shards"],
    );
    assert_eq!(out.code, 0, "verify: {}{}", out.stderr, out.stdout);
    assert_eq!(out.stderr, notices);
    assert!(
        out.stdout.contains("payload ok: 3000 bytes"),
        "{}",
        out.stdout
    );
    assert!(out.stdout.ends_with("healthy\n"), "{}", out.stdout);
    assert_eq!(unwraps(&plugins), 7, "verify unwraps three times");
    assert_no_identity_text(
        &[&out.stdout, &out.stderr],
        std::slice::from_ref(&demo.stub),
    );

    let log = plugins.protocol_log();
    assert!(
        log.iter()
            .filter(|line| line.starts_with("identity-v1 "))
            .all(|line| line == "identity-v1 add-identity"),
        "{log:?}"
    );
    let installed = plugins.path("envtest");
    assert!(
        plugins
            .invocations()
            .iter()
            .all(|path| Path::new(path) == installed),
        "{:?}",
        plugins.invocations()
    );

    // bind -add-recipient unwraps the pin through the plugin one time, and
    // wraps the seed to the recorded plugin recipient one time. bind prints
    // no plugin line.
    let out = run(
        &plugins,
        Path::new(RUST),
        root,
        &["keygen", "-out", "new.txt"],
    );
    assert_eq!(out.status.code(), Some(0), "keygen: {}", stderr(&out));
    let out = run(
        &plugins,
        Path::new(RUST),
        root,
        &["recipient", "-identity", "new.txt"],
    );
    let new = String::from_utf8(out.stdout).expect("UTF-8");
    let wraps_before = plugins.protocol_log().len() - unwraps(&plugins);
    let out = rust_on_a_terminal(
        &plugins,
        root,
        &[
            "bind",
            "-bundle",
            "bundle.txt",
            "-add-recipient",
            new.trim_end(),
        ],
    );
    assert_terminal_run(&out, "", "bind");
    assert_eq!(unwraps(&plugins), 8, "bind unwraps the pin one time");
    let wraps = plugins.protocol_log().len() - unwraps(&plugins);
    assert_eq!(wraps - wraps_before, 1, "bind wraps the pin one time");
    let out = run(
        &plugins,
        Path::new(RUST),
        root,
        &["recipient", "-identity", "bundle.txt"],
    );
    let recorded = String::from_utf8(out.stdout).expect("UTF-8");
    assert!(recorded.ends_with(&new), "{recorded}");
    assert_no_plugin_left(&plugins);
}

/// A copy of `fixtures/v2-plugin-and-native` in a new scratch directory:
/// the bundle, the manifest and the shards. Gives the copy and the path of
/// the fixture.
fn copy_fixture() -> (ScratchDir, PathBuf) {
    let dir = ScratchDir::new("envelope-plugin-fixture");
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/v2-plugin-and-native");
    for name in [
        "bundle.txt",
        "manifest.age",
        "shard-00",
        "shard-01",
        "shard-02",
        "shard-03",
        "shard-04",
    ] {
        fs::copy(fixture.join(name), dir.root().join(name)).expect("copy the fixture");
    }
    (dir, fixture)
}

// The exit of the milestone: the committed Go fixture restores through the
// Rust fake as envfixture, with the bundle alone, on a terminal. The
// restored file is the payload of the fixture, byte for byte, and the
// stderr of the Rust binary is the stderr of the Go binary, byte for byte.
// verify reports a healthy set.
#[test]
fn test_go_fixture_restores_through_the_rust_fake() {
    let plugins = install_fake_plugin();
    let (dir, fixture) = copy_fixture();
    let args = [
        "restore",
        "-identity",
        "bundle.txt",
        "-in",
        ".",
        "-out",
        "out.bin",
    ];
    let digest = fs::read_to_string(fixture.join("payload.sha256")).expect("the digest");
    let want = digest.split_whitespace().next().expect("a digest");
    let notices = plugin_notices(&plugins, "envfixture");
    let mut stderrs = Vec::new();
    for binary in [Path::new(RUST), go_binary()] {
        let _ = fs::remove_file(dir.root().join("out.bin"));
        let out = run_on_a_terminal(&plugins, binary, dir.root(), &args);
        assert_terminal_run(
            &out,
            &format!("{notices}restored 3000 bytes to out.bin\n"),
            "restore",
        );
        let got = sha256_hex(&fs::read(dir.root().join("out.bin")).expect("read"));
        assert_eq!(got, want, "{binary:?}");
        stderrs.push(out.stderr);
    }
    assert_eq!(stderrs[0], stderrs[1], "the stderr of the two binaries");
    // Each binary unwraps the manifest, the pin and the payload. The fake
    // logs its argv[0]: the Rust binary gives the absolute path, and the Go
    // binary gives the name of the binary.
    assert_eq!(unwraps(&plugins), 6);
    let invocations = plugins.invocations();
    assert!(
        invocations[..3]
            .iter()
            .all(|path| Path::new(path) == plugins.path("envfixture")),
        "{invocations:?}"
    );
    assert!(
        invocations[3..]
            .iter()
            .all(|path| path == "age-plugin-envfixture"),
        "{invocations:?}"
    );

    let out = rust_on_a_terminal(
        &plugins,
        dir.root(),
        &["verify", "-identity", "bundle.txt", "-in", "."],
    );
    assert_eq!(out.code, 0, "verify: {}", out.stderr);
    assert_eq!(out.stderr, notices);
    assert!(out.stdout.ends_with("healthy\n"), "{}", out.stdout);
    assert_no_plugin_left(&plugins);
}

/// The SHA-256 hex of `bytes`.
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

// The acceptance criterion: each diagnosis text of the Rust binary is the
// text of the Go binary, byte for byte, with the `using <path>` line and
// the budget line before it, for each mode of the fake that needs no user:
// a plugin that finds no stanza, a plugin that fails, a plugin error with a
// debug footer, a plugin that does not speak the protocol, a plugin that is
// not installed, and two identities in one bundle. The exit code is the
// same, and no stream holds an identity line. A file key of 17 bytes is the
// one known difference: the Go text is the age text of the header MAC
// check, and the Rust text is the malformed age file (known-differences.md).
// All other lines of that case are the same.
#[test]
fn test_each_diagnosis_is_the_go_text() {
    let plugins = install_fake_plugin();
    let demo = Demo::new(&plugins);
    let root = demo.root();
    let cases: [(&str, &[(&str, Mode)]); 8] = [
        ("ok.txt", &[("envtest", Mode::Ok)]),
        ("incorrect.txt", &[("envtest", Mode::IncorrectIdentity)]),
        ("fatal.txt", &[("envtest", Mode::Fatal)]),
        ("footer.txt", &[("envtest", Mode::DebugFooter)]),
        ("long-key.txt", &[("envtest", Mode::LongFileKey)]),
        ("garbage.txt", &[("envgarbage", Mode::Ok)]),
        ("nosuch.txt", &[("nosuch", Mode::Ok)]),
        (
            "two.txt",
            &[
                ("envtest", Mode::Fatal),
                ("envtest", Mode::IncorrectIdentity),
            ],
        ),
    ];
    for (bundle, modes) in cases {
        let lines = demo.bundle_with(&plugins, bundle, modes);
        let args = [
            "restore",
            "-identity",
            bundle,
            "-in",
            "shards",
            "-out",
            "out.bin",
        ];
        let _ = fs::remove_file(root.join("out.bin"));
        let go = run_on_a_terminal(&plugins, go_binary(), root, &args);
        let _ = fs::remove_file(root.join("out.bin"));
        let rust = rust_on_a_terminal(&plugins, root, &args);
        let _ = fs::remove_file(root.join("out.bin"));
        assert_eq!(rust.code, go.code, "{bundle}: {}", rust.stderr);
        if bundle == "long-key.txt" {
            // The header MAC check fails for a key that is not 16 bytes.
            let manifest = "shards/manifest.age";
            let go_line = format!("bad header MAC: {manifest}\n");
            let rust_line = format!("malformed age file: {manifest}\n");
            assert!(go.stderr.ends_with(&go_line), "{bundle}: {}", go.stderr);
            assert!(
                rust.stderr.ends_with(&rust_line),
                "{bundle}: {}",
                rust.stderr
            );
            assert_eq!(
                rust.stderr.strip_suffix(&rust_line),
                go.stderr.strip_suffix(&go_line),
                "{bundle}"
            );
        } else {
            assert_eq!(rust.stderr, go.stderr, "{bundle}");
        }
        assert_eq!(rust.stdout, go.stdout, "{bundle}");
        // The first plugin of the set names the binary of the line, if the
        // plugin is installed.
        let using = rust.stderr.contains("using ");
        assert_eq!(using, modes[0].0 != "nosuch", "{bundle}: {}", rust.stderr);
        assert!(rust.stderr.contains("plugin interactions"), "{bundle}");
        assert_no_identity_text(&[&rust.stderr, &go.stderr], &lines);
        assert!(!root.join("out.bin.partial").exists(), "{bundle}");
    }
    assert_no_plugin_left(&plugins);
}

// The acceptance criterion: with no terminal, a set of plugin identities
// only stops with exit code 1 and the Go text, before any plugin starts.
// Each run is in a new session, so it has no controlling terminal, also in
// a terminal of the user. The fake plugins of each run are a new install,
// so their PID log tells each start. restore, verify and bind
// -add-recipient start no plugin. split encrypts the payload to the
// recorded plugin recipient first, as in Go, and then stops before the
// pin: no plugin starts in identity-v1, and -out stays empty. The Go binary
// gives the same streams.
#[test]
fn test_no_terminal_stops_before_any_plugin() {
    let made = install_fake_plugin();
    let demo = Demo::new(&made);
    let root = demo.root();
    let out = run(
        &made,
        Path::new(RUST),
        root,
        &["keygen", "-out", "other.txt"],
    );
    assert_eq!(out.status.code(), Some(0), "keygen: {}", stderr(&out));
    let out = run(
        &made,
        Path::new(RUST),
        root,
        &["recipient", "-identity", "other.txt"],
    );
    let other = String::from_utf8(out.stdout).expect("UTF-8");
    let bundle = fs::read(root.join("bundle.txt")).expect("read the bundle");
    let cases: [(&str, Vec<&str>); 4] = [
        (
            "restore",
            vec![
                "restore",
                "-identity",
                "bundle.txt",
                "-in",
                "shards",
                "-out",
                "out.bin",
            ],
        ),
        (
            "verify",
            vec!["verify", "-identity", "bundle.txt", "-in", "shards"],
        ),
        (
            "bind",
            vec![
                "bind",
                "-bundle",
                "bundle.txt",
                "-add-recipient",
                other.trim_end(),
            ],
        ),
        (
            "split",
            vec![
                "split",
                "-identity",
                "bundle.txt",
                "-in",
                "secret.bin",
                "-out",
                "new",
            ],
        ),
    ];
    for (what, args) in cases {
        let mut stderrs = Vec::new();
        for binary in [Path::new(RUST), go_binary()] {
            let _ = fs::remove_dir(root.join("new"));
            let plugins = install_fake_plugin();
            let (code, out) = new_session::run_in_new_session(binary, &args, root, &plugins.env());
            assert_eq!(code, Some(1), "{what} {binary:?}: {out:?}");
            assert_eq!(stderr(&out), NO_PIN_TERMINAL, "{what} {binary:?}");
            assert!(out.stdout.is_empty(), "{what} {binary:?}");
            assert_eq!(unwraps(&plugins), 0, "{what} {binary:?}: an unwrap");
            if what == "split" {
                let entries = fs::read_dir(root.join("new"))
                    .expect("-out is made")
                    .count();
                assert_eq!(entries, 0, "{what} {binary:?}: split wrote a file");
                assert!(!plugins.pids().is_empty(), "{what}: no wrap");
            } else {
                assert!(plugins.pids().is_empty(), "{what} {binary:?}: a start");
            }
            assert_no_plugin_left(&plugins);
            stderrs.push(out.stderr);
        }
        assert_eq!(stderrs[0], stderrs[1], "{what}: the two binaries");
        assert!(!root.join("out.bin").exists(), "{what}");
        assert!(!root.join("out.bin.partial").exists(), "{what}");
        assert_eq!(
            fs::read(root.join("bundle.txt")).expect("read"),
            bundle,
            "{what}"
        );
    }
}

/// One case of the pin sites: the name of the bundle, the plugin name and
/// the mode of each stub, and the number of plugin attempts of the pin.
type PinCase = (&'static str, &'static [(&'static str, Mode)], usize);

// The pin sites of split and bind -add-recipient: a bundle whose plugin
// identities do not unwrap the pin gives the text of the Go binary, on a
// terminal. bind -add-recipient gives `identity bundle pin is corrupt: `
// and the diagnosis (Go set.go:510, unwrapPin), and the bundle and its
// .tmp do not change. split gives the error of the pin after the payload
// encryption and writes no shard and no manifest. This is also the port of
// Go TestBindAddRecipientUnusablePin with a plugin identity. Each plugin
// attempt of the pin is one start of the fake, in each binary, and a
// plugin that is not installed does not start. A file key
// of 17 bytes is not a case here: its text is a known difference.
#[test]
fn test_each_pin_site_failure_is_the_go_text() {
    let plugins = install_fake_plugin();
    let demo = Demo::new(&plugins);
    let root = demo.root();
    let out = run(
        &plugins,
        Path::new(RUST),
        root,
        &["keygen", "-out", "added.txt"],
    );
    assert_eq!(out.status.code(), Some(0), "keygen: {}", stderr(&out));
    let out = run(
        &plugins,
        Path::new(RUST),
        root,
        &["recipient", "-identity", "added.txt"],
    );
    let added = String::from_utf8(out.stdout).expect("UTF-8");
    let cases: [PinCase; 6] = [
        ("incorrect.txt", &[("envtest", Mode::IncorrectIdentity)], 1),
        ("fatal.txt", &[("envtest", Mode::Fatal)], 1),
        ("footer.txt", &[("envtest", Mode::DebugFooter)], 1),
        ("garbage.txt", &[("envgarbage", Mode::Ok)], 1),
        ("nosuch.txt", &[("nosuch", Mode::Ok)], 0),
        (
            "two.txt",
            &[
                ("envtest", Mode::Fatal),
                ("envtest", Mode::IncorrectIdentity),
            ],
            2,
        ),
    ];
    for (bundle, modes, attempts) in cases {
        let lines = demo.bundle_with(&plugins, bundle, modes);
        let original = fs::read(root.join(bundle)).expect("read the bundle");
        let bind = [
            "bind",
            "-bundle",
            bundle,
            "-add-recipient",
            added.trim_end(),
        ];
        let split = [
            "split",
            "-identity",
            bundle,
            "-in",
            "secret.bin",
            "-out",
            "failed",
        ];
        // split wraps the payload to the recorded plugin recipient before
        // the pin: one more start of the fake, in recipient-v1.
        for (site, args, prefix, wraps) in [
            ("bind", &bind[..], "identity bundle pin is corrupt: ", 0),
            ("split", &split[..], "identity bundle pin", 1),
        ] {
            let mut runs = Vec::new();
            for binary in [go_binary(), Path::new(RUST)] {
                let _ = fs::remove_dir(root.join("failed"));
                let before = plugins.invocations().len();
                let run = run_on_a_terminal(&plugins, binary, root, args);
                let what = format!("{site} {bundle} {binary:?}");
                assert_eq!(run.code, 1, "{what}: {}", run.stderr);
                let starts = plugins.invocations().len() - before;
                assert_eq!(starts, attempts + wraps, "{what}: the starts");
                assert_eq!(
                    fs::read(root.join(bundle)).expect("read the bundle"),
                    original,
                    "{what}: the bundle changed"
                );
                assert!(
                    !root.join(format!("{bundle}.tmp")).exists(),
                    "{what}: a .tmp is left"
                );
                if site == "split" {
                    let entries = fs::read_dir(root.join("failed"))
                        .expect("-out is made")
                        .count();
                    assert_eq!(entries, 0, "{what}: split wrote a file");
                }
                runs.push(run);
            }
            let (go, rust) = (&runs[0], &runs[1]);
            assert_eq!(rust.stderr, go.stderr, "{site} {bundle}");
            assert_eq!(rust.stdout, go.stdout, "{site} {bundle}");
            assert!(
                rust.stderr.starts_with(prefix),
                "{site} {bundle}: {}",
                rust.stderr
            );
            assert_no_identity_text(&[&rust.stderr, &go.stderr], &lines);
        }
    }
    let _ = fs::remove_dir(root.join("failed"));
    assert_no_plugin_left(&plugins);
}

// TestResolvedPluginPathOnStderr: a plugin identity alone on a v1 set. The
// run fails with exit code 1 before any plugin starts, because a v1
// manifest needs an X25519 scalar. stderr names the absolute path of the
// plugin one time, in `using <path>`, as the Go binary does.
#[test]
fn test_resolved_plugin_path_on_stderr() {
    let plugins = install_fake_plugin();
    let dir = ScratchDir::new("envelope-plugin-path");
    let root = dir.root();
    let rust = Path::new(RUST);
    let out = run(&plugins, rust, root, &["keygen", "-out", "paper.txt"]);
    assert_eq!(out.status.code(), Some(0), "keygen: {}", stderr(&out));
    fs::write(root.join("secret.bin"), payload()).expect("write the input");
    let out = run(
        &plugins,
        rust,
        root,
        &[
            "split",
            "-identity",
            "paper.txt",
            "-in",
            "secret.bin",
            "-out",
            "shards",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "split: {}", stderr(&out));
    fs::write(
        root.join("plugin.txt"),
        format!("{}\n", identity("envtest", Mode::Ok)),
    )
    .expect("write the stub");
    let args = [
        "restore",
        "-identity",
        "plugin.txt",
        "-in",
        "shards",
        "-out",
        "out.bin",
    ];
    let want = plugins.path("envtest");
    assert!(want.is_absolute(), "{want:?}");
    let mut stderrs = Vec::new();
    for binary in [rust, go_binary()] {
        let out = run_on_a_terminal(&plugins, binary, root, &args);
        assert_eq!(out.code, 1, "{binary:?}: {}", out.stderr);
        let path = want.to_string_lossy();
        assert_eq!(out.stderr.matches(&*path).count(), 1, "{}", out.stderr);
        assert!(
            out.stderr.starts_with(&format!("using {path}\n")),
            "{}",
            out.stderr
        );
        assert!(!root.join("out.bin").exists());
        assert!(!root.join("out.bin.partial").exists());
        stderrs.push(out.stderr);
    }
    assert_eq!(stderrs[0], stderrs[1], "the stderr of the two binaries");
    assert!(plugins.invocations().is_empty(), "a lookup is not a start");
}

// Go exec.LookPath cleans the path of a hit with filepath.Join. Thus an
// entry of PATH with `//`, `.`, a `..` after a directory that does not
// exist, and a slash at the end gives the clean path in `using <path>`. The
// two binaries give the same stderr, byte for byte.
#[test]
fn test_using_line_has_the_clean_path_of_a_non_canonical_entry() {
    let plugins = install_fake_plugin();
    let dir = ScratchDir::new("envelope-plugin-clean-path");
    let root = dir.root();
    let rust = Path::new(RUST);
    let out = run(&plugins, rust, root, &["keygen", "-out", "paper.txt"]);
    assert_eq!(out.status.code(), Some(0), "keygen: {}", stderr(&out));
    fs::write(root.join("secret.bin"), payload()).expect("write the input");
    let split = [
        "split",
        "-identity",
        "paper.txt",
        "-in",
        "secret.bin",
        "-out",
        "shards",
    ];
    let out = run(&plugins, rust, root, &split);
    assert_eq!(out.status.code(), Some(0), "split: {}", stderr(&out));
    fs::write(
        root.join("plugin.txt"),
        format!("{}\n", identity("envtest", Mode::Ok)),
    )
    .expect("write the stub");
    let mut entry = plugins.dir().as_os_str().to_owned();
    entry.push("//./missing/../");
    let args = [
        "restore",
        "-identity",
        "plugin.txt",
        "-in",
        "shards",
        "-out",
        "out.bin",
    ];
    let want = format!("using {}\n", plugins.path("envtest").display());
    let mut stderrs = Vec::new();
    for binary in [rust, go_binary()] {
        let out = run_on_a_terminal_with_path(&plugins, binary, root, &args, &entry);
        assert_eq!(out.code, 1, "{binary:?}: {}", out.stderr);
        assert!(out.stderr.starts_with(&want), "{binary:?}: {}", out.stderr);
        stderrs.push(out.stderr);
    }
    assert_eq!(stderrs[0], stderrs[1], "the stderr of the two binaries");
}

/// Writes the manifest at `path` again: the same plaintext in a new age file
/// to the plugin recipient of the stub. The fields and the MAC do not
/// change, so the two blobs are two copies of one manifest. The plugin gets
/// the environment of this process, so it writes no log. Go `resealV2`.
fn reseal(plugins: &FakePlugins, path: &Path) {
    use std::io::{Read as _, Write as _};
    use std::sync::Arc;

    use envelope::plugin_process::ProcessTransport;
    use envelope_age::plugin::{NoUi, PluginIdentity, PluginRecipient, Transport};

    let transport: Arc<dyn Transport> = Arc::new(ProcessTransport::with_search_path(
        plugins.dir().as_os_str(),
    ));
    let blob = fs::read(path).expect("read the manifest");
    let stub = PluginIdentity::new(
        &identity("envtest", Mode::Ok),
        Arc::clone(&transport),
        Arc::new(NoUi),
    )
    .expect("the stub");
    let mut plain = Vec::new();
    envelope_age::decrypt(&blob[..], &stub)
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

// Go pinMACKey keeps a failed unwrap of the pin for the run
// (key/set.go:466-474). The bundle gets the pin of another bundle, so the
// stub finds no stanza in the pin, but each manifest copy still opens with
// the stub. Two directories hold two different copies of the manifest, and
// each copy needs the MAC key of the pin. Each binary starts the plugin
// three times in identity-v1: one time for each copy and one time for the
// pin. The exit code and the stderr of the two binaries are the same.
#[test]
fn test_a_pin_that_fails_is_unwrapped_one_time_as_in_go() {
    let plugins = install_fake_plugin();
    let demo = Demo::new(&plugins);
    let root = demo.root();
    let rust = Path::new(RUST);
    let out = run(&plugins, rust, root, &["keygen", "-out", "foreign.txt"]);
    assert_eq!(out.status.code(), Some(0), "keygen: {}", stderr(&out));
    let out = run(
        &plugins,
        rust,
        root,
        &["recipient", "-identity", "foreign.txt"],
    );
    let foreign = String::from_utf8(out.stdout).expect("UTF-8");
    let bind = [
        "bind",
        "-identity",
        "foreign.txt",
        "-recipient",
        foreign.trim_end(),
        "-out",
        "foreign-bundle.txt",
    ];
    let out = run(&plugins, rust, root, &bind);
    assert_eq!(out.status.code(), Some(0), "bind: {}", stderr(&out));
    let pin_line = |name: &str| -> String {
        fs::read_to_string(root.join(name))
            .expect("read a bundle")
            .lines()
            .find(|line| line.starts_with("# envelope-pin: "))
            .expect("a pin line")
            .to_owned()
    };
    let (ours, theirs) = (pin_line("bundle.txt"), pin_line("foreign-bundle.txt"));
    let text = fs::read_to_string(root.join("bundle.txt")).expect("read the bundle");
    assert_eq!(text.matches(&ours).count(), 1, "{text}");
    fs::write(root.join("foreign-pin.txt"), text.replace(&ours, &theirs))
        .expect("write the bundle");
    let copy = root.join("copy");
    fs::create_dir(&copy).expect("create a directory");
    for entry in fs::read_dir(root.join("shards")).expect("read the shards") {
        let entry = entry.expect("an entry");
        fs::copy(entry.path(), copy.join(entry.file_name())).expect("copy");
    }
    reseal(&plugins, &copy.join("manifest.age"));

    let args = [
        "verify",
        "-identity",
        "foreign-pin.txt",
        "-in",
        "shards",
        "-in",
        "copy",
    ];
    let mut runs = Vec::new();
    for binary in [rust, go_binary()] {
        let before = unwraps(&plugins);
        let out = run_on_a_terminal(&plugins, binary, root, &args);
        assert_ne!(out.code, 0, "{binary:?}: {}", out.stderr);
        assert!(
            out.stderr
                .contains("envtest plugin: incorrect identity for recipient block"),
            "{binary:?}: {}",
            out.stderr
        );
        assert_eq!(
            unwraps(&plugins) - before,
            3,
            "{binary:?}: two copies and one pin: {}",
            out.stderr
        );
        runs.push((out.code, out.stdout, out.stderr));
    }
    assert_eq!(runs[0], runs[1], "the runs of the two binaries");
    assert_no_plugin_left(&plugins);
}
