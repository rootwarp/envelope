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
//! The diagnoses of both binaries are the same for each mode of the fake.
//! The Go binary stops with no terminal before a plugin starts, so the Go
//! runs of these tests get a pseudo-terminal from script(1). The Rust binary
//! has no terminal check yet. Before a plugin starts, the Go binary prints
//! `using <path>` and the budget line on stderr. The Rust binary does not
//! print them yet, so the comparison removes these two lines from the Go
//! stderr (known-differences.md).
//!
//! Run these tests with `cargo test -p envelope --features fakeplugin`.

#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod common;
#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod fakeplugin;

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

/// The exit code and the stderr of a run under script(1).
struct TerminalRun {
    code: i32,
    stderr: String,
}

/// Runs `binary` with `args` in `dir` under script(1), which gives the run a
/// pseudo-terminal, with the fake plugins on `PATH`. The stderr of the
/// binary goes to a file, so it does not mix with the output of the
/// terminal. stdin stays open until the end, so script(1) sees no early end
/// of the input.
#[expect(
    clippy::disallowed_types,
    reason = "a test runs the Go binary under script(1)"
)]
fn run_on_a_terminal(
    plugins: &FakePlugins,
    binary: &Path,
    dir: &Path,
    args: &[&str],
) -> TerminalRun {
    let err = dir.join("terminal.err");
    let code = dir.join("terminal.code");
    let mut line = quote(binary.as_os_str().to_str().expect("a UTF-8 path"));
    for arg in args {
        line.push(' ');
        line.push_str(&quote(arg));
    }
    let body = format!(
        "{line} 2>{}\necho $? >{}\n",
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
    let code = fs::read_to_string(&code).expect("the exit code of the binary");
    let stderr = fs::read_to_string(&err).expect("the stderr of the binary");
    TerminalRun {
        code: code.trim().parse().expect("an exit code"),
        stderr,
    }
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
        let out = run(
            plugins,
            rust,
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
        assert_eq!(out.status.code(), Some(0), "split: {}", stderr(&out));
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
// manifest, the pin and the payload. No stream holds the identity line.
#[test]
fn test_restore_and_verify_through_the_plugin() {
    let plugins = install_fake_plugin();
    let demo = Demo::new(&plugins);
    let root = demo.root();
    assert_eq!(unwraps(&plugins), 1, "split unwraps the pin one time");

    let out = run(
        &plugins,
        Path::new(RUST),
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
    assert_eq!(out.status.code(), Some(0), "restore: {}", stderr(&out));
    assert_eq!(stderr(&out), "restored 3000 bytes to restored.bin\n");
    assert!(out.stdout.is_empty());
    assert!(
        fs::read(root.join("restored.bin")).expect("read") == payload(),
        "the restored file differs"
    );
    assert_eq!(unwraps(&plugins), 4, "restore unwraps three times");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_no_identity_text(&[&stdout, &stderr(&out)], std::slice::from_ref(&demo.stub));

    let out = run(
        &plugins,
        Path::new(RUST),
        root,
        &["verify", "-identity", "bundle.txt", "-in", "shards"],
    );
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!(
        out.status.code(),
        Some(0),
        "verify: {}{stdout}",
        stderr(&out)
    );
    assert!(stdout.contains("payload ok: 3000 bytes"), "{stdout}");
    assert!(stdout.ends_with("healthy\n"), "{stdout}");
    assert_eq!(unwraps(&plugins), 7, "verify unwraps three times");
    assert_no_identity_text(&[&stdout, &stderr(&out)], std::slice::from_ref(&demo.stub));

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
    // wraps the seed to the recorded plugin recipient one time.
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
    let out = run(
        &plugins,
        Path::new(RUST),
        root,
        &[
            "bind",
            "-bundle",
            "bundle.txt",
            "-add-recipient",
            new.trim_end(),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "bind: {}", stderr(&out));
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

// The committed Go fixture restores and verifies through the Rust fake as
// envfixture, with the bundle alone.
#[test]
fn test_go_fixture_restores_through_the_rust_fake() {
    let plugins = install_fake_plugin();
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
    let out = run(
        &plugins,
        Path::new(RUST),
        dir.root(),
        &[
            "restore",
            "-identity",
            "bundle.txt",
            "-in",
            ".",
            "-out",
            "out.bin",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "restore: {}", stderr(&out));
    assert_eq!(stderr(&out), "restored 3000 bytes to out.bin\n");
    let want = fs::read_to_string(fixture.join("payload.sha256")).expect("the digest");
    let got = sha256_hex(&fs::read(dir.root().join("out.bin")).expect("read"));
    assert_eq!(got, want.split_whitespace().next().expect("a digest"));
    assert_eq!(unwraps(&plugins), 3);
    let invocations = plugins.invocations();
    assert!(
        invocations
            .iter()
            .all(|path| Path::new(path) == plugins.path("envfixture")),
        "{invocations:?}"
    );

    let out = run(
        &plugins,
        Path::new(RUST),
        dir.root(),
        &["verify", "-identity", "bundle.txt", "-in", "."],
    );
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!(out.status.code(), Some(0), "verify: {}", stderr(&out));
    assert!(stdout.ends_with("healthy\n"), "{stdout}");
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

/// The stderr of the Go binary with the lines that the Rust binary does not
/// print yet: `using <path>` and the budget line.
fn without_plugin_notices(text: &str) -> String {
    text.split_inclusive('\n')
        .filter(|line| !line.starts_with("using ") && !line.starts_with("this run needs "))
        .collect()
}

// The acceptance criterion: each diagnosis text of the Rust binary is the
// text of the Go binary, byte for byte, for each mode of the fake that
// needs no user: a plugin that finds no stanza, a plugin that fails, a
// plugin error with a debug footer, a plugin that does not speak the
// protocol, a plugin that is not installed, and two identities in one
// bundle. The exit code is the same, and no stream holds an identity line.
// A file key of 17 bytes is the one known difference: the Go text is the
// age text of the header MAC check, and the Rust text is the malformed age
// file (known-differences.md).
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
        let rust = run(&plugins, Path::new(RUST), root, &args);
        let _ = fs::remove_file(root.join("out.bin"));
        let rust_stderr = stderr(&rust);
        assert_eq!(rust.status.code(), Some(go.code), "{bundle}: {rust_stderr}");
        if bundle == "long-key.txt" {
            // The header MAC check fails for a key that is not 16 bytes.
            let manifest = "shards/manifest.age";
            assert_eq!(rust_stderr, format!("malformed age file: {manifest}\n"));
            assert_eq!(
                without_plugin_notices(&go.stderr),
                format!("bad header MAC: {manifest}\n")
            );
        } else {
            assert_eq!(rust_stderr, without_plugin_notices(&go.stderr), "{bundle}");
        }
        assert!(!rust_stderr.contains("using "), "{bundle}");
        assert_no_identity_text(&[&rust_stderr, &go.stderr], &lines);
        assert!(!root.join("out.bin.partial").exists(), "{bundle}");
    }
    assert_no_plugin_left(&plugins);
}
