//! `AGEDEBUG=plugin` of the binary, against the fake age plugin.
//!
//! The Go sources are `runErrApp` of `cmd/envelope/main.go` and
//! `openClientConnection` of `plugin/client.go` of `filippo.io/age` v1.3.1.
//! With the exact value `plugin`, each command except `-version` writes the
//! warning first on stderr, before any plugin starts. Then each plugin gets
//! the stderr of Envelope, and the protocol in the two directions goes to
//! stderr. That copy holds the PIN and the file key. With no value or with
//! another value, no warning and no byte of the protocol goes to stderr.
//!
//! Run these tests with `cargo test -p envelope --features fakeplugin`.

#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod common;
#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod fakeplugin;
#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod new_session;

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};

use common::ScratchDir;
use fakeplugin::{FakePlugins, Mode, identity, install_fake_plugin, recipient};

/// The Rust binary.
const RUST: &str = env!("CARGO_BIN_EXE_envelope");

/// The warning line of Go `ageDebugPluginWarning`.
const WARNING: &str = "AGEDEBUG=plugin is set; this is unsafe with a real secret because it writes the PIN to stderr\n";

#[test]
fn new_session_helper() {
    new_session::helper();
}

/// The Go binary of this tree. The first call builds it from the Go module
/// in `legacy/` into the temporary directory of the target.
#[expect(clippy::disallowed_types, reason = "a test builds the Go binary")]
fn go_binary() -> &'static Path {
    static GO: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    GO.get_or_init(|| {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("envelope-go-plugin-agedebug");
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

/// Runs `binary` with `args` in `dir`, with the fake plugins on `PATH`,
/// `AGEDEBUG` set to `agedebug` (or not set for `None`) and stdin from
/// `/dev/null`.
#[expect(
    clippy::disallowed_types,
    reason = "a test runs the binaries with the fake plugin"
)]
fn run(
    plugins: &FakePlugins,
    binary: &Path,
    dir: &Path,
    args: &[&str],
    agedebug: Option<&str>,
) -> Output {
    let mut command = std::process::Command::new(binary);
    plugins.apply(&mut command);
    if let Some(value) = agedebug {
        command.env("AGEDEBUG", value);
    }
    command
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .expect("run the binary")
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).expect("UTF-8 stderr")
}

/// Copies `fixtures/geometry/3-5` into `root`: `shards/` and the identity
/// `id.txt`.
fn copy_geometry(root: &Path) {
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
    let data = fs::read_to_string(fixture.join("identity.bech32data")).expect("read");
    let prefix = format!("{}{}", "AGE-SECRET-KEY-", 1);
    fs::write(
        root.join("id.txt"),
        format!("{prefix}{}\n", data.trim_end()),
    )
    .expect("write the identity");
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

// Go TestAGEDEBUGPluginWarning. A restore with a native identity: with no
// AGEDEBUG, stderr has no warning. With AGEDEBUG=plugin, the warning is the
// first line, and the rest of stderr is the stderr of the run with no
// AGEDEBUG. A restore with a plugin identity and no terminal: the warning
// is the first line, and no plugin starts. The stderr of the Go binary of
// this tree is the same, byte for byte, also for a usage error.
#[test]
fn test_agedebug_warning_is_the_first_line_before_any_plugin() {
    let plugins = install_fake_plugin();
    let dir = ScratchDir::new("envelope-agedebug");
    let root = dir.root();
    copy_geometry(root);
    let restore = |out: &'static str| {
        [
            "restore",
            "-identity",
            "id.txt",
            "-in",
            "shards",
            "-out",
            out,
        ]
    };
    let plain = run(&plugins, Path::new(RUST), root, &restore("a.bin"), None);
    assert_eq!(plain.status.code(), Some(0), "{}", stderr(&plain));
    assert!(!stderr(&plain).contains("AGEDEBUG"), "{}", stderr(&plain));
    for (binary, out) in [(Path::new(RUST), "b.bin"), (go_binary(), "c.bin")] {
        let debug = run(&plugins, binary, root, &restore(out), Some("plugin"));
        assert_eq!(
            debug.status.code(),
            Some(0),
            "{binary:?}: {}",
            stderr(&debug)
        );
        let text = stderr(&debug);
        let rest = text
            .strip_prefix(WARNING)
            .unwrap_or_else(|| panic!("{binary:?}: no warning first: {text:?}"));
        assert_eq!(rest, stderr(&plain).replace("a.bin", out), "{binary:?}");
    }
    // A usage error: the warning, then the usage text, in each binary.
    let rust = run(&plugins, Path::new(RUST), root, &["keygen"], Some("plugin"));
    let go = run(&plugins, go_binary(), root, &["keygen"], Some("plugin"));
    assert_eq!(rust.status.code(), Some(2));
    assert!(stderr(&rust).starts_with(WARNING), "{}", stderr(&rust));
    assert_eq!(
        (rust.status.code(), stderr(&rust)),
        (go.status.code(), stderr(&go))
    );

    fs::write(
        root.join("stub.txt"),
        format!("{}\n", identity("envtest", Mode::Pin)),
    )
    .expect("write the stub");
    let args = [
        "restore",
        "-identity",
        "stub.txt",
        "-in",
        "shards",
        "-out",
        "no.bin",
    ];
    let mut env = plugins.env();
    env.push(("AGEDEBUG", OsString::from("plugin")));
    let (code, out) = new_session::run_in_new_session(Path::new(RUST), &args, root, &env);
    assert_eq!(code, Some(1), "{out:?}");
    let text = stderr(&out);
    assert!(text.starts_with(WARNING), "{text:?}");
    assert!(
        text.ends_with("this identity needs a PIN and there is no terminal to ask on\n"),
        "{text:?}"
    );
    assert!(plugins.invocations().is_empty(), "a plugin started");
    assert!(!root.join("no.bin").exists());
}

// The copy of the protocol: a bind wraps the pin to a plugin recipient, so
// the plugin starts with no terminal. With AGEDEBUG=plugin, stderr has the
// warning first. Then it has the commands of the client (`add-recipient`
// with the recipient, `wrap-file-key`, `done`) and the commands of the
// plugin (`recipient-stanza 0 envtest`, `done`). With no AGEDEBUG and with
// each other value, stderr has none of these bytes. No plugin is alive
// after the runs.
#[test]
fn test_agedebug_plugin_copies_the_protocol_and_no_other_value_does() {
    let plugins = install_fake_plugin();
    let dir = ScratchDir::new("envelope-agedebug");
    let root = dir.root();
    fs::write(
        root.join("stub.txt"),
        format!("{}\n", identity("envtest", Mode::Pin)),
    )
    .expect("write the stub");
    let plugin = recipient("envtest", Mode::Ok);
    let bind = |out: &'static str| {
        [
            "bind",
            "-identity",
            "stub.txt",
            "-recipient",
            plugin.as_str(),
            "-out",
            out,
        ]
    };
    let out = run(
        &plugins,
        Path::new(RUST),
        root,
        &bind("debug.txt"),
        Some("plugin"),
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stderr(&out);
    let rest = text
        .strip_prefix(WARNING)
        .unwrap_or_else(|| panic!("no warning first: {text:?}"));
    for line in [
        format!("-> add-recipient {plugin}\n"),
        "-> wrap-file-key\n".to_owned(),
        "-> recipient-stanza 0 envtest\n".to_owned(),
        "-> done\n".to_owned(),
    ] {
        assert!(rest.contains(&line), "{line:?} is not in {rest:?}");
    }
    assert!(!rest.contains("AGEDEBUG"), "{rest:?}");
    for (value, out) in [
        (None, "none.txt"),
        (Some("1"), "one.txt"),
        (Some("Plugin"), "upper.txt"),
        (Some("plugin "), "space.txt"),
        (Some(""), "empty.txt"),
    ] {
        let run = run(&plugins, Path::new(RUST), root, &bind(out), value);
        assert_eq!(run.status.code(), Some(0), "{value:?}: {}", stderr(&run));
        assert_eq!(stderr(&run), "", "{value:?}");
    }
    assert_eq!(plugins.invocations().len(), 6);
    assert_no_plugin_left(&plugins);
}

// -version writes no warning with AGEDEBUG=plugin, as in Go.
#[test]
fn test_agedebug_version_has_no_warning() {
    let plugins = install_fake_plugin();
    let dir = ScratchDir::new("envelope-agedebug");
    let out = run(
        &plugins,
        Path::new(RUST),
        dir.root(),
        &["-version"],
        Some("plugin"),
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stderr(&out), "");
}
