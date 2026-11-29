//! `bind` and `split` of the binary with plugin recipients, against the
//! fake age plugin.
//!
//! The demo of the phase, with the fake plugin as the plugin of the
//! recipient:
//!
//!     envelope keygen -out paper.txt
//!     envelope bind    -identity stub.txt -identity paper.txt \
//!                      -recipient age1envtest1... -recipient <paper> -out bundle.txt
//!     envelope split   -identity bundle.txt -in secret.bin -out shards/
//!     envelope restore -identity bundle.txt -in shards/ -out restored.bin
//!
//! The pin and the payload are wrapped through the plugin, and the paper
//! line of the bundle opens them. Each run gets the plugin directory as its
//! full `PATH` ([`FakePlugins::apply`]). The texts of the Go binary of this
//! tree are the expected texts: a test runs both binaries on the same input
//! with the same fake.
//!
//! Run these tests with `cargo test -p envelope --features fakeplugin`.

#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod common;
#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod fakeplugin;

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

use common::ScratchDir;
use fakeplugin::{FakePlugins, Mode, identity, install_fake_plugin, recipient};

/// The Rust binary.
const RUST: &str = env!("CARGO_BIN_EXE_envelope");

/// The Go binary of this tree. The first call builds it from the Go module
/// in `legacy/` into the temporary directory of the target. The name is
/// not the name of the acceptance tests, because the two test binaries can
/// run at the same time.
#[expect(clippy::disallowed_types, reason = "a test builds the Go binary")]
fn go_binary() -> &'static Path {
    static GO: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    GO.get_or_init(|| {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("envelope-go-plugin-encrypt");
        let out = std::process::Command::new("go")
            .args([OsStr::new("build"), OsStr::new("-o"), path.as_os_str()])
            .arg("./cmd/envelope")
            .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../legacy"))
            .stdin(std::process::Stdio::null())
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
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run the binary")
}

/// Runs `binary` with `args` in `dir`, with an empty directory as its full
/// `PATH`: no plugin can start.
#[expect(
    clippy::disallowed_types,
    reason = "a test runs the binaries with no plugin"
)]
fn run_with_no_plugin(binary: &Path, dir: &Path, args: &[&str]) -> Output {
    let empty = dir.join("empty-path");
    fs::create_dir_all(&empty).expect("create the empty PATH directory");
    std::process::Command::new(binary)
        .env("PATH", &empty)
        .env_remove("AGEDEBUG")
        .args(args)
        .current_dir(dir)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run the binary")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Asserts the exit code and the two streams of `out`.
fn assert_streams(out: &Output, code: i32, stdout: &str, stderr_text: &str, what: &str) {
    assert_eq!(out.status.code(), Some(code), "{what}: {}", stderr(out));
    assert_eq!(String::from_utf8_lossy(&out.stdout), stdout, "{what}");
    assert_eq!(stderr(out), stderr_text, "{what}");
}

/// A scratch directory with the plugin stub `stub.txt` of the fake plugin
/// `envtest` (mode OK) and the paper identity `paper.txt`, which the binary
/// `binary` makes.
struct Demo {
    dir: ScratchDir,
    paper: String,
}

impl Demo {
    fn new(plugins: &FakePlugins, binary: &Path) -> Demo {
        let dir = ScratchDir::new("envelope-plugin-encrypt");
        let root = dir.root();
        fs::write(
            root.join("stub.txt"),
            format!("{}\n", identity("envtest", Mode::Ok)),
        )
        .expect("write the stub");
        let out = run(plugins, binary, root, &["keygen", "-out", "paper.txt"]);
        assert_streams(&out, 0, "", "", "keygen");
        let out = run(
            plugins,
            binary,
            root,
            &["recipient", "-identity", "paper.txt"],
        );
        assert_eq!(out.status.code(), Some(0), "recipient: {}", stderr(&out));
        let paper = String::from_utf8(out.stdout)
            .expect("UTF-8")
            .trim_end()
            .to_owned();
        fs::write(root.join("secret.bin"), payload()).expect("write the input");
        Demo { dir, paper }
    }

    fn root(&self) -> &Path {
        self.dir.root()
    }
}

/// The input of each split: 3000 bytes that do not repeat in a short
/// period.
fn payload() -> Vec<u8> {
    let mut state: u32 = 0x1234_5678;
    (0..3000)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_le_bytes()[0]
        })
        .collect()
}

/// Tells if the age header at the start of `file` has a stanza line of
/// the type `tag`.
fn header_has_stanza(file: &Path, tag: &str) -> bool {
    let bytes = fs::read(file).expect("read the age file");
    let end = bytes
        .windows(4)
        .position(|w| w == b"\n---")
        .expect("a MAC line");
    String::from_utf8_lossy(&bytes[..end])
        .lines()
        .any(|line| line == format!("-> {tag}"))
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

// The demo of the phase. bind wraps the pin through the plugin, and split
// wraps the payload and the manifest through the plugin: one start for each
// wrap, each through the process transport of the binary, each in
// recipient-v1 with add-recipient and no add-identity. The paper line of
// the bundle opens the set, and restore starts no plugin.
#[test]
fn test_bind_split_restore_with_the_fake_plugin() {
    let plugins = install_fake_plugin();
    let demo = Demo::new(&plugins, Path::new(RUST));
    let root = demo.root();
    let plugin = recipient("envtest", Mode::Ok);

    let out = run(
        &plugins,
        Path::new(RUST),
        root,
        &[
            "bind",
            "-identity",
            "stub.txt",
            "-identity",
            "paper.txt",
            "-recipient",
            &plugin,
            "-recipient",
            &demo.paper,
            "-out",
            "bundle.txt",
        ],
    );
    assert_streams(&out, 0, "", "", "bind");
    assert_eq!(
        plugins.invocations().len(),
        1,
        "bind starts the plugin once"
    );

    let out = run(
        &plugins,
        Path::new(RUST),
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
    let text = stderr(&out);
    assert!(text.starts_with("encrypted "), "{text}");
    assert!(
        text.ends_with("bytes\nwrote 5 shards to shards\n"),
        "{text}"
    );
    let invocations = plugins.invocations();
    assert_eq!(invocations.len(), 3, "split starts the plugin twice");
    let installed = plugins.path("envtest");
    assert!(
        invocations.iter().all(|path| Path::new(path) == installed),
        "{invocations:?}"
    );
    assert!(header_has_stanza(
        &root.join("shards/manifest.age"),
        "envtest"
    ));
    assert!(header_has_stanza(&root.join("shards/shard-00"), "envtest"));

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
    assert!(
        fs::read(root.join("restored.bin")).expect("read") == payload(),
        "the restored file differs"
    );
    assert_eq!(plugins.invocations().len(), 3, "restore started a plugin");

    let log = plugins.protocol_log();
    assert_eq!(log, vec!["recipient-v1 add-recipient"; 3], "{log:?}");
    assert_no_plugin_left(&plugins);
}

/// Binds a bundle of the paper identity alone, to the paper recipient.
fn paper_bundle(plugins: &FakePlugins, binary: &Path, demo: &Demo) {
    let out = run(
        plugins,
        binary,
        demo.root(),
        &[
            "bind",
            "-identity",
            "paper.txt",
            "-recipient",
            &demo.paper,
            "-out",
            "paper-bundle.txt",
        ],
    );
    assert_streams(&out, 0, "", "", "bind of the paper bundle");
}

/// Runs the same command with each binary in its own directory, and gives
/// the two results: Rust, then Go.
fn both(plugins: &FakePlugins, args: impl Fn(&Demo) -> Vec<String>) -> (Output, Output) {
    let mut outs = Vec::new();
    for binary in [Path::new(RUST), go_binary()] {
        let demo = Demo::new(plugins, binary);
        paper_bundle(plugins, binary, &demo);
        let args = args(&demo);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        outs.push(run(plugins, binary, demo.root(), &args));
    }
    let go = outs.pop().expect("the Go result");
    let rust = outs.pop().expect("the Rust result");
    (rust, go)
}

fn split_args(recipients: &[&str]) -> Vec<String> {
    let mut args: Vec<String> = ["split", "-identity", "paper-bundle.txt"]
        .map(str::to_owned)
        .to_vec();
    for r in recipients {
        args.push("-recipient".to_owned());
        args.push((*r).to_owned());
    }
    args.extend(["-in", "secret.bin", "-out", "shards"].map(str::to_owned));
    args
}

/// The warning of Go `solePluginWarningFmt` for `recipient`, as a literal of
/// `internal/pipeline/split.go`.
fn sole_warning(recipient: &str) -> String {
    format!(
        "only one recipient ({recipient}): if that key is lost, reset or replaced by a \
         firmware recall, this payload is gone. `envelope bind -add-recipient` adds a recovery \
         recipient, but only for future splits.\n"
    )
}

// A split to one plugin recipient: both binaries give the same stderr,
// byte for byte. It starts with the sole-recipient warning and the
// disjoint warning, and the split succeeds.
#[test]
fn test_sole_plugin_warning_is_the_go_text() {
    let plugins = install_fake_plugin();
    let plugin = recipient("envtest", Mode::Ok);
    let (rust, go) = both(&plugins, |_| split_args(&[&plugin]));
    assert_eq!(go.status.code(), Some(0), "go: {}", stderr(&go));
    assert_streams(&rust, 0, "", &stderr(&go), "split to one plugin");
    let disjoint = "recipient set shares no string with the bundle; a bundle identity will not \
                    restore this payload\n";
    assert!(
        stderr(&rust).starts_with(&format!("{}{disjoint}encrypted ", sole_warning(&plugin))),
        "{}",
        stderr(&rust)
    );
    assert_no_plugin_left(&plugins);
}

// The Labels mode of the fake with a native recipient: both binaries give
// the label error of age with the same text and exit code.
#[test]
fn test_labelled_plugin_with_a_native_recipient_is_the_go_error() {
    let plugins = install_fake_plugin();
    let plugin = recipient("envtest", Mode::Labels);
    let (rust, go) = both(&plugins, |demo| split_args(&[&plugin, &demo.paper]));
    assert_eq!(go.status.code(), Some(1), "go: {}", stderr(&go));
    assert_streams(&rust, 1, "", &stderr(&go), "split with a labelled plugin");
    assert_eq!(
        stderr(&rust),
        "incompatible recipients: [\"envelope-exclusive\"] and [] can't be mixed\n"
    );
}

/// The hybrid recipient string of `fixtures/v2-hybrid`.
fn hybrid_recipient() -> String {
    fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/v2-hybrid/pq.recipient.txt"),
    )
    .expect("read the hybrid recipient")
    .trim_end()
    .to_owned()
}

// A -recipient set of a plugin, then an X25519 and a hybrid recipient: both
// binaries wrap in list order and give the same stderr and exit code. A
// plugin that is not on PATH fails at #0, and the labels of a plugin at #0
// come before the mix of the natives.
#[test]
fn test_mixed_set_with_a_plugin_first_is_the_go_error() {
    let plugins = install_fake_plugin();
    let hybrid = hybrid_recipient();
    let rows = [
        (
            recipient("envnone", Mode::Ok),
            "failed to wrap key for recipient #0: envnone plugin: couldn't start plugin: \
             \"envnone\" plugin not found: exec: \"age-plugin-envnone\": executable file not \
             found in $PATH\n",
        ),
        (
            recipient("envtest", Mode::Labels),
            "incompatible recipients: [\"envelope-exclusive\"] and [] can't be mixed\n",
        ),
    ];
    for (plugin, want) in rows {
        let (rust, go) = both(&plugins, |demo| {
            split_args(&[&plugin, &demo.paper, &hybrid])
        });
        assert_eq!(go.status.code(), Some(1), "go: {}", stderr(&go));
        assert_streams(&rust, 1, "", &stderr(&go), "split with a plugin first");
        assert_eq!(stderr(&rust), want);
    }
    assert_no_plugin_left(&plugins);
}

// With no plugin on PATH, bind and split fail at the wrap with the Go text
// of the plugin client, exit code 1. bind writes no bundle. split leaves
// an empty -out with mode 0700, as Go does.
#[test]
fn test_missing_plugin_gives_the_go_text() {
    let plugins = install_fake_plugin();
    let plugin = recipient("envtest", Mode::Ok);
    let mut results = Vec::new();
    for binary in [Path::new(RUST), go_binary()] {
        let demo = Demo::new(&plugins, binary);
        paper_bundle(&plugins, binary, &demo);
        let root = demo.root();
        let bind = run_with_no_plugin(
            binary,
            root,
            &[
                "bind",
                "-identity",
                "stub.txt",
                "-recipient",
                &plugin,
                "-out",
                "bundle.txt",
            ],
        );
        assert!(!root.join("bundle.txt").exists(), "a bundle was written");
        let args = split_args(&[&plugin, &demo.paper]);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let split = run_with_no_plugin(binary, root, &args);
        let entries = fs::read_dir(root.join("shards"))
            .expect("-out is made")
            .count();
        assert_eq!(entries, 0, "a file in -out");
        results.push((bind, split));
    }
    let (go_bind, go_split) = results.pop().expect("Go");
    let (rust_bind, rust_split) = results.pop().expect("Rust");
    let want = "failed to wrap key for recipient #0: envtest plugin: couldn't start plugin: \
                \"envtest\" plugin not found: exec: \"age-plugin-envtest\": executable file \
                not found in $PATH\n";
    assert_streams(&go_bind, 1, "", want, "go bind");
    assert_streams(&rust_bind, 1, "", want, "rust bind");
    assert_streams(&rust_split, 1, "", &stderr(&go_split), "split");
    assert_eq!(stderr(&rust_split), want);
}

// A plugin that does not speak the protocol fails the wrap with exit code
// 1. The text names the plugin and holds no byte of its output. The Go
// text quotes the line of the plugin.
#[test]
fn test_plugin_that_does_not_speak_the_protocol_fails_the_bind() {
    let plugins = install_fake_plugin();
    let demo = Demo::new(&plugins, Path::new(RUST));
    let garbage = recipient("envgarbage", Mode::Ok);
    let out = run(
        &plugins,
        Path::new(RUST),
        demo.root(),
        &[
            "bind",
            "-identity",
            "stub.txt",
            "-recipient",
            &garbage,
            "-out",
            "bundle.txt",
        ],
    );
    assert_streams(
        &out,
        1,
        "",
        "failed to wrap key for recipient #0: envgarbage plugin: malformed stanza opening line\n",
        "bind to envgarbage",
    );
    assert!(!demo.root().join("bundle.txt").exists());
    assert_no_plugin_left(&plugins);
}
