//! The ported cases of `internal/pipeline/recipient_test.go` for a file
//! identity, and the tests of `keygen` and the session.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicUsize;

use super::*;

/// A new empty directory under the temporary directory. Drop removes it.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> TempDir {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "envelope-pipeline-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create the temporary directory");
        TempDir(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn session() -> Session {
    Session::new(Cancel::default())
}

/// Asserts that `text` holds no identity line prefix.
fn assert_no_identity_based(text: &str) {
    assert!(
        !text.to_ascii_uppercase().contains("AGE-SECRET-KEY-"),
        "the text holds the identity prefix"
    );
}

#[test]
fn test_recipient_file_identity() {
    let dir = TempDir::new();
    let path = dir.join("identity.txt");
    session().keygen(&path).expect("keygen");
    let want = envelope_key::load(&path)
        .expect("load")
        .recipient_string()
        .expect("recipient");
    let got = session().recipient(&path).expect("recipient");
    assert_eq!(got, [want]);
    assert_no_identity_based(&got.join("\n"));
}

#[test]
fn test_recipient_error_text() {
    let dir = TempDir::new();
    let missing = dir.join("missing.txt");
    let error = session().recipient(&missing).expect_err("missing");
    assert_eq!(
        error.to_string(),
        format!("open {}: no such file or directory", missing.display())
    );
    let error = session().recipient(&dir.0).expect_err("directory");
    assert_eq!(
        error.to_string(),
        format!("read {}: is a directory", dir.0.display())
    );
    assert!(std::error::Error::source(&error).is_some());
}

#[test]
fn test_recipient_gives_the_sentinels() {
    let dir = TempDir::new();
    for (content, want) in [
        ("", "identity file must contain exactly one identity"),
        ("garbage\n", "identity file is invalid"),
    ] {
        let path = dir.join("identity.txt");
        fs::write(&path, content).expect("write");
        let error = session().recipient(&path).expect_err("refused");
        assert_eq!(error.to_string(), want);
    }
}

#[test]
fn test_keygen_refuses_an_existing_file() {
    let dir = TempDir::new();
    let path = dir.join("identity.txt");
    fs::write(&path, "keep").expect("write");
    let error = session().keygen(&path).expect_err("exists");
    assert_eq!(error.to_string(), "identity file already exists");
    assert_eq!(error.render(), b"identity file already exists");
    assert_eq!(fs::read_to_string(&path).expect("read"), "keep");
}

#[test]
fn test_session_keeps_the_cancel_token() {
    let flag = Arc::new(AtomicBool::new(false));
    let session = Session::new(Cancel::new(flag.clone()));
    assert!(!session.cancel().is_set());
    flag.store(true, Ordering::SeqCst);
    assert!(session.cancel().is_set());
}

fn fixture(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(relative)
}

/// A new X25519 identity line, from keygen.
fn new_line(dir: &TempDir) -> String {
    let path = dir.join("line.txt");
    session().keygen(&path).expect("keygen");
    let line = fs::read_to_string(&path).expect("read");
    fs::remove_file(&path).expect("remove");
    line.trim_end().to_owned()
}

/// Asserts that `recipient` of `path` gives the error text `want` and does
/// not change the file.
fn assert_recipient_error(path: &Path, want: &str) {
    let before = fs::read(path).expect("read");
    let result = session().recipient(path);
    assert!(result.is_err(), "{}: {result:?}", path.display());
    let error = result.expect_err("refused");
    assert_no_identity_based(&error.to_string());
    assert_eq!(error.to_string(), want);
    assert!(fs::read(path).expect("read") == before, "the file changed");
}

// TestRecipientBundleOrder and TestRecipientBundlePluginZeroInteractions: a
// bundle gives its recorded set, one string for each recipient, in bundle
// order. The bundle of a plugin recipient gives the plugin string first, and
// no process starts.
#[test]
fn test_recipient_of_a_bundle_is_the_recorded_set_in_bundle_order() {
    let dir = kit::TempDir::new();
    let (a, rec_a) = kit::native(&dir, "a.txt");
    let (_, rec_b) = kit::native(&dir, "b.txt");
    let bundle = dir.join("bundle.txt");
    kit::bind_create(&[a], &[&rec_b, &rec_a, &rec_b], &bundle);
    let got = session().recipient(&bundle).expect("recipient");
    assert_eq!(got, [rec_b, rec_a]);
    assert_no_identity_based(&got.join("\n"));

    let got = session()
        .recipient(&fixture("v2-plugin-and-native/bundle.txt"))
        .expect("recipient");
    assert_eq!(
        got,
        [
            "age1envfixture1qy94xp7l",
            "age1yet3lup5lmshnsq8nxgvslzwuctcmakdhupucdhwgevga40gvekqursj8w"
        ]
    );
}

// TestRecipientIncompleteBundle: a bundle with no key id and no pin gives
// ErrBundleField, and another version gives ErrBundleVersion.
#[test]
fn test_recipient_of_an_incomplete_bundle_gives_the_go_errors() {
    let dir = TempDir::new();
    let line = new_line(&dir);
    let path = dir.join("bundle.txt");
    for (content, want) in [
        (
            "# envelope-bundle: v1\n".to_owned(),
            "identity bundle has an unknown or malformed field",
        ),
        (
            format!("\n \r\n\t # envelope-bundle: v1\n{line}\n"),
            "identity bundle version is not supported",
        ),
        (
            "# envelope-bundle: v2\n".to_owned(),
            "identity bundle version is not supported",
        ),
    ] {
        fs::write(&path, content).expect("write");
        let error = session().recipient(&path).expect_err("refused");
        assert_eq!(error.to_string(), want);
        assert_no_identity_based(&error.to_string());
    }
}

// Go isBundle reads the first line that is not blank only.
#[test]
fn test_recipient_bundle_header_after_a_comment_is_not_a_bundle() {
    let dir = TempDir::new();
    let path = dir.join("identity.txt");
    fs::write(&path, "# other\n# envelope-bundle: v1\n").expect("write");
    let error = session().recipient(&path).expect_err("no identity");
    assert_eq!(
        error.to_string(),
        "identity file must contain exactly one identity"
    );
}

// Go `Recipient` for a hybrid key: a bundle gives its recorded hybrid
// recipient, and a bare file gives the Go texts of Single: one hybrid
// identity is ErrNotX25519, two identities are ErrNotSingleIdentity, and a
// line that Go does not parse is ErrInvalidIdentity. A hybrid line and a
// plugin stub give ErrNoLocalRecipient, but only if Go loads the file: a
// garbage line makes it ErrInvalidIdentity. The Go binary gives each text.
#[test]
fn test_recipient_of_a_hybrid_key_gives_the_go_result() {
    let recorded = fs::read_to_string(fixture("v2-hybrid/pq.recipient.txt")).expect("read");
    let got = session()
        .recipient(&fixture("v2-hybrid/bundle.txt"))
        .expect("the recorded set");
    assert_eq!(got, [recorded.trim_end()]);
    let dir = TempDir::new();
    let line = new_line(&dir);
    let hybrid = fs::read_to_string(fixture("v2-hybrid/pq.identity.txt")).expect("read");
    let both = dir.join("both.txt");
    fs::write(&both, format!("{line}\n{hybrid}")).expect("write");
    let garbage = dir.join("garbage.txt");
    fs::write(&garbage, format!("{hybrid}garbage\n")).expect("write");
    let stub = dir.join("stub.txt");
    fs::write(&stub, format!("{hybrid}{}\n", kit::plugin_stub())).expect("write");
    // ErrNoLocalRecipient only for a plugin stub of a file that Go loads.
    let stub_garbage = dir.join("stub-garbage.txt");
    fs::write(
        &stub_garbage,
        format!("{hybrid}{}\ngarbage\n", kit::plugin_stub()),
    )
    .expect("write");
    for (path, want) in [
        (
            fixture("malformed/identity-hybrid-on-v1/pq.identity.txt"),
            "identity is not an X25519 identity",
        ),
        (
            fixture("v2-hybrid/pq.identity.txt"),
            "identity is not an X25519 identity",
        ),
        (
            fixture("malformed/identity-hybrid-corrupt/pq.identity.txt"),
            "identity file is invalid",
        ),
        (garbage, "identity file is invalid"),
        (stub_garbage, "identity file is invalid"),
        (both, "identity file must contain exactly one identity"),
        (
            stub,
            "plugin identity has no local recipient string: record it with envelope bind, or get \
             it from the plugin's own listing",
        ),
    ] {
        assert_recipient_error(&path, want);
    }
}

// TestRecipientPluginStub: a plugin stub with no bundle has no public key.
// The error is ErrNoLocalRecipient with the Go hint, and no process starts.
// A malformed plugin line gives the error of Go Single.
#[test]
fn test_recipient_of_a_plugin_stub_gives_err_no_local_recipient() {
    let dir = TempDir::new();
    let path = dir.join("stub.txt");
    fs::write(&path, format!("# stub\r\n{}\r\n", kit::plugin_stub())).expect("write");
    let error = session().recipient(&path).expect_err("no recipient");
    assert!(matches!(error, Error::NoLocalRecipient), "{error:?}");
    assert_eq!(
        error.to_string(),
        "plugin identity has no local recipient string: record it with envelope bind, or get \
         it from the plugin's own listing"
    );
    assert_no_identity_based(&error.to_string());
    for path in [fixture("malformed/identity-plugin-malformed/id.txt"), {
        fs::write(&path, "AGE-PLUGIN-X-1QQQQ\n").expect("write");
        path.clone()
    }] {
        let error = session().recipient(&path).expect_err("invalid");
        assert_eq!(error.to_string(), "identity file is invalid");
    }
}

// A key prefix in a comment line or in the middle of a line is not a key
// line.
#[test]
fn test_recipient_prefix_in_a_comment_is_not_a_key_line() {
    let dir = TempDir::new();
    let line = new_line(&dir);
    let path = dir.join("identity.txt");
    fs::write(
        &path,
        format!("# AGE-PLUGIN-X-1\n# AGE-SECRET-KEY-PQ-1\n{line}\n"),
    )
    .expect("write");
    let got = session().recipient(&path).expect("recipient");
    assert_eq!(got.len(), 1);
    for content in [" AGE-PLUGIN-X-1QQQQ\n", "xAGE-SECRET-KEY-PQ-1\n"] {
        fs::write(&path, content).expect("write");
        let error = session().recipient(&path).expect_err("invalid");
        assert_eq!(error.to_string(), "identity file is invalid");
    }
}

// The production seams are empty, and their Debug output names only the
// fields.
#[test]
fn test_production_deps_have_no_seam() {
    let deps = Deps::production();
    assert_eq!(
        format!("{deps:?}"),
        "Deps { wrap_dst: false, wrap_ciphertext: false, sync_partial: false, txn: false, at_reconstruct: false, \
         at_load_shard: false, inject_ciphertext: false, at_ciphertext: false, before_shard_write: false, \
         fail_manifest_write: false, transport: false, terminal: false }"
    );
    let options = deps.txn_options();
    assert!(options.rename.is_none() && options.remove.is_none() && options.sync_dir.is_none());
    assert_eq!(
        format!("{:?}", session()),
        "Session { cancel: Cancel { flag: false }, deps: Deps { wrap_dst: false, \
         wrap_ciphertext: false, sync_partial: false, \
         txn: false, at_reconstruct: false, at_load_shard: false, inject_ciphertext: false, \
         at_ciphertext: false, before_shard_write: false, fail_manifest_write: false, \
         transport: false, terminal: false } }"
    );
}

/// A transport that starts no plugin. It counts its calls.
#[derive(Default)]
struct CountingTransport {
    spawns: AtomicUsize,
}

impl plugin::Transport for CountingTransport {
    fn spawn(
        &self,
        name: &str,
        _phase: plugin::Phase,
    ) -> Result<plugin::Connection, plugin::PluginError> {
        self.spawns.fetch_add(1, Ordering::SeqCst);
        Err(plugin::PluginError::new(
            plugin::PluginClass::NotFound,
            name,
            "no plugin in this test",
        ))
    }
}

// The binary gives the process transport to the session. The pipeline then
// starts each plugin through the transport of its deps. The terminal is a
// seam of the deps too.
#[test]
fn test_with_transport_puts_the_transport_in_the_deps() {
    let transport = Arc::new(CountingTransport::default());
    let session = session().with_transport(transport.clone());
    assert!(format!("{:?}", session.deps()).ends_with("transport: true, terminal: false }"));
    let error = session
        .deps()
        .transport
        .as_ref()
        .expect("the session has a transport")
        .spawn("envtest", plugin::Phase::Recipient)
        .expect_err("the test transport starts no plugin");
    assert_eq!(error.class(), plugin::PluginClass::NotFound);
    assert_eq!(transport.spawns.load(Ordering::SeqCst), 1);
    assert!(session.terminal().terminal().is_none());

    let (source, opens) = kit::tty_source(Some(Arc::default()));
    let session = session.with_terminal(source);
    assert!(format!("{:?}", session.deps()).ends_with("terminal: true }"));
    assert!(session.terminal().terminal().is_some());
    assert!(session.terminal().terminal().is_some());
    assert_eq!(
        opens.load(Ordering::SeqCst),
        1,
        "the session opens one time"
    );
}

/// The options of a restore into `dir`, with `in_dirs` shard directories.
fn restore_options(dir: &TempDir, in_dirs: &[&str]) -> RestoreOptions {
    RestoreOptions {
        identity_paths: vec![dir.join("identity.txt")],
        in_dirs: in_dirs.iter().map(|name| dir.join(name)).collect(),
        out_path: dir.join("out.bin"),
    }
}

/// The names of the entries of `dir`, sorted.
fn entries(dir: &TempDir) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(&dir.0)
        .expect("read the directory")
        .map(|entry| {
            entry
                .expect("read an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

// The stub of restore is gone: a directory with no manifest gives the Go
// text with the joined path, and the command makes no file.
#[test]
fn test_restore_of_an_empty_directory_gives_no_manifest() {
    let dir = TempDir::new();
    fs::create_dir(dir.join("shards")).expect("create the shard directory");
    let mut status = Vec::new();
    let error = session()
        .restore(&restore_options(&dir, &["shards"]), &mut status)
        .expect_err("no manifest");
    assert!(matches!(error, Error::NoManifest(_)), "{error:?}");
    assert_eq!(
        error.to_string(),
        format!(
            "no manifest.age in the shard directory: {}",
            dir.join("shards").join("manifest.age").display()
        )
    );
    assert!(std::error::Error::source(&error).is_none());
    assert!(status.is_empty(), "restore wrote a status line");
    assert_eq!(entries(&dir), ["shards"], "restore made a file");
}

#[test]
fn test_restore_with_no_directory_gives_the_go_text() {
    let dir = TempDir::new();
    let error = session()
        .restore(&restore_options(&dir, &[]), &mut Vec::new())
        .expect_err("no -in");
    assert_eq!(error.to_string(), "at least one -in directory is required");
}

/// Helpers of the tests of this crate: a temporary directory and the copies
/// of the Go-written shard sets of `fixtures/`.
///
/// No tracked file holds a native identity line, so [`write_identity`]
/// assembles the prefix of the line at run time.
pub(crate) mod kit {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A new empty directory under the temporary directory. Drop removes it.
    pub(crate) struct TempDir(PathBuf);

    impl TempDir {
        pub(crate) fn new() -> TempDir {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "envelope-pipeline-kit-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create the temporary directory");
            TempDir(path)
        }

        pub(crate) fn path(&self) -> &Path {
            &self.0
        }

        pub(crate) fn join(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// The path of `fixtures/<relative>`.
    pub(crate) fn fixture(relative: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures")
            .join(relative)
    }

    /// Writes the identity of the fixture directory `set` to `path`.
    pub(crate) fn write_identity(set: &Path, path: &Path) {
        write_split_identity(&set.join("identity.bech32data"), path);
    }

    /// Writes the identity of the bech32 data file `data` to `path`. The
    /// prefix of the line is made at run time.
    pub(crate) fn write_split_identity(data: &Path, path: &Path) {
        let data = fs::read_to_string(data).expect("read the bech32 data");
        let prefix = format!("{}{}", "AGE-SECRET-KEY-", 1);
        fs::write(path, format!("{prefix}{}\n", data.trim_end())).expect("write the identity");
    }

    /// The plugin identity line of `fixtures/v2-plugin-and-native/bundle.txt`:
    /// the stub of the fake plugin `envfixture`. It holds no key.
    pub(crate) fn plugin_stub() -> String {
        fs::read_to_string(fixture("v2-plugin-and-native/bundle.txt"))
            .expect("read the bundle")
            .lines()
            .find(|line| line.starts_with("AGE-PLUGIN-"))
            .expect("a plugin line")
            .to_owned()
    }

    /// Makes the new identity `name` in `dir` and gives its path and its
    /// recipient string. Go `mustNativeID`.
    pub(crate) fn native(dir: &TempDir, name: &str) -> (PathBuf, String) {
        let path = dir.join(name);
        let session = crate::Session::new(crate::Cancel::default());
        session.keygen(&path).expect("keygen");
        let recipient = session.recipient(&path).expect("recipient").remove(0);
        (path, recipient)
    }

    /// Makes the bundle `out` of the identity files `identities` and the
    /// recipient strings `recipients`, with `bind` create.
    pub(crate) fn bind_create(
        identities: &[PathBuf],
        recipients: &[&str],
        out: &Path,
    ) -> crate::BindReport {
        let mode = crate::BindMode::Create {
            identity_paths: identities.to_vec(),
            recipients: recipients.iter().map(std::ffi::OsString::from).collect(),
            out_path: out.to_path_buf(),
        };
        crate::Session::new(crate::Cancel::default())
            .bind(&crate::BindOptions { mode }, &mut Vec::new())
            .expect("bind create")
    }

    /// A copy of one Go-written shard set: `shards/`, `id.txt` and the output
    /// path `out.bin`.
    pub(crate) struct Copied {
        pub(crate) dir: TempDir,
        pub(crate) fixture: PathBuf,
    }

    impl Copied {
        /// Copies `manifest.age` and each shard of `fixtures/<name>`, and writes
        /// its identity.
        pub(crate) fn new(name: &str) -> Copied {
            let fixture = fixture(name);
            let dir = TempDir::new();
            let shards = dir.join("shards");
            fs::create_dir(&shards).expect("create the shard directory");
            for entry in fs::read_dir(&fixture).expect("read the fixture") {
                let entry = entry.expect("read an entry");
                let file = entry.file_name();
                let file = file.to_str().expect("UTF-8");
                if file == "manifest.age" || file.starts_with("shard-") {
                    fs::copy(entry.path(), shards.join(file)).expect("copy");
                }
            }
            write_identity(&fixture, &dir.join("id.txt"));
            Copied { dir, fixture }
        }

        pub(crate) fn shards(&self) -> PathBuf {
            self.dir.join("shards")
        }

        pub(crate) fn shard(&self, index: usize) -> PathBuf {
            self.shards().join(format!("shard-{index:02}"))
        }

        pub(crate) fn identity(&self) -> PathBuf {
            self.dir.join("id.txt")
        }

        pub(crate) fn out(&self) -> PathBuf {
            self.dir.join("out.bin")
        }

        pub(crate) fn partial(&self) -> PathBuf {
            self.dir.join("out.bin.partial")
        }

        /// The options of a restore of this copy.
        pub(crate) fn options(&self) -> crate::RestoreOptions {
            crate::RestoreOptions {
                identity_paths: vec![self.identity()],
                in_dirs: vec![self.shards()],
                out_path: self.out(),
            }
        }

        /// The length and the SHA-256 hex of the payload, from `payload.sha256`.
        pub(crate) fn payload(&self) -> (usize, String) {
            let text = fs::read_to_string(self.fixture.join("payload.sha256"))
                .expect("read payload.sha256");
            let (digest, len) = text.trim_end().split_once("  ").expect("digest and length");
            (len.parse().expect("a length"), digest.to_owned())
        }

        /// Changes one byte of the shard `index`.
        pub(crate) fn corrupt(&self, index: usize) {
            let path = self.shard(index);
            let mut bytes = fs::read(&path).expect("read a shard");
            let at = bytes.len() / 2;
            bytes[at] ^= 1;
            fs::write(&path, bytes).expect("write a shard");
        }

        /// Removes the shard `index`.
        pub(crate) fn remove(&self, index: usize) {
            fs::remove_file(self.shard(index)).expect("remove a shard");
        }
    }

    /// `len` bytes that do not repeat in a short period, from a fixed seed,
    /// so a failure is the same in each run.
    pub(crate) fn opaque(len: usize) -> Vec<u8> {
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.to_le_bytes()[0]
            })
            .collect()
    }

    /// The SHA-256 hex of `bytes`, with the digest of `envelope-erasure`.
    pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
        envelope_erasure::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    /// The plugin recipient of `fixtures/v2-plugin-and-native/bundle.txt`.
    pub(crate) const FIXTURE_PLUGIN_RECIPIENT: &str = "age1envfixture1qy94xp7l";

    /// A recipient of the fake plugin `envtest` with the mode byte 1 (OK):
    /// the Go `fakeplugin.Recipient("envtest", ModeOK)`.
    pub(crate) const ENVTEST_RECIPIENT: &str = "age1envtest1qyx5xun9";

    /// A fake plugin transport for the tests of this crate. This crate has
    /// no stanza channel (D2), so each start gives a fixed answer. In
    /// `recipient-v1`, the answer is an empty `labels`, one stanza of the
    /// type of the plugin name with a body of 16 zero bytes, and `done`. In
    /// `identity-v1`, the answer is `done` only: the plugin finds no stanza
    /// for the identity. The fake keeps the start of each plugin and each
    /// byte that the client writes.
    ///
    /// The body is not a wrap of the file key, so no identity can open the
    /// stanza. A test opens the set with a native identity.
    ///
    /// [`FakePlugin::signal_at`] gives a fake that acts as a Ctrl-C in one
    /// wrap: at that start, the fake sets the cancel token of its session,
    /// and the plugin stops with no answer.
    #[derive(Clone, Default)]
    pub(crate) struct FakePlugin {
        seen: std::sync::Arc<std::sync::Mutex<Seen>>,
        signal: Option<(usize, crate::Cancel)>,
        /// The directory of each plugin binary that `resolve` gives.
        dir: Option<PathBuf>,
    }

    /// A terminal of the tests. It records each line, and each read fails.
    #[derive(Debug, Default)]
    pub(crate) struct Tty {
        lines: std::sync::Mutex<Vec<String>>,
    }

    impl Tty {
        /// The lines of each notify, in order.
        pub(crate) fn lines(&self) -> Vec<String> {
            self.lines.lock().expect("the lock").clone()
        }
    }

    impl crate::Terminal for Tty {
        fn notify(&self, line: &str) {
            self.lines.lock().expect("the lock").push(line.to_owned());
        }

        fn read_line(
            &self,
            _prompt: &str,
            _secret: bool,
        ) -> std::io::Result<envelope_key::Secret<String>> {
            Err(std::io::Error::other("no read in this test"))
        }

        fn close(&self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A terminal source that gives `terminal`, or no terminal for `None`,
    /// and the counter of its opens.
    pub(crate) fn tty_source(
        terminal: Option<std::sync::Arc<Tty>>,
    ) -> (crate::TerminalSource, std::sync::Arc<AtomicUsize>) {
        let opens = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&opens);
        let source = crate::TerminalSource::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            terminal
                .clone()
                .map(|terminal| terminal as std::sync::Arc<dyn crate::Terminal>)
        });
        (source, opens)
    }

    /// What the fake saw.
    #[derive(Default)]
    pub(crate) struct Seen {
        /// The plugin name and the phase of each start.
        pub(crate) spawns: Vec<(String, crate::plugin::Phase)>,
        /// The bytes that the client wrote, one entry for each start.
        pub(crate) written: Vec<Vec<u8>>,
    }

    impl FakePlugin {
        /// What the fake saw.
        pub(crate) fn seen(&self) -> std::sync::MutexGuard<'_, Seen> {
            self.seen.lock().expect("the lock")
        }

        /// The number of starts.
        pub(crate) fn spawns(&self) -> usize {
            self.seen().spawns.len()
        }

        /// A fake that sets the cancel token of its session at the start
        /// `spawn`, from 0, and stops that plugin with no answer: the
        /// effect of a Ctrl-C in that wrap.
        pub(crate) fn signal_at(spawn: usize) -> FakePlugin {
            FakePlugin {
                signal: Some((spawn, crate::Cancel::default())),
                ..FakePlugin::default()
            }
        }

        /// A fake whose `resolve` gives `<dir>/age-plugin-<name>`.
        pub(crate) fn resolving(dir: &Path) -> FakePlugin {
            FakePlugin {
                dir: Some(dir.to_path_buf()),
                ..FakePlugin::default()
            }
        }

        /// The number of starts in the phase `identity-v1`.
        pub(crate) fn unwraps(&self) -> usize {
            self.seen()
                .spawns
                .iter()
                .filter(|(_, phase)| *phase == crate::plugin::Phase::Identity)
                .count()
        }

        /// A session with this fake as its transport, a terminal of the
        /// tests, and the cancel token of [`FakePlugin::signal_at`] if the
        /// fake has one.
        pub(crate) fn session(&self) -> crate::Session {
            self.session_with(tty_source(Some(std::sync::Arc::default())).0)
        }

        /// [`FakePlugin::session`] with the terminal source `terminal`.
        pub(crate) fn session_with(&self, terminal: crate::TerminalSource) -> crate::Session {
            let cancel = self
                .signal
                .as_ref()
                .map(|(_, cancel)| cancel.clone())
                .unwrap_or_default();
            crate::Session::new(cancel)
                .with_transport(std::sync::Arc::new(self.clone()))
                .with_terminal(terminal)
        }
    }

    /// The stdin of a fake plugin: it appends to the last entry of
    /// `written`.
    struct Stdin(std::sync::Arc<std::sync::Mutex<Seen>>);

    impl std::io::Write for Stdin {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let mut seen = self.0.lock().expect("the lock");
            seen.written
                .last_mut()
                .expect("a start")
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The end of a fake plugin.
    struct Exit;

    impl crate::plugin::Shutdown for Exit {
        fn shutdown(self: Box<Self>) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl crate::plugin::Transport for FakePlugin {
        fn resolve(&self, name: &str) -> Option<PathBuf> {
            self.dir
                .as_ref()
                .map(|dir| dir.join(format!("age-plugin-{name}")))
        }

        fn spawn(
            &self,
            name: &str,
            phase: crate::plugin::Phase,
        ) -> Result<crate::plugin::Connection, crate::plugin::PluginError> {
            let mut seen = self.seen();
            let start = seen.spawns.len();
            seen.spawns.push((name.to_owned(), phase));
            seen.written.push(Vec::new());
            let answer = match &self.signal {
                Some((at, cancel)) if *at == start => {
                    cancel
                        .flag()
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                    String::new()
                }
                _ if phase == crate::plugin::Phase::Identity => "-> done\n\n".to_owned(),
                _ => format!(
                    "-> labels\n\n-> recipient-stanza 0 {name}\nAAAAAAAAAAAAAAAAAAAAAA\n-> done\n\n"
                ),
            };
            Ok(crate::plugin::Connection::new(
                Box::new(Stdin(std::sync::Arc::clone(&self.seen))),
                Box::new(std::io::Cursor::new(answer.into_bytes())),
                Box::new(Exit),
            ))
        }
    }
}
