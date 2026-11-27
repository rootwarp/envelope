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

/// Asserts that `recipient` of `path` gives the not-built error `want` and
/// does not change the file.
fn assert_not_built(path: &Path, want: &str) {
    let before = fs::read(path).expect("read");
    let error = session().recipient(path).expect_err("not built");
    assert!(matches!(error, Error::NotBuilt(_)), "not a NotBuilt error");
    assert_no_identity_based(&error.to_string());
    assert_eq!(error.to_string(), want);
    assert!(fs::read(path).expect("read") == before, "the file changed");
}

const BUNDLE: &str = "recipient with a bundle is not built yet";
const HYBRID: &str = "hybrid keys are not built yet";
const PLUGIN: &str = "plugin identities are not built yet";

// A bundle gives the recorded set in Go. Before the bundle phase, the
// command says that it is not built, also for a bundle with one X25519
// identity line.
#[test]
fn test_recipient_with_a_bundle_is_not_built_yet() {
    let dir = TempDir::new();
    let line = new_line(&dir);
    let native = format!(
        "# envelope-bundle: v1\n# envelope-recipient: age1a\n# envelope-recipient: age1b\n{line}\n"
    );
    for content in [
        native.clone(),
        format!("\n \r\n\t # envelope-bundle: v1\n{line}\n"),
        "# envelope-bundle: v2\n".to_owned(),
    ] {
        let path = dir.join("bundle.txt");
        fs::write(&path, content).expect("write");
        assert_not_built(&path, BUNDLE);
    }
    for file in ["v2-hybrid/bundle.txt", "v2-plugin-and-native/bundle.txt"] {
        assert_not_built(&fixture(file), BUNDLE);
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

#[test]
fn test_recipient_with_a_hybrid_key_is_not_built_yet() {
    for file in [
        "malformed/identity-hybrid-on-v1/pq.identity.txt",
        "malformed/identity-hybrid-corrupt/pq.identity.txt",
        "v2-hybrid/pq.identity.txt",
    ] {
        assert_not_built(&fixture(file), HYBRID);
    }
    let dir = TempDir::new();
    let line = new_line(&dir);
    let path = dir.join("identity.txt");
    // A hybrid line after an X25519 line.
    let hybrid = fs::read_to_string(fixture("v2-hybrid/pq.identity.txt")).expect("read");
    fs::write(&path, format!("{line}\n{hybrid}")).expect("write");
    assert_not_built(&path, HYBRID);
}

#[test]
fn test_recipient_with_a_plugin_identity_is_not_built_yet() {
    assert_not_built(
        &fixture("malformed/identity-plugin-malformed/id.txt"),
        PLUGIN,
    );
    let dir = TempDir::new();
    let path = dir.join("identity.txt");
    fs::write(&path, "# stub\r\nAGE-PLUGIN-X-1QQQQ\r\n").expect("write");
    assert_not_built(&path, PLUGIN);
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

#[test]
fn test_not_built_texts() {
    for (feature, want) in [
        (Feature::RecipientBundle, BUNDLE),
        (Feature::HybridKeys, HYBRID),
        (Feature::PluginIdentities, PLUGIN),
        (Feature::Restore, "restore is not built yet"),
        (
            Feature::RestoreManyDirectories,
            "restore from many directories is not built yet",
        ),
    ] {
        let error = Error::NotBuilt(feature);
        assert_eq!(error.to_string(), want);
        assert_eq!(error.render(), want.as_bytes());
        assert!(std::error::Error::source(&error).is_none());
    }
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

#[test]
fn test_restore_is_not_built_yet() {
    let dir = TempDir::new();
    fs::create_dir(dir.join("shards")).expect("create the shard directory");
    let mut status = Vec::new();
    let error = session()
        .restore(&restore_options(&dir, &["shards"]), &mut status)
        .expect_err("restore is a stub");
    assert!(
        matches!(error, Error::NotBuilt(Feature::Restore)),
        "{error:?}"
    );
    assert_eq!(error.to_string(), "restore is not built yet");
    assert_eq!(error.render(), b"restore is not built yet");
    assert!(std::error::Error::source(&error).is_none());
    assert!(status.is_empty(), "the stub wrote a status line");
    assert_eq!(entries(&dir), ["shards"], "the stub made a file");
}

// More than one -in is a feature of a later phase. The text names the
// feature, and the stub touches no file.
#[test]
fn test_restore_from_many_directories_is_not_built_yet() {
    let dir = TempDir::new();
    for in_dirs in [&["a", "b"][..], &["a", "a"], &["a", "b", "c"]] {
        let mut status = Vec::new();
        let error = session()
            .restore(&restore_options(&dir, in_dirs), &mut status)
            .expect_err("restore is a stub");
        assert!(
            matches!(error, Error::NotBuilt(Feature::RestoreManyDirectories)),
            "{in_dirs:?}: {error:?}"
        );
        assert_eq!(
            error.to_string(),
            "restore from many directories is not built yet",
            "{in_dirs:?}"
        );
        assert!(
            status.is_empty(),
            "{in_dirs:?}: the stub wrote a status line"
        );
    }
    assert!(entries(&dir).is_empty(), "the stub made a file");
}
