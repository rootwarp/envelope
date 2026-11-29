//! The ported cases of `key_test.go` and `identityfile_test.go` for one X25519
//! identity, and the durability sequence of `create`.

use std::cell::Cell;
use std::fs;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

/// The human-readable part of an identity line. The tests add the separator
/// at run time, so that the source holds no identity line prefix.
const IDENTITY_HRP: &str = "AGE-SECRET-KEY-";

/// The recipient that the Go binary prints for the identity of
/// `fixtures/v1-shardset`.
const V1_SHARDSET_RECIPIENT: &str =
    "age1ryawkwtyhajxra5j5fc9vptfmaaa24ew9fd84s29xzwmuer2y9usxlgw5s";

/// A new empty directory under the temporary directory. Drop removes it.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> TempDir {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "envelope-key-{}-{}",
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

    fn entries(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.0)
            .expect("read the directory")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A new identity line, made at run time.
fn new_line() -> String {
    x25519::Identity::generate()
        .expect("generate")
        .to_identity_string()
        .expose()
        .to_string()
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).expect("stat").permissions().mode() & 0o777
}

/// Asserts that the text of `error` holds no identity line prefix, in each
/// case.
fn assert_no_identity_prefix(error: &Error) {
    for text in [error.to_string(), format!("{error:?}")] {
        assert!(
            !text.to_ascii_uppercase().contains(IDENTITY_HRP),
            "the error holds the identity prefix"
        );
    }
}

/// Asserts that `error` is the sentinel `want` and no other.
fn assert_sentinel(error: &Error, want: &str) {
    // The leak check comes first, so that no message prints a secret.
    assert_no_identity_prefix(error);
    assert_eq!(error.to_string(), want);
}

/// Writes `before` to a new file, loads it, and asserts the error `want`. The
/// file does not change and the directory has no other file.
fn assert_load_rejects(before: &[u8], want: &str) {
    let dir = TempDir::new();
    let path = dir.join("identity.txt");
    fs::write(&path, before).expect("write");
    let error = load(&path).expect_err("refused");
    assert_sentinel(&error, want);
    assert!(fs::read(&path).expect("read") == before, "the file changed");
    assert_eq!(dir.entries(), ["identity.txt"], "no extra output");
}

const NOT_SINGLE: &str = "identity file must contain exactly one identity";
const INVALID: &str = "identity file is invalid";

#[test]
fn test_create_refuses_existing() {
    let dir = TempDir::new();
    let path = dir.join("identity.txt");
    let want: Vec<u8> = (0..32u8).map(|b| b.wrapping_mul(37)).collect();
    fs::write(&path, &want).expect("write");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");

    let error = create(&path).expect_err("refused");
    assert!(matches!(error, Error::IdentityExists), "{error:?}");
    assert_sentinel(&error, "identity file already exists");
    assert!(fs::read(&path).expect("read") == want, "the file changed");
    assert_eq!(mode(&path), 0o644, "the mode changed");
}

#[test]
fn test_create_refuses_a_directory_and_a_dangling_symlink() {
    let dir = TempDir::new();
    let sub = dir.join("sub");
    fs::create_dir(&sub).expect("mkdir");
    let error = create(&sub).expect_err("refused");
    assert!(matches!(error, Error::IdentityExists), "{error:?}");

    // O_EXCL does not follow a symbolic link, so the target is not made.
    let link = dir.join("link");
    let target = dir.join("target");
    symlink(&target, &link).expect("symlink");
    let error = create(&link).expect_err("refused");
    assert!(matches!(error, Error::IdentityExists), "{error:?}");
    assert!(!target.exists(), "create followed the symbolic link");
}

#[test]
fn test_create_writes_one_line_with_mode_0600() {
    let dir = TempDir::new();
    let path = dir.join("identity.txt");
    let identity = create(&path).expect("create");
    assert_eq!(mode(&path), 0o600);
    let text = fs::read_to_string(&path).expect("read");
    let line = text.strip_suffix('\n').expect("a newline at the end");
    assert!(!line.contains('\n'), "one line");
    assert!(
        line.strip_prefix(IDENTITY_HRP)
            .is_some_and(|rest| rest.starts_with('1')),
        "not an identity line"
    );
    // TestCreatedIdentityAcceptedByAge: the line parses, and load gives the
    // same identity.
    let parsed: x25519::Identity = line.parse().expect("the line parses");
    assert_eq!(
        parsed.to_recipient().to_string(),
        identity.recipient_string().expect("recipient")
    );
    let loaded = load(&path).expect("load");
    assert_eq!(
        loaded.recipient_string().expect("recipient"),
        identity.recipient_string().expect("recipient")
    );
    assert_eq!(dir.entries(), ["identity.txt"]);
}

#[test]
fn test_create_in_a_missing_directory_gives_the_go_open_error() {
    let dir = TempDir::new();
    let path = dir.join("nodir").join("id.txt");
    let error = create(&path).expect_err("no directory");
    assert_eq!(
        error.to_string(),
        format!("open {}: no such file or directory", path.display())
    );
    assert!(dir.entries().is_empty());
}

#[test]
fn test_create_dir_sync_failure_removes_the_file() {
    let dir = TempDir::new();
    let path = dir.join("identity.txt");
    let synced = Rc::new(Cell::new(None::<PathBuf>));
    let seen = synced.clone();
    let seams = Seams {
        txn: filetxn::Options {
            sync_dir: Some(Box::new(move |d| {
                seen.set(Some(d.to_path_buf()));
                // The file is complete at the directory sync.
                assert_eq!(mode(&d.join("identity.txt")), 0o600);
                Err(filetxn::Error::Os(OsError::new(
                    "sync",
                    d,
                    io::Error::from_raw_os_error(5),
                )))
            })),
            ..filetxn::Options::default()
        },
        ..Seams::default()
    };
    let error = create_with(&path, seams).expect_err("the sync fails");
    assert_eq!(
        error.to_string(),
        format!("sync {}: input/output error", dir.0.display())
    );
    assert_eq!(
        synced.take(),
        Some(dir.0.clone()),
        "the directory of the file"
    );
    assert!(dir.entries().is_empty(), "the file stays after a failure");
    // A retry does not find a leftover.
    create(&path).expect("retry");
}

#[test]
fn test_create_dir_sync_unsupported_is_tolerated() {
    let dir = TempDir::new();
    let path = dir.join("identity.txt");
    let seams = Seams {
        txn: filetxn::Options {
            sync_dir: Some(Box::new(|d| {
                Err(filetxn::Error::Os(OsError::new(
                    "sync",
                    d,
                    io::Error::from_raw_os_error(22),
                )))
            })),
            ..filetxn::Options::default()
        },
        ..Seams::default()
    };
    create_with(&path, seams).expect("EINVAL is tolerated");
    assert_eq!(mode(&path), 0o600);
}

#[test]
fn test_create_write_failure_removes_the_file() {
    let dir = TempDir::new();
    let path = dir.join("identity.txt");
    let seams = Seams {
        fail_write: Some(Box::new(|| Error::IdentityTooLarge)),
        ..Seams::default()
    };
    let error = create_with(&path, seams).expect_err("the write fails");
    assert!(matches!(error, Error::IdentityTooLarge), "{error:?}");
    assert!(dir.entries().is_empty(), "the file stays after a failure");
}

#[test]
fn test_create_syncs_the_go_directory_of_the_path() {
    let dir = TempDir::new();
    fs::create_dir(dir.join("a")).expect("mkdir");
    let seen = Rc::new(Cell::new(None::<PathBuf>));
    let s = seen.clone();
    let seams = Seams {
        txn: filetxn::Options {
            sync_dir: Some(Box::new(move |d| {
                s.set(Some(d.to_path_buf()));
                Ok(())
            })),
            ..filetxn::Options::default()
        },
        ..Seams::default()
    };
    // Go filepath.Dir cleans the path: the directory of a/../identity.txt
    // is the directory itself, not a/.. .
    let path = dir.join("a").join("..").join("identity.txt");
    create_with(&path, seams).expect("create");
    assert_eq!(seen.take(), Some(dir.0.clone()));
    assert_eq!(mode(&dir.join("identity.txt")), 0o600);
}

#[test]
fn test_load_rejects_two_identities() {
    let before = format!("{}\n{}\n", new_line(), new_line());
    assert_load_rejects(before.as_bytes(), NOT_SINGLE);
}

#[test]
fn test_load_rejects_the_same_identity_twice() {
    let line = new_line();
    assert_load_rejects(format!("{line}\n{line}\n").as_bytes(), NOT_SINGLE);
}

#[test]
fn test_load_rejects_zero_identities() {
    assert_load_rejects(b"# comment only\n\n", NOT_SINGLE);
    assert_load_rejects(b"", NOT_SINGLE);
    assert_load_rejects(b"\r\n#\xff\n", NOT_SINGLE);
}

#[test]
fn test_load_rejects_leading_space() {
    assert_load_rejects(format!(" {}\n", new_line()).as_bytes(), INVALID);
}

#[test]
fn test_load_rejects_trailing_space() {
    assert_load_rejects(format!("{} \n", new_line()).as_bytes(), INVALID);
}

#[test]
fn test_load_rejects_bom() {
    let mut before = vec![0xEF, 0xBB, 0xBF];
    before.extend_from_slice(new_line().as_bytes());
    before.push(b'\n');
    assert_load_rejects(&before, INVALID);
}

#[test]
fn test_lowercased_identity_rejected() {
    let lower = new_line().to_ascii_lowercase();
    assert!(lower.parse::<x25519::Identity>().is_err());
    assert_load_rejects(format!("{lower}\n").as_bytes(), INVALID);
}

#[test]
fn test_load_rejects_a_bad_line_after_an_identity() {
    for bad in [&b"garbage"[..], b"\xff\xfe", b"AGE-PLUGIN-X-1QQQQ"] {
        let mut before = format!("{}\n", new_line()).into_bytes();
        before.extend_from_slice(bad);
        before.push(b'\n');
        assert_load_rejects(&before, INVALID);
    }
}

#[test]
fn test_load_rejects_each_malformed_identity_with_no_part_of_it() {
    let line = new_line();
    let half = &line[..line.len() / 2];
    let mut flipped = line.clone().into_bytes();
    let last = flipped.len() - 1;
    flipped[last] = if flipped[last] == b'Q' { b'P' } else { b'Q' };
    let flipped = String::from_utf8(flipped).expect("ASCII");
    let pq = format!("{IDENTITY_HRP}PQ-1{}", &line[IDENTITY_HRP.len() + 1..]);
    for bad in [half, flipped.as_str(), pq.as_str()] {
        let dir = TempDir::new();
        let path = dir.join("identity.txt");
        fs::write(&path, format!("{bad}\n")).expect("write");
        let error = load(&path).expect_err("refused");
        assert_sentinel(&error, INVALID);
        let text = format!("{error} {error:?}");
        for window in bad.as_bytes().windows(8) {
            let window = std::str::from_utf8(window).expect("ASCII");
            assert!(!text.contains(window), "the error holds a part of the line");
        }
    }
}

#[test]
fn test_load_accepts_comments_crlf_and_no_final_newline() {
    let line = new_line();
    let want: x25519::Identity = line.parse().expect("parse");
    let want = want.to_recipient().to_string();
    for content in [
        format!("# created\r\n\r\n{line}\r\n\r\n"),
        line.clone(),
        format!("\n\n# a\n{line}\n# b\n"),
    ] {
        let dir = TempDir::new();
        let path = dir.join("identity.txt");
        fs::write(&path, &content).expect("write");
        assert_eq!(
            load(&path)
                .expect("load")
                .recipient_string()
                .expect("recipient"),
            want
        );
    }
}

#[test]
fn test_load_long_line_follows_the_go_scanner() {
    let long = "#".repeat(64 * 1024);
    // A long line first: no identity line before it.
    assert_load_rejects(format!("{long}\n{}\n", new_line()).as_bytes(), NOT_SINGLE);
    // A long line after an identity line.
    assert_load_rejects(format!("{}\n{long}\n", new_line()).as_bytes(), INVALID);
    // One byte less is a comment line.
    let comment = &long[1..];
    let dir = TempDir::new();
    let path = dir.join("identity.txt");
    fs::write(&path, format!("{comment}\n{}\n", new_line())).expect("write");
    load(&path).expect("a line of 65535 bytes is read");
}

#[test]
fn test_scalar_round_trip_of_the_go_fixture() {
    let data = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/v1-shardset/identity.bech32data");
    let data = fs::read_to_string(data).expect("read the fixture");
    let dir = TempDir::new();
    let path = dir.join("go-id.txt");
    fs::write(&path, format!("{IDENTITY_HRP}1{}\n", data.trim_end())).expect("write");
    let identity = load(&path).expect("load");
    assert_eq!(
        identity.recipient_string().expect("recipient"),
        V1_SHARDSET_RECIPIENT
    );
}

#[test]
fn test_read_identity_file_refuses_sparse_before_read() {
    let dir = TempDir::new();
    let path = dir.join("huge.txt");
    File::create(&path)
        .expect("create")
        .set_len(1 << 30)
        .expect("truncate");
    let error = IdentityFile::read(&path).expect_err("too large");
    assert!(matches!(error, Error::IdentityTooLarge), "{error:?}");
    let error = load(&path).expect_err("too large");
    assert_sentinel(&error, "identity file exceeds size limit");

    // The limit is the size: one byte more is refused.
    let at = dir.join("at.txt");
    File::create(&at)
        .expect("create")
        .set_len(crate::IDENTITY_FILE_MAX_BYTES)
        .expect("truncate");
    assert_sentinel(&load(&at).expect_err("no identity"), NOT_SINGLE);
    File::options()
        .write(true)
        .open(&at)
        .expect("open")
        .set_len(crate::IDENTITY_FILE_MAX_BYTES + 1)
        .expect("truncate");
    assert!(matches!(load(&at), Err(Error::IdentityTooLarge)));
}

#[test]
fn test_read_identity_file_over_read() {
    // /dev/zero has the size 0 and gives bytes: growth after the stat.
    let size = fs::metadata("/dev/zero").expect("stat").len();
    assert_eq!(size, 0, "/dev/zero is not an empty stat");
    let error = IdentityFile::read(Path::new("/dev/zero")).expect_err("growth");
    assert!(matches!(error, Error::IdentityTooLarge), "{error:?}");
}

#[test]
fn test_identity_file_error_text() {
    let dir = TempDir::new();
    let missing = dir.join("missing.txt");
    let want = format!("open {}: no such file or directory", missing.display());
    assert_eq!(
        IdentityFile::read(&missing)
            .expect_err("missing")
            .to_string(),
        want
    );
    assert_eq!(load(&missing).expect_err("missing").to_string(), want);

    let want = format!("read {}: is a directory", dir.0.display());
    assert_eq!(
        IdentityFile::read(&dir.0).expect_err("dir").to_string(),
        want
    );
    assert_eq!(load(&dir.0).expect_err("dir").to_string(), want);
}

#[test]
fn test_identity_file_read_keeps_the_path() {
    let dir = TempDir::new();
    let path = dir.join("identity.txt");
    create(&path).expect("create");
    let file = IdentityFile::read(&path).expect("read");
    assert_eq!(file.path(), path);
    file.single().expect("one identity");
}

#[test]
fn test_identity_debug_prints_no_key() {
    let identity = Identity::generate().expect("generate");
    assert_eq!(format!("{identity:?}"), "Identity { .. }");
}

#[test]
fn test_generated_identities_differ() {
    let a = Identity::generate().expect("generate");
    let b = Identity::generate().expect("generate");
    assert_ne!(
        a.recipient_string().expect("recipient"),
        b.recipient_string().expect("recipient")
    );
}

/// Gives the umask of the process: a probe file made with mode 0777 has the
/// mode `0777 & !umask`. No test of this crate changes the umask.
fn umask() -> u32 {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let probe = std::env::temp_dir().join(format!(
        "envelope-key-umask-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_file(&probe);
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o777)
        .open(&probe)
        .expect("create the probe");
    let mode = file.metadata().expect("fstat").permissions().mode() & 0o777;
    drop(file);
    fs::remove_file(&probe).expect("remove the probe");
    !mode & 0o777
}

/// A file sync that checks the create mode and then fails with EIO. The
/// sync comes before the chmod, so the mode is the mode of the open: 0600
/// with the bits of the umask removed.
fn fail_sync_after_mode_check(file: &File) -> io::Result<()> {
    let mask = umask();
    assert_eq!(mask & 0o600, 0, "the umask removes a bit of 0600");
    let mode = file.metadata().expect("fstat").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600 & !mask, "the create mode is not 0600");
    Err(io::Error::from_raw_os_error(5))
}

#[test]
fn test_create_file_sync_failure_removes_the_file() {
    let dir = TempDir::new();
    let path = dir.join("identity.txt");
    let seams = Seams {
        sync_file: fail_sync_after_mode_check,
        ..Seams::default()
    };
    let error = create_with(&path, seams).expect_err("the sync fails");
    assert_no_identity_prefix(&error);
    assert_eq!(
        error.to_string(),
        format!("sync {}: input/output error", path.display())
    );
    assert!(dir.entries().is_empty(), "the file stays after a failure");
}

// The default seam is the production sync, so each other test of create runs
// it.
#[test]
fn test_create_default_sync_is_the_production_sync() {
    let production: SyncFile = filetxn::sync_file;
    assert!(
        std::ptr::fn_addr_eq(Seams::default().sync_file, production),
        "the default file sync is not envelope_filetxn::sync_file"
    );
    let dir = TempDir::new();
    let path = dir.join("identity.txt");
    create(&path).expect("create");
    assert_eq!(mode(&path), 0o600);
}

/// The hybrid identity of the Go-written file of `fixtures/v2-hybrid`, and
/// the recipient that `age-keygen -y` printed for it.
fn go_hybrid_identity() -> (Identity, String) {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/v2-hybrid");
    let data = fs::read_to_string(fixtures.join("pq.identity.txt")).expect("read the identity");
    let line = data
        .lines()
        .find(|line| !line.starts_with('#'))
        .expect("the identity line");
    let identity = Identity::from_hybrid(Box::new(line.parse().expect("the line parses")));
    let recipient = fs::read_to_string(fixtures.join("pq.recipient.txt")).expect("read");
    (identity, recipient.trim_end().to_owned())
}

// Go `RecipientString` and `nativeRecipientString`: a hybrid identity gives
// its `age1pq1` recipient. It is native, and it has no scalar: Go
// `ManifestMACKey` gives ErrNoScalar and never derives a key from zeros.
#[test]
fn test_hybrid_identity_is_native_with_a_recipient_and_no_scalar() {
    let (identity, want) = go_hybrid_identity();
    assert_eq!(identity.recipient_string().ok(), Some(want));
    assert_eq!(identity.kind(), Kind::Native);
    assert_eq!(identity.plugin_name(), None);
    assert!(!identity.has_scalar());
    assert!(identity.age().is_some(), "a hybrid identity decrypts");
    let error = identity.manifest_mac_key().expect_err("no scalar");
    assert!(matches!(error, Error::NoScalar), "{error:?}");
    // A v1 split encrypts to an X25519 recipient only.
    let error = identity.x25519_recipient().expect_err("not X25519");
    assert!(matches!(error, Error::NoNativeRecipient), "{error:?}");
    assert_eq!(format!("{identity:?}"), "Identity { .. }");
}

// The hybrid key is in a box from its parse, as the X25519 key: a move of
// the identity copies only the pointer.
#[test]
fn test_a_move_of_a_hybrid_identity_does_not_move_the_key() {
    let (identity, _) = go_hybrid_identity();
    assert!(
        size_of::<Identity>() < size_of::<envelope_age::hybrid::Identity>(),
        "the identity holds the hybrid key inline"
    );
    let before = identity.key_address();
    let mut moved = Vec::new();
    for identity in [Identity::generate().expect("generate"), identity] {
        moved.push(identity);
    }
    assert_eq!(moved[1].key_address(), before);
}
