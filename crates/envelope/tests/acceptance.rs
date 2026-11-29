//! The acceptance tests of each phase of the port, against the built binary.
//!
//! The first issue of a phase writes the acceptance tests of the phase with
//! the mark `#[ignore = "<phase>"]`. The last issue of the phase removes the
//! mark. A phase is complete when no test has its mark.
//!
//! No tracked file holds a native identity line, so a test assembles the
//! prefix of the line at run time.

mod closed_stream;
#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod common;
#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod new_session;

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;

use common::ScratchDir;
use sha2::{Digest, Sha256};

/// The recipient that the Go binary of this tree prints for the identity of
/// `fixtures/v1-shardset` (`envelope recipient -identity identity.txt`).
const V1_SHARDSET_RECIPIENT: &str =
    "age1ryawkwtyhajxra5j5fc9vptfmaaa24ew9fd84s29xzwmuer2y9usxlgw5s";

/// The bech32 data characters: no `1`, `b`, `i` and `o`.
const BECH32: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// The number of data characters after the separator of an X25519 key
/// string: 32 key bytes and a checksum of 6 characters.
const KEY_DATA_LEN: usize = 58;

#[expect(
    clippy::disallowed_types,
    reason = "an acceptance test runs the built binary"
)]
fn envelope(args: &[&Path]) -> Output {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_envelope"))
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run the envelope binary");
    assert_no_identity_text(&out);
    out
}

/// Asserts that no stream of `out` holds the human-readable part of an
/// identity line, in each case. Each run makes this check before an
/// assertion can print the streams, so that no test log holds a secret.
fn assert_no_identity_text(out: &Output) {
    for stream in [&out.stdout, &out.stderr] {
        let upper = String::from_utf8_lossy(stream).to_ascii_uppercase();
        assert!(
            !upper.contains(IDENTITY_HRP),
            "a stream holds the identity prefix"
        );
    }
}

/// The HRP of a native identity string.
const IDENTITY_HRP: &str = "AGE-SECRET-KEY-";

/// The HRP of an X25519 recipient string.
const RECIPIENT_HRP: &str = "age";

/// The prefix of a native identity line: the HRP and the separator.
fn identity_prefix() -> String {
    format!("{IDENTITY_HRP}{}", 1)
}

/// Asserts that `line` is the HRP `hrp`, the separator `1` and 58 bech32
/// data characters in the case of `hrp`.
fn assert_key_string(line: &str, hrp: &str) {
    let data = line
        .strip_prefix(hrp)
        .and_then(|rest| rest.strip_prefix('1'))
        .unwrap_or_else(|| panic!("the key string does not start with {hrp}1"));
    assert_eq!(data.len(), KEY_DATA_LEN, "the length of the key data");
    let lower = hrp.chars().all(|c| !c.is_ascii_uppercase());
    let in_case = |c: char| {
        if lower {
            c == c.to_ascii_lowercase()
        } else {
            c == c.to_ascii_uppercase()
        }
    };
    assert!(
        data.chars()
            .all(|c| BECH32.contains(c.to_ascii_lowercase()) && in_case(c)),
        "the key data has a character that is not bech32 in the case of {hrp}"
    );
}

/// The mode bits of the file at `path`.
fn mode(path: &Path) -> u32 {
    fs::metadata(path)
        .expect("stat the file")
        .permissions()
        .mode()
        & 0o777
}

/// Runs `keygen -out <path>` and asserts a success that prints nothing.
fn keygen(path: &Path) {
    let out = envelope(&[Path::new("keygen"), Path::new("-out"), path]);
    assert_eq!(out.status.code(), Some(0), "keygen: {out:?}");
    assert!(out.stdout.is_empty(), "keygen printed on stdout");
    assert!(out.stderr.is_empty(), "keygen printed on stderr");
}

/// Runs `recipient -identity <path>`.
fn recipient(path: &Path) -> Output {
    envelope(&[Path::new("recipient"), Path::new("-identity"), path])
}

// Demo line 1: keygen makes the identity file with mode 0600 and prints
// nothing.
#[test]
fn test_keygen_makes_an_identity_file_with_mode_0600() {
    let dir = ScratchDir::new("envelope-acceptance-keygen");
    let path = dir.root().join("id.txt");
    keygen(&path);
    assert_eq!(mode(&path), 0o600, "the mode of the identity file");
    let text = fs::read_to_string(&path).expect("read the identity file");
    let line = text
        .strip_suffix('\n')
        .expect("the identity file ends with a newline");
    assert!(!line.contains('\n'), "the identity file has one line");
    assert!(line.starts_with(&identity_prefix()), "not an identity line");
    assert_key_string(line, IDENTITY_HRP);
}

// Demo line 2: recipient prints the recipient of a new identity, and only
// that line.
#[test]
fn test_recipient_prints_the_recipient_of_a_new_identity() {
    let dir = ScratchDir::new("envelope-acceptance-recipient");
    let path = dir.root().join("id.txt");
    keygen(&path);
    let before = fs::read(&path).expect("read the identity file");

    let out = recipient(&path);
    assert_eq!(out.status.code(), Some(0), "recipient: {out:?}");
    assert!(out.stderr.is_empty(), "recipient printed on stderr");
    let stdout = String::from_utf8(out.stdout).expect("stdout is UTF-8");
    let line = stdout
        .strip_suffix('\n')
        .expect("the recipient line ends with a newline");
    assert_key_string(line, RECIPIENT_HRP);
    assert!(
        fs::read(&path).expect("read the identity file") == before,
        "recipient changed the identity file"
    );
    assert_eq!(mode(&path), 0o600, "recipient changed the mode");

    // Two runs on one identity give the same line.
    let again = recipient(&path);
    assert_eq!(again.stdout, stdout.as_bytes());

    // A second identity has a different recipient.
    let other = dir.root().join("other.txt");
    keygen(&other);
    let out = recipient(&other);
    assert_eq!(out.status.code(), Some(0), "recipient: {out:?}");
    let other_line = String::from_utf8(out.stdout).expect("stdout is UTF-8");
    assert_key_string(
        other_line
            .strip_suffix('\n')
            .expect("the recipient line ends with a newline"),
        RECIPIENT_HRP,
    );
    assert_ne!(other_line, stdout, "two identities have one recipient");
}

// Demo line 4 and the fixture: the Rust binary reads an identity that the Go
// binary made, and prints the line of the Go binary. Demo line 3 (the Go
// binary reads an identity of the Rust binary) needs the Go binary, so
// scripts/interop.sh runs it.
#[test]
fn test_recipient_of_the_go_identity_is_the_go_line() {
    let data = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/v1-shardset/identity.bech32data");
    let data = fs::read_to_string(data).expect("read the bech32 data of the fixture");
    let dir = ScratchDir::new("envelope-acceptance-go-identity");
    let path = dir.root().join("go-id.txt");
    fs::write(&path, format!("{}{}\n", identity_prefix(), data.trim_end()))
        .expect("write the identity file");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("set the mode");

    let out = recipient(&path);
    assert_eq!(out.status.code(), Some(0), "recipient: {out:?}");
    assert!(out.stderr.is_empty(), "recipient printed on stderr");
    assert_eq!(out.stdout, format!("{V1_SHARDSET_RECIPIENT}\n").as_bytes());
}

// keygen refuses to overwrite a file: exit code 1, the Go text, and the file
// does not change.
#[test]
fn test_keygen_refuses_to_overwrite_an_identity() {
    let dir = ScratchDir::new("envelope-acceptance-overwrite");
    let identity = dir.root().join("id.txt");
    keygen(&identity);
    let other = dir.root().join("other.txt");
    fs::write(&other, b"not an identity\n").expect("write the other file");
    fs::set_permissions(&other, fs::Permissions::from_mode(0o644)).expect("set the mode");

    for path in [&identity, &other] {
        let before = fs::read(path).expect("read the file");
        let before_mode = mode(path);
        let out = envelope(&[Path::new("keygen"), Path::new("-out"), path]);
        assert_eq!(out.status.code(), Some(1), "keygen: {out:?}");
        assert!(out.stdout.is_empty(), "keygen printed on stdout");
        assert_eq!(out.stderr, b"identity file already exists\n");
        assert!(
            fs::read(path).expect("read the file") == before,
            "keygen changed the file"
        );
        assert_eq!(mode(path), before_mode, "keygen changed the mode");
    }
}

/// Runs `keygen -out <path>` in a shell with the umask `mask`. The umask
/// belongs to the process, so each run has its own.
#[expect(
    clippy::disallowed_types,
    reason = "an acceptance test runs the built binary under a shell umask"
)]
fn keygen_with_umask(mask: &str, path: &Path) -> Output {
    let out = std::process::Command::new("/bin/sh")
        .args([
            "-c",
            r#"umask "$1" && exec "$2" keygen -out "$3""#,
            "sh",
            mask,
        ])
        .arg(env!("CARGO_BIN_EXE_envelope"))
        .arg(path)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run the envelope binary under sh");
    assert_no_identity_text(&out);
    out
}

// TestCreateModeUmask0022 and TestCreateModeUmask0077 of mode_unix_test.go,
// against the binary. The masks 0277 and 0377 remove bits of 0600 at the
// open, so only the chmod of the durability sequence gives 0600.
#[test]
fn test_keygen_mode_is_0600_under_each_umask() {
    let dir = ScratchDir::new("envelope-acceptance-umask");
    for mask in ["0022", "0077", "0277", "0377"] {
        let path = dir.root().join(format!("id-{mask}.txt"));
        let out = keygen_with_umask(mask, &path);
        assert_eq!(out.status.code(), Some(0), "umask {mask}: {out:?}");
        assert!(
            out.stdout.is_empty() && out.stderr.is_empty(),
            "umask {mask}"
        );
        assert_eq!(mode(&path), 0o600, "umask {mask}");
        let out = recipient(&path);
        assert_eq!(out.status.code(), Some(0), "umask {mask}: {out:?}");
    }
}

// Phase P2: restore.
//
// The demo of the phase:
//
//     envelope-go split -identity id.txt -in secret.bin -out shards/ -k 3 -n 5
//     rm shards/shard-00 shards/shard-01
//     envelope restore -identity id.txt -in shards/ -out restored.bin
//     cmp secret.bin restored.bin
//
// The tests read the shard sets that the Go binary wrote into `fixtures/`.
// They copy a set into a scratch directory before the binary reads it, and
// they compare the restored file with `payload.sha256` of the set. Each
// expected stderr is the stderr of the Go binary of this tree for the same
// command line.

/// The ten geometry fixtures, `fixtures/geometry/<k>-<n>`.
const GEOMETRIES: [(usize, usize); 10] = [
    (1, 2),
    (2, 3),
    (3, 5),
    (4, 5),
    (10, 14),
    (17, 20),
    (100, 101),
    (1, 256),
    (128, 256),
    (255, 256),
];

/// The geometry fixture of the demo: a `(3, 5)` set.
const DEMO_SET: &str = "geometry/3-5";

/// The directory of the Go-written fixtures.
fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

/// The bytes of `path`. A path can hold bytes that are not UTF-8, and the
/// binary writes them as they are.
fn path_bytes(path: &Path) -> &[u8] {
    path.as_os_str().as_bytes()
}

/// The bytes of `text`, then the bytes of `path`, then a newline.
fn line_with_path(text: &str, path: &Path) -> Vec<u8> {
    [text.as_bytes(), path_bytes(path), b"\n"].concat()
}

/// Asserts that stderr is exactly `want`, byte for byte. The message shows
/// the two texts, with each byte that is not UTF-8 replaced.
fn assert_stderr(out: &Output, want: &[u8], name: &str) {
    assert!(
        out.stderr == want,
        "{name}: stderr\n got: {:?}\nwant: {:?}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(want)
    );
}

/// The name of the shard file of index `index`.
fn shard_name(index: usize) -> String {
    format!("shard-{index:02}")
}

/// Runs the binary with `args` in the directory `dir`.
#[expect(
    clippy::disallowed_types,
    reason = "an acceptance test runs the built binary"
)]
fn envelope_in<S: AsRef<OsStr>>(dir: &Path, args: &[S]) -> Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_envelope"))
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run the envelope binary")
}

/// Writes the identity of the fixture `set` to `path` with mode 0600. The
/// line is assembled at run time.
fn write_identity(set: &Path, path: &Path) {
    let data = fs::read_to_string(set.join("identity.bech32data"))
        .expect("read the bech32 data of the fixture");
    fs::write(path, format!("{}{}\n", identity_prefix(), data.trim_end()))
        .expect("write the identity file");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("set the mode");
}

/// The digest and the length of the payload of a fixture.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Payload {
    digest: String,
    len: usize,
}

impl Payload {
    /// Reads `payload.sha256` of the fixture `set`.
    fn of(set: &Path) -> Payload {
        let text = fs::read_to_string(set.join("payload.sha256")).expect("read payload.sha256");
        let (digest, len) = text
            .trim_end()
            .split_once("  ")
            .expect("payload.sha256 is '<digest>  <length>'");
        Payload {
            digest: digest.to_owned(),
            len: len.parse().expect("the payload length is a number"),
        }
    }

    /// The digest and the length of the file at `path`.
    fn of_file(path: &Path) -> Payload {
        let bytes = fs::read(path).expect("read the restored file");
        Payload {
            digest: Sha256::digest(&bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
            len: bytes.len(),
        }
    }
}

/// A copy of one Go-written shard set in a scratch directory: the shard
/// directory `shards/`, the identity file `id.txt` and the output path
/// `restored.bin`.
struct ShardSet {
    dir: ScratchDir,
    fixture: PathBuf,
}

impl ShardSet {
    /// Copies `manifest.age` and each shard of `fixtures/<name>`, and writes
    /// its identity.
    fn copy(name: &str) -> ShardSet {
        let fixture = fixtures().join(name);
        let dir = ScratchDir::new("envelope-acceptance-restore");
        let set = ShardSet { dir, fixture };
        set.copy_into(&set.shards());
        write_identity(&set.fixture, &set.identity());
        set
    }

    /// Copies the manifest and the shards of the fixture into `dest`.
    fn copy_into(&self, dest: &Path) {
        fs::create_dir_all(dest).expect("create the shard directory");
        for entry in fs::read_dir(&self.fixture).expect("read the fixture") {
            let entry = entry.expect("read a fixture entry");
            let name = entry.file_name();
            let name = name.to_str().expect("a fixture name is UTF-8");
            if name == "manifest.age" || name.starts_with("shard-") {
                fs::copy(entry.path(), dest.join(name)).expect("copy a fixture file");
            }
        }
    }

    fn root(&self) -> &Path {
        self.dir.root()
    }

    fn shards(&self) -> PathBuf {
        self.root().join("shards")
    }

    fn identity(&self) -> PathBuf {
        self.root().join("id.txt")
    }

    fn out(&self) -> PathBuf {
        self.root().join("restored.bin")
    }

    fn payload(&self) -> Payload {
        Payload::of(&self.fixture)
    }

    /// Removes the shard of index `index` from the shard directory.
    fn remove_shard(&self, index: usize) {
        fs::remove_file(self.shards().join(shard_name(index))).expect("remove a shard");
    }

    /// Changes one byte of the shard of index `index`.
    fn corrupt_shard(&self, index: usize) {
        let path = self.shards().join(shard_name(index));
        let mut bytes = fs::read(&path).expect("read a shard");
        let at = bytes.len() / 2;
        bytes[at] ^= 0x01;
        fs::write(&path, bytes).expect("write a shard");
    }

    /// Runs `restore -identity id.txt -in shards -out restored.bin` with
    /// absolute paths.
    fn restore(&self) -> Output {
        self.restore_with(&[&self.identity()], &self.shards())
    }

    /// Runs restore with the identity files `identities` and the shard
    /// directory `shards`.
    fn restore_with(&self, identities: &[&Path], shards: &Path) -> Output {
        let mut args: Vec<&OsStr> = vec![OsStr::new("restore")];
        for identity in identities {
            args.extend([OsStr::new("-identity"), identity.as_os_str()]);
        }
        let out = self.out();
        args.extend([OsStr::new("-in"), shards.as_os_str()]);
        args.extend([OsStr::new("-out"), out.as_os_str()]);
        envelope_in(self.root(), &args)
    }

    /// Asserts a restore that printed `lines` and then the status line of
    /// the Go binary, and that wrote the payload of the fixture with mode
    /// 0600 and left no `.partial`.
    fn assert_restored(&self, out: &Output, lines: &str) {
        let name = self.fixture.display();
        let payload = self.payload();
        assert_eq!(out.status.code(), Some(0), "{name}: {out:?}");
        assert!(out.stdout.is_empty(), "{name}: restore printed on stdout");
        let status = [
            lines.as_bytes(),
            &line_with_path(&format!("restored {} bytes to ", payload.len), &self.out()),
        ]
        .concat();
        assert_stderr(out, &status, &name.to_string());
        assert_eq!(Payload::of_file(&self.out()), payload, "{name}");
        assert_eq!(mode(&self.out()), 0o600, "{name}: the mode of -out");
        assert!(!self.partial().exists(), "{name}: a .partial is left");
    }

    /// Asserts a refusal with exit code 1, exactly `stderr`, nothing on
    /// stdout, and no output file and no `.partial`.
    fn assert_refused(&self, out: &Output, stderr: &[u8]) {
        let name = self.fixture.display();
        assert_eq!(out.status.code(), Some(1), "{name}: {out:?}");
        assert!(out.stdout.is_empty(), "{name}: restore printed on stdout");
        assert_stderr(out, stderr, &name.to_string());
        assert!(!self.out().exists(), "{name}: restore wrote -out");
        assert!(!self.partial().exists(), "{name}: a .partial is left");
    }

    fn partial(&self) -> PathBuf {
        self.root().join("restored.bin.partial")
    }
}

// The tests below name each geometry fixture. A new or a removed fixture
// directory must change GEOMETRIES.
#[test]
fn test_geometry_fixtures_are_the_ten_sets() {
    let mut found: Vec<String> = fs::read_dir(fixtures().join("geometry"))
        .expect("read fixtures/geometry")
        .map(|entry| entry.expect("read an entry").path())
        .filter(|path| path.is_dir())
        .map(|path| {
            path.file_name()
                .and_then(OsStr::to_str)
                .expect("a UTF-8 name")
                .to_owned()
        })
        .collect();
    found.sort();
    let mut want: Vec<String> = GEOMETRIES.iter().map(|(k, n)| format!("{k}-{n}")).collect();
    want.sort();
    assert_eq!(found, want);
    for (k, n) in GEOMETRIES {
        let set = fixtures().join(format!("geometry/{k}-{n}"));
        for index in 0..n {
            assert!(
                set.join(shard_name(index)).is_file(),
                "{k}-{n}: no {}",
                shard_name(index)
            );
        }
        assert!(
            !set.join(shard_name(n)).exists(),
            "{k}-{n}: too many shards"
        );
    }
}

// The demo of the phase. The Go binary wrote fixtures/geometry/3-5 with
// split -k 3 -n 5. Two data shards are deleted, and the restore gives the
// payload back byte for byte.
#[test]
fn test_restore_phase_demo() {
    let set = ShardSet::copy(DEMO_SET);
    set.remove_shard(0);
    set.remove_shard(1);
    let out = set.restore();
    set.assert_restored(&out, "");
}

// The golden v1 set of the Go tree restores. An existing -out with other
// content and mode 0644 is replaced, and the result has mode 0600.
#[test]
fn test_restore_the_v1_shardset() {
    let set = ShardSet::copy("v1-shardset");
    let out = set.restore();
    set.assert_restored(&out, "");

    fs::write(set.out(), b"older content").expect("write an older -out");
    fs::set_permissions(set.out(), fs::Permissions::from_mode(0o644)).expect("set the mode");
    let out = set.restore();
    set.assert_restored(&out, "");
}

// Each geometry fixture restores with no lost shard.
#[test]
fn test_restore_each_geometry_with_no_loss() {
    for (k, n) in GEOMETRIES {
        let set = ShardSet::copy(&format!("geometry/{k}-{n}"));
        let out = set.restore();
        set.assert_restored(&out, "");
    }
}

// Each geometry fixture restores with its first min(k, n - k) data shards
// deleted: the most data shards that a set can lose.
#[test]
fn test_restore_each_geometry_with_lost_data_shards() {
    for (k, n) in GEOMETRIES {
        let set = ShardSet::copy(&format!("geometry/{k}-{n}"));
        for index in 0..k.min(n - k) {
            set.remove_shard(index);
        }
        let out = set.restore();
        set.assert_restored(&out, "");
    }
}

// A shard with a changed byte fails its digest. The Go binary names its
// index and restores from the other shards.
#[test]
fn test_restore_with_a_corrupt_shard() {
    let set = ShardSet::copy(DEMO_SET);
    set.corrupt_shard(1);
    let out = set.restore();
    set.assert_restored(&out, "failed digest at index 1\n");
}

// The stderr lines come in two phases, as in the Go binary: each "unusable"
// line, then each "failed digest" line, and not in index order. shard-00
// fails its digest, and shard-01 is too short to be usable.
#[test]
fn test_restore_reports_unusable_shards_before_failed_digests() {
    let set = ShardSet::copy(DEMO_SET);
    set.corrupt_shard(0);
    let short = set.shards().join(shard_name(1));
    let bytes = fs::read(&short).expect("read a shard");
    fs::write(&short, &bytes[..10]).expect("truncate a shard");
    let out = set.restore();
    set.assert_restored(
        &out,
        "unusable shard at index 1\nfailed digest at index 0\n",
    );
}

// A failure after the decrypt: -out is a directory that is not empty, so
// the commit by rename fails. The restore removes its .partial, and the
// directory and its file do not change. Go os.Rename gives EEXIST for a
// directory as the new name before it calls rename(2), on darwin and on
// linux (src/os/file_unix.go of go1.26.6). Thus the text is the same on
// each target.
#[test]
fn test_restore_onto_a_directory_fails_and_removes_the_partial() {
    let set = ShardSet::copy(DEMO_SET);
    fs::create_dir(set.out()).expect("create -out as a directory");
    let kept = set.out().join("keep");
    fs::write(&kept, b"keep\n").expect("write a file in -out");
    let out = set.restore();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(out.stdout.is_empty(), "restore printed on stdout");
    let want = [
        b"rename onto ".as_slice(),
        path_bytes(&set.out()),
        b": rename ",
        path_bytes(&set.partial()),
        b" ",
        path_bytes(&set.out()),
        b": file exists\n",
    ]
    .concat();
    assert_stderr(&out, &want, "-out is a directory");
    assert!(!set.partial().exists(), "a .partial is left");
    assert!(set.out().is_dir(), "-out is not a directory");
    assert_eq!(
        fs::read(&kept).ok().as_deref(),
        Some(b"keep\n".as_slice()),
        "restore changed the file in -out"
    );
    let names: Vec<_> = fs::read_dir(set.out())
        .expect("read -out")
        .map(|entry| entry.expect("read an entry").file_name())
        .collect();
    assert_eq!(names, ["keep"], "restore changed -out");
}

// Ported from TestAcceptance_TooManyLosses of cmd/envelope/acceptance_test.go
// and TestTooFewShardsCountsInStderr of main_test.go: with fewer than k
// usable shards, restore fails with the two counts and writes nothing.
#[test]
fn test_restore_with_too_few_shards() {
    let set = ShardSet::copy(DEMO_SET);
    for index in 0..3 {
        set.remove_shard(index);
    }
    let out = set.restore();
    set.assert_refused(&out, b"need at least 3 usable shards, have 2\n");

    // A corrupt shard is not usable: its line comes before the error.
    let set = ShardSet::copy(DEMO_SET);
    set.remove_shard(0);
    set.remove_shard(1);
    set.corrupt_shard(3);
    let out = set.restore();
    set.assert_refused(
        &out,
        b"failed digest at index 3\nneed at least 3 usable shards, have 2\n",
    );
}

// Ported from TestAcceptance_WrongIdentity of cmd/envelope/acceptance_test.go:
// the identity of a different set opens nothing and writes nothing.
#[test]
fn test_restore_with_a_wrong_identity() {
    let set = ShardSet::copy(DEMO_SET);
    let other = set.root().join("other.txt");
    write_identity(&fixtures().join("geometry/2-3"), &other);
    let out = set.restore_with(&[&other], &set.shards());
    set.assert_refused(
        &out,
        &line_with_path("no identity matched the file: ", &other),
    );

    // The identities are tried in the order given, so a wrong identity
    // before the right one does not stop the restore.
    let out = set.restore_with(&[&other, &set.identity()], &set.shards());
    set.assert_restored(&out, "");
}

// A shard directory with no manifest.age.
#[test]
fn test_restore_with_no_manifest() {
    let set = ShardSet::copy(DEMO_SET);
    fs::remove_file(set.shards().join("manifest.age")).expect("remove the manifest");
    let out = set.restore();
    set.assert_refused(
        &out,
        &line_with_path(
            "no manifest.age in the shard directory: ",
            &set.shards().join("manifest.age"),
        ),
    );
}

// A .partial of an earlier run blocks the restore and does not change.
#[test]
fn test_restore_refuses_a_leftover_partial() {
    let set = ShardSet::copy(DEMO_SET);
    fs::write(set.partial(), b"leftover").expect("write a .partial");
    let out = set.restore();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(out.stdout.is_empty(), "restore printed on stdout");
    assert_stderr(
        &out,
        &line_with_path(
            "a .partial file from a previous run is present: ",
            &set.partial(),
        ),
        "leftover .partial",
    );
    assert!(!set.out().exists(), "restore wrote -out");
    assert_eq!(
        fs::read(set.partial()).expect("read the .partial"),
        b"leftover"
    );
}

// Ported from TestCommaDirectoryIsOneDirectory and TestTrailingSpaceDirectory
// of cmd/envelope/indir_test.go: a comma and a trailing space are plain
// characters of the -in directory.
#[test]
fn test_restore_from_a_directory_with_a_comma_or_a_space() {
    for dir_name in ["a,b", "shards "] {
        let set = ShardSet::copy(DEMO_SET);
        // Only the directory with the comma or the space has a set. Thus a
        // restore that splits or trims the value finds no set.
        fs::remove_dir_all(set.shards()).expect("remove the shard directory");
        let dir = set.root().join(dir_name);
        set.copy_into(&dir);
        let out = set.restore_with(&[&set.identity()], &dir);
        set.assert_restored(&out, "");
    }
}

/// The number of malformed restore cases: the v1 sets, the file
/// identities, the hybrid identities, the malformed plugin identity and the
/// malformed bundles of hybrid keys.
const MALFORMED_CASES: usize = 29;

// Each malformed fixture: the exit code and the stderr that the Go binary
// recorded, byte for byte, and no output. That includes each hybrid
// identity and each malformed bundle of hybrid keys.
#[test]
fn test_restore_the_malformed_fixtures() {
    let mut cases: Vec<PathBuf> = fs::read_dir(fixtures().join("malformed"))
        .expect("read fixtures/malformed")
        .map(|entry| entry.expect("read an entry").path())
        .filter(|path| path.is_dir())
        .collect();
    cases.sort();
    assert_eq!(cases.len(), MALFORMED_CASES, "{cases:?}");
    for case in cases {
        run_malformed_case(&case);
    }
}

/// Runs the malformed case `case` from a copy. The stderr is the recorded
/// stderr of the Go binary, and the exit code is the recorded code.
fn run_malformed_case(case: &Path) {
    {
        let name = case.display();
        let dir = ScratchDir::new("envelope-acceptance-malformed");
        let recorded = [
            "README.md",
            "args",
            "exit-code",
            "stderr",
            "identity.bech32data",
        ];
        for entry in fs::read_dir(case).expect("read the case") {
            let entry = entry.expect("read an entry");
            let file = entry.file_name();
            if !recorded.iter().any(|r| OsStr::new(r) == file) {
                fs::copy(entry.path(), dir.root().join(&file)).expect("copy a case file");
            }
        }
        if case.join("identity.bech32data").exists() {
            write_identity(case, &dir.root().join("identity.txt"));
        }
        let args = fs::read_to_string(case.join("args")).expect("read args");
        let args: Vec<&str> = args.lines().collect();
        assert_eq!(args.first(), Some(&"restore"), "{name}: not a restore case");
        let code: i32 = fs::read_to_string(case.join("exit-code"))
            .expect("read exit-code")
            .trim()
            .parse()
            .expect("the exit code is a number");
        let stderr = fs::read(case.join("stderr")).expect("read stderr");

        let out = envelope_in(dir.root(), &args);
        assert_eq!(out.status.code(), Some(code), "{name}: {out:?}");
        assert!(out.stdout.is_empty(), "{name}: restore printed on stdout");
        assert_stderr(&out, &stderr, &name.to_string());
        assert!(!dir.root().join("out.bin").exists(), "{name}: wrote -out");
        assert!(
            !dir.root().join("out.bin.partial").exists(),
            "{name}: a .partial is left"
        );
    }
}

/// Runs the restore of `set` in a shell with a file size limit of one
/// block. stderr is a pipe, which the limit does not cover.
#[expect(
    clippy::disallowed_types,
    reason = "an acceptance test runs the built binary under a shell limit"
)]
fn restore_under_file_size_limit(set: &ShardSet) -> Output {
    let out = std::process::Command::new("/bin/sh")
        .args([
            "-c",
            r#"ulimit -f 1 && exec "$1" restore -identity "$2" -in "$3" -out "$4""#,
            "sh",
        ])
        .arg(env!("CARGO_BIN_EXE_envelope"))
        .arg(set.identity())
        .arg(set.shards())
        .arg(set.out())
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run the envelope binary under sh");
    assert_no_identity_text(&out);
    out
}

// A write error of the .partial has the Go text: the op, the path and the
// Go errno text. The Go binary gives "payload: write <partial>: file too
// large" under a file size limit. The restore removes its .partial.
#[test]
fn test_restore_under_a_file_size_limit_gives_the_go_text() {
    let set = ShardSet::copy("v1-shardset");
    let out = restore_under_file_size_limit(&set);
    let want = [
        b"payload: write ".as_slice(),
        path_bytes(&set.partial()),
        b": file too large\n",
    ]
    .concat();
    set.assert_refused(&out, &want);
}

/// Runs `args` in `dir` with fd 2 on a FIFO that has no reader in any
/// process (see the module `closed_stream`).
fn envelope_with_closed_stderr<S: AsRef<OsStr>>(dir: &Path, args: &[S]) -> Output {
    envelope_with_closed(dir, closed_stream::Stream::Stderr, args)
}

/// Runs `args` in `dir` with `stream` on a FIFO that has no reader in any
/// process. The FIFO is made in `dir` and removed after the run.
fn envelope_with_closed<S: AsRef<OsStr>>(
    dir: &Path,
    stream: closed_stream::Stream,
    args: &[S],
) -> Output {
    let fifo = dir.join("closed-stream.fifo");
    let out = closed_stream::command(&fifo, stream, Path::new(env!("CARGO_BIN_EXE_envelope")))
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run the shell");
    fs::remove_file(&fifo).expect("remove the FIFO");
    out
}

/// The signal number of SIGPIPE on Linux and on macOS.
const SIGPIPE: i32 = 13;

// A write to fd 2 with no reader stops the process with SIGPIPE, as the Go
// runtime does for fd 1 and fd 2. A status line of restore stops the run
// before the commit, so -out is not written.
#[test]
fn test_status_line_to_a_closed_stderr_stops_with_sigpipe() {
    use std::os::unix::process::ExitStatusExt;
    let set = ShardSet::copy(DEMO_SET);
    set.corrupt_shard(1);
    let (out, identity, shards) = (set.out(), set.identity(), set.shards());
    let args = [
        OsStr::new("restore"),
        OsStr::new("-identity"),
        identity.as_os_str(),
        OsStr::new("-in"),
        shards.as_os_str(),
        OsStr::new("-out"),
        out.as_os_str(),
    ];
    let child = envelope_with_closed_stderr(set.root(), &args);
    assert_eq!(child.status.signal(), Some(SIGPIPE), "{:?}", child.status);
    assert!(child.stdout.is_empty());
    assert!(!set.out().exists(), "restore wrote -out");
    assert!(!set.partial().exists(), "a .partial is left");

    // The error line of a failed command does the same.
    let child = envelope_with_closed_stderr(set.root(), &["recipient", "-identity", "absent.txt"]);
    assert_eq!(child.status.signal(), Some(SIGPIPE), "{:?}", child.status);
    assert!(child.stdout.is_empty());
}

// Phase P3: verify.
//
// The demo of the phase:
//
//     envelope verify -identity id.txt -in shards/     # healthy, exit 0
//     rm shards/shard-04
//     envelope verify -identity id.txt -in shards/     # degraded, exit 0
//
// The tests read the shard sets that the Go binary wrote into `fixtures/`.
// Each expected report has the lines of Go `writeVerifyReport`, and each
// expected stderr is the stderr of the Go binary of this tree for the same
// set. `scripts/interop.sh verify` compares each report with the Go binary,
// byte for byte.

/// The one-directory v1 sets: the golden set of the Go tree and the ten
/// geometry sets.
fn v1_sets() -> Vec<(String, usize, usize)> {
    let mut sets = vec![("v1-shardset".to_owned(), 3, 5)];
    sets.extend(
        GEOMETRIES
            .iter()
            .map(|&(k, n)| (format!("geometry/{k}-{n}"), k, n)),
    );
    sets
}

/// The `n + 4` lines of a report of Go `writeVerifyReport`. `states` gives
/// the state of each slot, and `payload` the payload line without the
/// newline.
fn report_text(k: usize, states: &[&str], payload: &str, result: &str) -> String {
    let n = states.len();
    let usable = states.iter().filter(|state| **state == "ok").count();
    let mut text = format!("manifest ok: k={k} n={n}\n");
    for (index, state) in states.iter().enumerate() {
        text.push_str(&format!("{} {state}\n", shard_name(index)));
    }
    text.push_str(&format!("usable {usable} of {n}, need {k}\n"));
    text.push_str(&format!("{payload}\nresult: {result}\n"));
    text
}

/// The states of `n` slots: `ok`, and `state` at each index of `changed`.
fn slot_states(n: usize, changed: &[usize], state: &'static str) -> Vec<&'static str> {
    (0..n)
        .map(|index| {
            if changed.contains(&index) {
                state
            } else {
                "ok"
            }
        })
        .collect()
}

/// The text of Go `ErrDamaged`.
const DAMAGED: &str = "shard set is damaged: at least one shard failed its digest";

/// The error line of fewer than `k` usable shards, with `have` usable
/// shards. With no usable shard, it is the stale-manifest diagnosis.
fn too_few_line(k: usize, n: usize, have: usize) -> String {
    let counts = format!("need at least {k} usable shards, have {have}");
    if have == 0 {
        return format!(
            "0 of {n} shards matched the manifest \u{2014} the manifest may not belong to \
             this shard set.: {counts}: no shard matched the manifest\n"
        );
    }
    format!("{counts}\n")
}

impl ShardSet {
    /// Runs `verify -identity id.txt -in shards` with absolute paths.
    fn verify(&self) -> Output {
        self.verify_with(&[&self.identity()], &[&self.shards()])
    }

    /// Runs verify with the identity files `identities` and the shard
    /// directories `dirs`.
    fn verify_with(&self, identities: &[&Path], dirs: &[&Path]) -> Output {
        let mut args: Vec<&OsStr> = vec![OsStr::new("verify")];
        for identity in identities {
            args.extend([OsStr::new("-identity"), identity.as_os_str()]);
        }
        for dir in dirs {
            args.extend([OsStr::new("-in"), dir.as_os_str()]);
        }
        let out = envelope_in(self.root(), &args);
        assert_no_identity_text(&out);
        out
    }

    /// Asserts the exit code, the report on stdout and the stderr of a
    /// verify.
    fn assert_verified(&self, out: &Output, code: i32, report: &str, stderr: &str) {
        let name = self.fixture.display();
        assert_eq!(out.status.code(), Some(code), "{name}: {out:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            report,
            "{name}: the report"
        );
        assert_stderr(out, stderr.as_bytes(), &name.to_string());
    }
}

/// One entry of a tree snapshot: the relative path, the mode, the time of
/// the last change and the SHA-256 of a file. The snapshot holds no byte of
/// a file, so a failed assertion cannot print an identity line.
#[derive(Debug, PartialEq, Eq)]
struct TreeEntry {
    path: PathBuf,
    mode: u32,
    mtime: (i64, i64),
    sha256: Option<String>,
}

/// Each entry under `root`, in path order.
fn snapshot(root: &Path) -> Vec<TreeEntry> {
    use std::os::unix::fs::MetadataExt;
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        let meta = fs::symlink_metadata(&path).expect("stat an entry");
        if meta.is_dir() {
            for entry in fs::read_dir(&path).expect("read a directory") {
                stack.push(entry.expect("read an entry").path());
            }
        }
        out.push(TreeEntry {
            path: path
                .strip_prefix(root)
                .expect("under the root")
                .to_path_buf(),
            mode: meta.mode(),
            mtime: (meta.mtime(), meta.mtime_nsec()),
            sha256: meta.is_file().then(|| {
                Sha256::digest(fs::read(&path).expect("read a file"))
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect()
            }),
        });
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

// The demo of the phase. The Go binary wrote fixtures/geometry/3-5 with
// split -k 3 -n 5. The set is healthy. With the parity shard shard-04
// deleted, the set is degraded. Each run gives exit code 0 and nothing on
// stderr.
#[test]
fn test_verify_phase_demo() {
    let set = ShardSet::copy(DEMO_SET);
    let out = set.verify();
    set.assert_verified(
        &out,
        0,
        &report_text(
            3,
            &slot_states(5, &[], ""),
            "payload ok: 1237 bytes",
            "healthy",
        ),
        "",
    );
    set.remove_shard(4);
    let out = set.verify();
    set.assert_verified(
        &out,
        0,
        &report_text(
            3,
            &slot_states(5, &[4], "missing"),
            "payload ok: 1237 bytes",
            "degraded",
        ),
        "",
    );
}

// Each one-directory v1 set in the four states: healthy; degraded with one
// parity shard deleted; damaged with one shard corrupt; unrestorable with
// n - k + 1 shards deleted. healthy and degraded give exit code 0, damaged
// and unrestorable give exit code 1 with the report still on stdout.
#[test]
fn test_verify_each_v1_set_in_four_states() {
    for (name, k, n) in v1_sets() {
        let set = ShardSet::copy(&name);
        let ok = format!("payload ok: {} bytes", set.payload().len);

        let out = set.verify();
        set.assert_verified(
            &out,
            0,
            &report_text(k, &slot_states(n, &[], ""), &ok, "healthy"),
            "",
        );

        let degraded = ShardSet::copy(&name);
        degraded.remove_shard(n - 1);
        let out = degraded.verify();
        degraded.assert_verified(
            &out,
            0,
            &report_text(k, &slot_states(n, &[n - 1], "missing"), &ok, "degraded"),
            "",
        );

        let damaged = ShardSet::copy(&name);
        damaged.corrupt_shard(0);
        let out = damaged.verify();
        damaged.assert_verified(
            &out,
            1,
            &report_text(k, &slot_states(n, &[0], "corrupt"), &ok, "damaged"),
            &format!("failed digest at index 0\n{DAMAGED}\n"),
        );

        let unrestorable = ShardSet::copy(&name);
        let lost: Vec<usize> = (0..=n - k).collect();
        lost.iter()
            .for_each(|&index| unrestorable.remove_shard(index));
        let out = unrestorable.verify();
        unrestorable.assert_verified(
            &out,
            1,
            &report_text(
                k,
                &slot_states(n, &lost, "missing"),
                "payload skipped",
                "unrestorable",
            ),
            &too_few_line(k, n, k - 1),
        );
    }
}

// The report has n + 4 lines for n in 2, 5 and 256: the manifest line, one
// line for each shard in index order, the usable line, the payload line and
// the result line.
#[test]
fn test_verify_report_has_n_plus_4_lines() {
    for (name, n) in [("geometry/1-2", 2), (DEMO_SET, 5), ("geometry/1-256", 256)] {
        let set = ShardSet::copy(name);
        let out = set.verify();
        assert_eq!(out.status.code(), Some(0), "{name}: {out:?}");
        let text = String::from_utf8(out.stdout).expect("the report is UTF-8");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), n + 4, "{name}");
        assert!(text.ends_with('\n'), "{name}");
        assert!(lines[0].starts_with("manifest ok: k="), "{name}");
        for (index, line) in lines[1..=n].iter().enumerate() {
            assert_eq!(*line, format!("{} ok", shard_name(index)), "{name}");
        }
        assert_eq!(lines[n + 3], "result: healthy", "{name}");
    }
}

// verify writes no file: for each result, no entry of the scratch directory
// changes its bytes, its mode or its time, and no entry is added.
#[test]
fn test_verify_writes_no_file() {
    let healthy = ShardSet::copy(DEMO_SET);
    let degraded = ShardSet::copy(DEMO_SET);
    degraded.remove_shard(4);
    let damaged = ShardSet::copy(DEMO_SET);
    damaged.corrupt_shard(2);
    let unrestorable = ShardSet::copy(DEMO_SET);
    (0..3).for_each(|index| unrestorable.remove_shard(index));
    let wrong = ShardSet::copy(DEMO_SET);
    let other = ShardSet::copy("geometry/2-3");
    for (name, set, identity) in [
        ("healthy", &healthy, healthy.identity()),
        ("degraded", &degraded, degraded.identity()),
        ("damaged", &damaged, damaged.identity()),
        ("unrestorable", &unrestorable, unrestorable.identity()),
        ("wrong identity", &wrong, other.identity()),
    ] {
        let before = snapshot(set.root());
        let out = set.verify_with(&[&identity], &[&set.shards()]);
        assert!(out.status.code().is_some(), "{name}: {out:?}");
        assert_eq!(snapshot(set.root()), before, "{name}: a file changed");
    }
}

// The verify cases of TestCommaDirectoryIsOneDirectory and
// TestTrailingSpaceDirectory of cmd/envelope/indir_test.go: a comma and a
// trailing space are plain characters of the -in directory.
#[test]
fn test_verify_from_a_directory_with_a_comma_or_a_space() {
    for dir_name in ["a,b", "shards "] {
        let set = ShardSet::copy(DEMO_SET);
        // Only the directory with the comma or the space has a set. Thus a
        // verify that splits or trims the value finds no set.
        fs::remove_dir_all(set.shards()).expect("remove the shard directory");
        let dir = set.root().join(dir_name);
        set.copy_into(&dir);
        let out = set.verify_with(&[&set.identity()], &[&dir]);
        set.assert_verified(
            &out,
            0,
            &report_text(
                3,
                &slot_states(5, &[], ""),
                "payload ok: 1237 bytes",
                "healthy",
            ),
            "",
        );
    }
}

// A hybrid key and a v1 set: the Go-written hybrid bundle opens no stanza
// of the manifest, and a bare hybrid identity has no scalar. A bundle with
// no pin and a malformed plugin line also fail. Each one gives the Go text,
// exit code 1 and no report, and no file changes.
#[test]
fn test_verify_of_a_v1_set_with_hybrid_keys_gives_the_go_texts() {
    let set = ShardSet::copy(DEMO_SET);
    let data = fs::read_to_string(set.fixture.join("identity.bech32data")).expect("read");
    let bundle = set.root().join("bundle.txt");
    fs::write(
        &bundle,
        format!(
            "# envelope-bundle: v1\n{}{}\n",
            identity_prefix(),
            data.trim_end()
        ),
    )
    .expect("write the bundle");
    let fixtures = fixtures();
    let hybrid_bundle = fixtures.join("v2-hybrid/bundle.txt");
    let hybrid = fixtures.join("v2-hybrid/pq.identity.txt");
    let plugin = fixtures.join("malformed/identity-plugin-malformed/id.txt");
    let shards = set.shards();
    let no_match = format!("no identity matched the file: {}", hybrid_bundle.display());
    let cases: [(&[&Path], Vec<&Path>, &str); 4] = [
        (
            &[&bundle],
            vec![&shards],
            "identity bundle has an unknown or malformed field",
        ),
        (&[&hybrid_bundle], vec![&shards], &no_match),
        (&[&hybrid], vec![&shards], "identity has no X25519 scalar"),
        (&[&plugin], vec![&shards], "identity file is invalid"),
    ];
    for (identities, dirs, text) in cases {
        let before = snapshot(set.root());
        let out = set.verify_with(identities, &dirs);
        set.assert_verified(&out, 1, "", &format!("{text}\n"));
        assert_eq!(snapshot(set.root()), before, "{text}: a file changed");
    }
}

/// Runs `args` in `dir` with fd 1 on a FIFO that has no reader in any
/// process.
fn envelope_with_closed_stdout<S: AsRef<OsStr>>(dir: &Path, args: &[S]) -> Output {
    envelope_with_closed(dir, closed_stream::Stream::Stdout, args)
}

// The report goes through the stdout of the process: a pipe with no reader
// stops the process with SIGPIPE, as the Go runtime does.
#[test]
fn test_verify_report_to_a_closed_stdout_stops_with_sigpipe() {
    use std::os::unix::process::ExitStatusExt;
    let set = ShardSet::copy(DEMO_SET);
    let (identity, shards) = (set.identity(), set.shards());
    let args = [
        OsStr::new("verify"),
        OsStr::new("-identity"),
        identity.as_os_str(),
        OsStr::new("-in"),
        shards.as_os_str(),
    ];
    let child = envelope_with_closed_stdout(set.root(), &args);
    assert_eq!(child.status.signal(), Some(SIGPIPE), "{:?}", child.status);
    assert!(child.stderr.is_empty(), "{:?}", child.stderr);
}

// Phase P4: split.
//
// The demo of the phase:
//
//     envelope keygen -out id.txt
//     envelope split -identity id.txt -in secret.bin -out shards/ -k 3 -n 5
//     rm shards/shard-03 shards/shard-04
//     envelope restore -identity id.txt -in shards/ -out restored.bin
//     cmp secret.bin restored.bin
//     envelope-go restore -identity id.txt -in shards/ -out go.bin
//     cmp secret.bin go.bin
//
// Each expected stderr is the stderr of the Go binary of this tree
// for the same command line and an input of the same length. Each run has
// stdin from /dev/null, so no run waits for input.

/// The stderr of a split that encrypted `ciphertext_len` bytes and wrote
/// `n` shards to `out`, as the Go binary gives it. The `-out` path is as
/// the operator gave it.
fn split_status(ciphertext_len: usize, n: usize, out: &[u8]) -> Vec<u8> {
    [
        format!("encrypted {ciphertext_len} bytes\nwrote {n} shards to ").as_bytes(),
        out,
        b"\n",
    ]
    .concat()
}

/// `len` bytes that do not repeat in a short period, from a fixed seed, so
/// a failure is the same in each run.
fn opaque(len: usize) -> Vec<u8> {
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

/// Runs the Rust binary with `args` in `dir`, with stdin from /dev/null.
/// Each stream is checked for an identity line first.
#[expect(
    clippy::disallowed_types,
    reason = "an acceptance test runs the built binary"
)]
fn rust_in<S: AsRef<OsStr>>(dir: &Path, args: &[S]) -> Output {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_envelope"))
        .args(args)
        .current_dir(dir)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run the envelope binary");
    assert_no_identity_text(&out);
    out
}

/// The Go binary of this tree. The first call builds it from the Go module in
/// `legacy/` into the temporary directory of the target, with
/// `go build ./cmd/envelope`.
#[expect(
    clippy::disallowed_types,
    reason = "an acceptance test builds the Go binary"
)]
fn go_binary() -> &'static Path {
    static GO: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    GO.get_or_init(|| {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("envelope-go");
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

/// Runs the Go binary with `args` in `dir`, with stdin from /dev/null.
#[expect(
    clippy::disallowed_types,
    reason = "an acceptance test runs the Go binary"
)]
fn go_in<S: AsRef<OsStr>>(dir: &Path, args: &[S]) -> Output {
    let out = std::process::Command::new(go_binary())
        .args(args)
        .current_dir(dir)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run the Go binary");
    assert_no_identity_text(&out);
    out
}

/// Asserts exit code 0, an empty stdout and exactly `stderr`.
fn assert_success(out: &Output, stderr: &[u8], name: &str) {
    assert_eq!(out.status.code(), Some(0), "{name}: {out:?}");
    assert!(out.stdout.is_empty(), "{name}: stdout is not empty");
    assert_stderr(out, stderr, name);
}

/// Asserts that the files of `a` and `b` are equal, as `cmp` does.
fn assert_same_file(a: &Path, b: &Path) {
    let (left, right) = (
        fs::read(a).expect("read a file"),
        fs::read(b).expect("read a file"),
    );
    assert!(left == right, "{} and {} differ", a.display(), b.display());
}

/// The names of the entries of `dir`, sorted.
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .expect("read the directory")
        .map(|entry| {
            entry
                .expect("read an entry")
                .file_name()
                .to_str()
                .expect("a UTF-8 name")
                .to_owned()
        })
        .collect();
    names.sort();
    names
}

/// A scratch directory with a new identity `id.txt` and an input file
/// `secret.bin` of `len` bytes.
struct SplitDir {
    dir: ScratchDir,
}

impl SplitDir {
    fn new(len: usize) -> SplitDir {
        let dir = ScratchDir::new("envelope-acceptance-split");
        let split = SplitDir { dir };
        let out = rust_in(split.root(), &["keygen", "-out", "id.txt"]);
        assert_success(&out, b"", "keygen");
        fs::write(split.root().join("secret.bin"), opaque(len)).expect("write the input");
        split
    }

    fn root(&self) -> &Path {
        self.dir.root()
    }

    /// Runs `split -identity id.txt -in secret.bin -out <out>` and `extra`
    /// with the Rust binary in the scratch directory.
    fn split(&self, out: &str, extra: &[&str]) -> Output {
        let mut args = vec![
            "split",
            "-identity",
            "id.txt",
            "-in",
            "secret.bin",
            "-out",
            out,
        ];
        args.extend_from_slice(extra);
        rust_in(self.root(), &args)
    }

    /// The command line of a restore of `shards` to `out`.
    fn restore_args<'a>(shards: &'a str, out: &'a str) -> [&'a str; 7] {
        ["restore", "-identity", "id.txt", "-in", shards, "-out", out]
    }
}

// The demo of the phase. The Rust binary makes the identity and the shard
// set. Two parity shards are deleted. The Rust binary and the Go binary each
// restore the input byte for byte.
#[test]
fn test_split_phase_demo() {
    let dir = SplitDir::new(1237);
    let out = dir.split("shards/", &["-k", "3", "-n", "5"]);
    assert_success(&out, &split_status(1437, 5, b"shards/"), "split");

    let shards = dir.root().join("shards");
    let mut want: Vec<String> = (0..5).map(shard_name).collect();
    want.insert(0, "manifest.age".to_owned());
    assert_eq!(names(&shards), want, "the files of the shard set");
    assert_eq!(mode(&shards), 0o700, "the mode of -out");
    for name in &want {
        assert_eq!(mode(&shards.join(name)), 0o644, "the mode of {name}");
    }

    for index in [3, 4] {
        fs::remove_file(shards.join(shard_name(index))).expect("remove a shard");
    }
    let out = rust_in(
        dir.root(),
        &SplitDir::restore_args("shards/", "restored.bin"),
    );
    assert_success(&out, b"restored 1237 bytes to restored.bin\n", "restore");
    assert_same_file(
        &dir.root().join("secret.bin"),
        &dir.root().join("restored.bin"),
    );

    let out = go_in(dir.root(), &SplitDir::restore_args("shards/", "go.bin"));
    assert_success(
        &out,
        b"restored 1237 bytes to go.bin\n",
        "envelope-go restore",
    );
    assert_same_file(&dir.root().join("secret.bin"), &dir.root().join("go.bin"));
}

/// The commands of the `sh` block of the section "Round trip" of the README,
/// one line for each command.
fn readme_round_trip() -> Vec<String> {
    let readme = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../README.md"))
        .expect("read README.md");
    let (_, section) = readme
        .split_once("\n## Round trip\n")
        .expect("the README has the section Round trip");
    let (_, block) = section
        .split_once("```sh\n")
        .expect("the section has a sh block");
    let (block, _) = block.split_once("```").expect("the sh block ends");
    block
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(str::to_owned)
        .collect()
}

// The round trip of the README with the Rust binary: a file of 1 MiB at
// (3, 5), two shards deleted, a restore, and cmp. The test runs each command
// of the README in a scratch directory in place of /tmp/envelope-demo, with
// the binary of this test run in place of ./target/release/envelope. A
// command that the test does not know fails the test, so the README and the
// test cannot drift apart.
#[test]
fn test_split_readme_round_trip() {
    let scratch = ScratchDir::new("envelope-acceptance-readme");
    let demo = scratch.root().to_str().expect("a UTF-8 path").to_owned();
    let path = |word: &str| PathBuf::from(word.replace("/tmp/envelope-demo", &demo));
    let lines = readme_round_trip();
    let mut ran = Vec::new();
    for line in &lines {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.as_slice() {
            ["cargo", "build", "--release", "--locked"] => continue,
            ["mkdir", "-p", dir] => fs::create_dir_all(path(dir)).expect("mkdir"),
            ["dd", "if=/dev/urandom", of, bs, count] => {
                let number = |word: &str, key: &str| -> usize {
                    word.strip_prefix(key)
                        .and_then(|n| n.parse().ok())
                        .unwrap_or_else(|| panic!("README dd: {word}"))
                };
                let len = number(bs, "bs=") * number(count, "count=");
                let of = of.strip_prefix("of=").expect("README dd: of=");
                fs::write(path(of), opaque(len)).expect("write the input");
            }
            ["./target/release/envelope", args @ ..] => {
                let args: Vec<PathBuf> = args.iter().map(|word| path(word)).collect();
                let out = rust_in(scratch.root(), &args);
                let want = match args.first().and_then(|a| a.to_str()) {
                    Some("split") => {
                        split_status(1_049_016, 5, format!("{demo}/shards/").as_bytes())
                    }
                    Some("restore") => {
                        format!("restored 1048576 bytes to {demo}/restored.bin\n").into_bytes()
                    }
                    _ => Vec::new(),
                };
                assert_success(&out, &want, line);
            }
            ["rm", files @ ..] => {
                for file in files {
                    fs::remove_file(path(file)).expect("rm");
                }
            }
            ["cmp", a, b] => assert_same_file(&path(a), &path(b)),
            _ => panic!("the README has a command that the test does not know: {line}"),
        }
        ran.push(words[0]);
    }
    assert_eq!(
        ran,
        [
            "mkdir",
            "dd",
            "./target/release/envelope",
            "./target/release/envelope",
            "rm",
            "./target/release/envelope",
            "cmp"
        ],
        "the steps of the README"
    );
}

// Ported from cmd/envelope/acceptance_test.go TestAcceptance_SplitNonEmptyOut:
// an -out with a file in it gives the Go text and exit code 1, and the file
// and the directory do not change.
#[test]
fn test_split_refuses_an_out_that_is_not_empty() {
    let dir = SplitDir::new(32);
    let shards = dir.root().join("shards");
    fs::create_dir(&shards).expect("create -out");
    let occupant = shards.join("occupant");
    let bytes = opaque(64);
    fs::write(&occupant, &bytes).expect("write the occupant");

    let out = dir.split("shards", &[]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(out.stdout.is_empty(), "split printed on stdout");
    assert_stderr(&out, b"output directory is not empty: shards\n", "split");
    assert_eq!(names(&shards), ["occupant"], "the files of -out");
    assert_eq!(fs::read(&occupant).expect("read"), bytes, "the occupant");
}

// An input that is shorter than k bytes: the age ciphertext is longer than
// k, so the split works and the set restores the two bytes.
#[test]
fn test_split_of_a_file_shorter_than_k_bytes() {
    let dir = SplitDir::new(2);
    let out = dir.split("shards", &["-k", "3", "-n", "5"]);
    assert_success(&out, &split_status(202, 5, b"shards"), "split");
    let out = rust_in(
        dir.root(),
        &SplitDir::restore_args("shards", "restored.bin"),
    );
    assert_success(&out, b"restored 2 bytes to restored.bin\n", "restore");
    assert_same_file(
        &dir.root().join("secret.bin"),
        &dir.root().join("restored.bin"),
    );
}

// Ported from internal/pipeline/split_test.go TestSplitCiphertextShorterThanK:
// the ciphertext of an empty input is 200 bytes, so -k 201 gives the Go text
// with the two numbers and exit code 1. No shard is written.
#[test]
fn test_split_of_a_ciphertext_shorter_than_k_gives_the_go_text() {
    let dir = SplitDir::new(0);
    let out = dir.split("shards", &["-k", "201", "-n", "202"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(out.stdout.is_empty(), "split printed on stdout");
    assert_stderr(
        &out,
        b"ciphertext is 200 bytes, shorter than k=201\n",
        "split",
    );
    // The Go binary makes -out before the length check (architecture
    // section 9.2, step 4) and leaves it empty.
    let shards = dir.root().join("shards");
    assert!(shards.is_dir(), "-out is not a directory");
    assert!(names(&shards).is_empty(), "split wrote into -out");
    assert_eq!(mode(&shards), 0o700, "the mode of -out");
}

// Ported from cmd/envelope/main_test.go TestStatusLinesOnStderr, the split
// step: two status lines on stderr, the ciphertext length and the shard
// count with -out as given.
#[test]
fn test_split_writes_two_status_lines_on_stderr() {
    let dir = SplitDir::new(32);
    let out = dir.split("shards", &[]);
    assert_success(&out, &split_status(232, 5, b"shards"), "split");

    let absolute = dir.root().join("six");
    let out = dir.split(absolute.to_str().expect("UTF-8"), &["-k", "4", "-n", "6"]);
    assert_success(
        &out,
        &split_status(232, 6, path_bytes(&absolute)),
        "split -n 6",
    );
    assert_eq!(names(&absolute).len(), 7, "the files of the set");
}

// split prints nothing on stdout: not on a success, and not on a failure.
#[test]
fn test_split_writes_nothing_on_stdout() {
    let dir = SplitDir::new(32);
    let runs = [
        dir.split("shards", &[]),
        dir.split("shards", &[]),
        // The ciphertext is 232 bytes, shorter than k.
        dir.split("other", &["-k", "255", "-n", "256"]),
    ];
    let codes: Vec<Option<i32>> = runs.iter().map(|out| out.status.code()).collect();
    assert_eq!(codes, [Some(0), Some(1), Some(1)], "the exit codes");
    for out in &runs {
        assert!(out.stdout.is_empty(), "split printed on stdout: {out:?}");
        assert!(!out.stderr.is_empty(), "split printed nothing on stderr");
    }
}

// The input is a pipe, so its size is not known: the ciphertext buffer
// grows, and the split still works (architecture section 11). The Go binary
// restores the set.
#[test]
#[expect(
    clippy::disallowed_types,
    reason = "an acceptance test runs the built binary"
)]
fn test_split_of_a_pipe() {
    use std::io::Write;
    let dir = SplitDir::new(0);
    let input = opaque(300_000);
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_envelope"))
        .args([
            "split",
            "-identity",
            "id.txt",
            "-in",
            "/dev/stdin",
            "-out",
            "shards",
        ])
        .current_dir(dir.root())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("start the binary");
    let mut stdin = child.stdin.take().expect("piped stdin");
    // A binary that stops early closes the pipe. The write error is then
    // not the failure of the test: the exit code of the binary is.
    let writer = {
        let input = input.clone();
        std::thread::spawn(move || stdin.write_all(&input).is_ok())
    };
    let out = child.wait_with_output().expect("wait");
    assert_no_identity_text(&out);
    assert_success(&out, &split_status(300_264, 5, b"shards"), "split");
    assert!(writer.join().expect("the writer"), "the pipe write failed");
    let out = go_in(dir.root(), &SplitDir::restore_args("shards", "go.bin"));
    assert_success(&out, b"restored 300000 bytes to go.bin\n", "go restore");
    assert!(
        fs::read(dir.root().join("go.bin")).expect("read") == input,
        "the restored file differs"
    );
}

// The two binaries give the same stderr bytes and the same exit code for a
// split, for the same input length and the same -out name, on a success and
// on each refusal.
#[test]
fn test_split_stderr_equals_the_go_stderr() {
    let rust = SplitDir::new(4096);
    let go = ScratchDir::new("envelope-acceptance-split-go");
    fs::copy(rust.root().join("id.txt"), go.root().join("id.txt")).expect("copy");
    fs::copy(rust.root().join("secret.bin"), go.root().join("secret.bin")).expect("copy");
    for dir in [rust.root(), go.root()] {
        fs::create_dir(dir.join("full")).expect("mkdir");
        fs::write(dir.join("full/occupant"), b"x").expect("write");
        fs::write(dir.join("file"), b"x").expect("write");
        fs::create_dir(dir.join("dir")).expect("mkdir");
    }
    let base = ["split", "-identity", "id.txt", "-in", "secret.bin", "-out"];
    let cases: &[&[&str]] = &[
        &["shards"],
        &["./nested/a/b/", "-k", "4", "-n", "6"],
        &["full"],
        &["file"],
        &["file/sub"],
        &["short", "-k", "255", "-n", "256"],
        &["absent-in", "-in", "absent.bin"],
        &["dir-in", "-in", "dir"],
        &["absent-id", "-identity", "absent.txt"],
        &["dir-id", "-identity", "dir"],
    ];
    for case in cases {
        let args: Vec<&str> = base.iter().chain(case.iter()).copied().collect();
        let (got, want) = (rust_in(rust.root(), &args), go_in(go.root(), &args));
        let name = case.join(" ");
        assert_eq!(got.status.code(), want.status.code(), "{name}: {got:?}");
        assert_eq!(
            String::from_utf8_lossy(&got.stderr),
            String::from_utf8_lossy(&want.stderr),
            "{name}"
        );
        assert!(got.stdout.is_empty() && want.stdout.is_empty(), "{name}");
        let out = case[0];
        let (rust_out, go_out) = (rust.root().join(out), go.root().join(out));
        assert_eq!(rust_out.is_dir(), go_out.is_dir(), "{name}");
        if go_out.is_dir() {
            assert_eq!(names(&rust_out), names(&go_out), "{name}");
            assert_eq!(mode(&rust_out), mode(&go_out), "{name}");
        }
    }
}

// A bare hybrid identity with no -recipient, a bundle with no pin and a
// malformed plugin line give the Go texts and exit code 1 before -out is
// made.
#[test]
fn test_split_refuses_a_bad_identity_file_before_out() {
    let dir = SplitDir::new(32);
    let line = fs::read_to_string(dir.root().join("id.txt")).expect("read");
    fs::write(
        dir.root().join("bundle.txt"),
        format!("# envelope-bundle: v1\n{line}"),
    )
    .expect("write");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
    for (identity, want) in [
        (
            dir.root().join("bundle.txt"),
            "identity bundle has an unknown or malformed field",
        ),
        (
            fixtures.join("v2-hybrid/pq.identity.txt"),
            "identity is not an X25519 identity",
        ),
        (
            fixtures.join("malformed/identity-plugin-malformed/id.txt"),
            "identity file is invalid",
        ),
    ] {
        let identity = identity.to_str().expect("UTF-8");
        let out = rust_in(
            dir.root(),
            &[
                "split",
                "-identity",
                identity,
                "-in",
                "secret.bin",
                "-out",
                "shards",
            ],
        );
        assert_eq!(out.status.code(), Some(1), "{identity}: {out:?}");
        assert!(out.stdout.is_empty(), "{identity}");
        assert_stderr(&out, format!("{want}\n").as_bytes(), identity);
        assert!(
            !dir.root().join("shards").exists(),
            "{identity}: -out was made"
        );
    }
}

// Under umask 077 the modes are still 0700 for -out and 0644 for each shard
// and for manifest.age: the split sets each mode with chmod, as Go does.
#[test]
#[expect(
    clippy::disallowed_types,
    reason = "an acceptance test runs the built binary in a shell"
)]
fn test_split_modes_under_umask_077() {
    let dir = SplitDir::new(5000);
    let out = std::process::Command::new("/bin/sh")
        .args([
            "-c",
            r#"umask 077 && exec "$0" "$@""#,
            env!("CARGO_BIN_EXE_envelope"),
            "split",
            "-identity",
            "id.txt",
            "-in",
            "secret.bin",
            "-out",
            "shards",
        ])
        .current_dir(dir.root())
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run the shell");
    assert_no_identity_text(&out);
    assert_success(&out, &split_status(5200, 5, b"shards"), "split");
    let shards = dir.root().join("shards");
    assert_eq!(mode(&shards), 0o700, "the mode of -out");
    let mut want: Vec<String> = (0..5).map(shard_name).collect();
    want.insert(0, "manifest.age".to_owned());
    assert_eq!(names(&shards), want);
    for name in &want {
        assert_eq!(mode(&shards.join(name)), 0o644, "the mode of {name}");
    }
}

// Phase P5: many directories.
//
// The demo of the phase:
//
//     envelope restore -identity id.txt -in /mnt/a -in /mnt/b -in /mnt/c -out secret.bin
//     envelope verify  -identity id.txt -in /mnt/a -in /mnt/b -in /mnt/c
//
// The tests copy the Go-written set of `fixtures/v1-shardset` into more than
// one directory. Each run has the scratch directory as its working
// directory, so each path on stderr is the path as given. Each expected
// stdout and stderr is the output of the Go binary of this tree for the same
// command line.

/// The Go-written set of the tests of many directories, and the set of the
/// capture `fixtures/v1-multidir`.
const MULTI_SET: &str = "v1-shardset";

/// The report of a healthy `fixtures/v1-shardset`.
fn multi_healthy() -> String {
    report_text(
        3,
        &slot_states(5, &[], ""),
        "payload ok: 4096 bytes",
        "healthy",
    )
}

/// A scratch directory for the tests of many directories, with the identity
/// of `fixtures/v1-shardset` in `id.txt`.
struct ScatterDir {
    dir: ScratchDir,
}

impl ScatterDir {
    fn new() -> ScatterDir {
        let dir = ScratchDir::new("envelope-acceptance-multidir");
        write_identity(&fixtures().join(MULTI_SET), &dir.root().join("id.txt"));
        ScatterDir { dir }
    }

    fn root(&self) -> &Path {
        self.dir.root()
    }

    /// Makes the directory `name` with the shards of index `shards` and,
    /// if `manifest` is true, with `manifest.age` of the set.
    fn add(&self, name: &str, shards: &[usize], manifest: bool) -> PathBuf {
        let fixture = fixtures().join(MULTI_SET);
        let dir = self.root().join(name);
        fs::create_dir_all(&dir).expect("create a shard directory");
        for &index in shards {
            fs::copy(fixture.join(shard_name(index)), dir.join(shard_name(index)))
                .expect("copy a shard");
        }
        if manifest {
            fs::copy(fixture.join("manifest.age"), dir.join("manifest.age"))
                .expect("copy the manifest");
        }
        dir
    }

    /// Runs the binary with `args` in the scratch directory.
    fn run(&self, args: &[&str]) -> Output {
        rust_in(self.root(), args)
    }

    /// Runs `restore -identity id.txt` with one `-in` for each of `dirs`,
    /// and `-out out`.
    fn restore(&self, dirs: &[&str], out: &str) -> Output {
        let mut args = vec!["restore", "-identity", "id.txt"];
        for dir in dirs {
            args.extend(["-in", dir]);
        }
        args.extend(["-out", out]);
        self.run(&args)
    }

    /// Runs `verify -identity id.txt` with one `-in` for each of `dirs`.
    fn verify(&self, dirs: &[&str]) -> Output {
        let mut args = vec!["verify", "-identity", "id.txt"];
        for dir in dirs {
            args.extend(["-in", dir]);
        }
        self.run(&args)
    }

    /// Asserts that `out` in the scratch directory has the payload of the
    /// set, with mode 0600, and that no `.partial` is left.
    fn assert_payload(&self, out: &str) {
        let path = self.root().join(out);
        assert_eq!(
            Payload::of_file(&path),
            Payload::of(&fixtures().join(MULTI_SET)),
            "{out}"
        );
        assert_eq!(mode(&path), 0o600, "the mode of {out}");
        assert!(
            !self.root().join(format!("{out}.partial")).exists(),
            "a .partial of {out} is left"
        );
    }
}

/// Asserts the exit code, the stdout and the stderr of `out`, byte for
/// byte. The exit code comes first, so that a failure shows each stream.
fn assert_streams(out: &Output, code: i32, stdout: &[u8], stderr: &[u8], name: &str) {
    assert_eq!(out.status.code(), Some(code), "{name}: {out:?}");
    assert!(
        out.stdout == stdout,
        "{name}: stdout\n got: {:?}\nwant: {:?}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(stdout)
    );
    assert_stderr(out, stderr, name);
}

// The demo of the phase. The shards of the set are in three directories,
// with a copy of manifest.age in each: shard-00 in a, shard-01 in b, and
// shard-02, shard-03 and shard-04 in c. a and b together hold fewer than k
// shards, so a run that skips a directory cannot restore the payload.
// restore gives the payload back byte for byte, and verify reports a
// healthy set and changes no file.
#[test]
fn test_many_directories_phase_demo() {
    let dir = ScatterDir::new();
    dir.add("a", &[0], true);
    dir.add("b", &[1], true);
    dir.add("c", &[2, 3, 4], true);
    let dirs = ["a", "b", "c"];

    let out = dir.restore(&dirs, "secret.bin");
    assert_streams(
        &out,
        0,
        b"",
        b"restored 4096 bytes to secret.bin\n",
        "restore",
    );
    dir.assert_payload("secret.bin");

    let before = snapshot(dir.root());
    let out = dir.verify(&dirs);
    assert_streams(&out, 0, multi_healthy().as_bytes(), b"", "verify");
    assert_eq!(snapshot(dir.root()), before, "verify changed a file");
}

// The recorded commands of fixtures/v1-multidir (TestGoldenV1MultiDirCapture
// of internal/pipeline/golden_v1_test.go): each of a, b and c has the five
// shards, a and c have manifest.age, and b/manifest.age is a directory.
// verify gives the stdout and the stderr of the capture byte for byte.
// restore gives the same stderr line, then the status line.
#[test]
fn test_many_directories_equal_the_go_capture() {
    let capture = fixtures().join("v1-multidir");
    let stdout = fs::read(capture.join("stdout")).expect("read the stdout of the capture");
    let stderr = fs::read(capture.join("stderr")).expect("read the stderr of the capture");
    let dir = ScatterDir::new();
    let all = [0, 1, 2, 3, 4];
    dir.add("a", &all, true);
    let b = dir.add("b", &all, false);
    fs::create_dir(b.join("manifest.age")).expect("make b/manifest.age a directory");
    dir.add("c", &all, true);
    let dirs = ["a", "b", "c"];

    let out = dir.verify(&dirs);
    assert_streams(&out, 0, &stdout, &stderr, "verify");

    let out = dir.restore(&dirs, "secret.bin");
    let status = [stderr.as_slice(), b"restored 4096 bytes to secret.bin\n"].concat();
    assert_streams(&out, 0, b"", &status, "restore");
    dir.assert_payload("secret.bin");
}

// Only the second directory has manifest.age, and the first directory has
// each shard. The first directory with no manifest is the normal case of a
// scatter, so stderr has no line for it.
#[test]
fn test_many_directories_with_the_manifest_in_the_second_directory_only() {
    let dir = ScatterDir::new();
    dir.add("a", &[0, 1, 2, 3, 4], false);
    dir.add("b", &[], true);
    let dirs = ["a", "b"];

    let out = dir.restore(&dirs, "secret.bin");
    assert_streams(
        &out,
        0,
        b"",
        b"restored 4096 bytes to secret.bin\n",
        "restore",
    );
    dir.assert_payload("secret.bin");

    let out = dir.verify(&dirs);
    assert_streams(&out, 0, multi_healthy().as_bytes(), b"", "verify");
}

// Two spellings of one directory are one directory (ADR 0009, os.SameFile
// in Go). The output is the output of one -in byte for byte: the lines of
// one directory have no path. shard-02 is corrupt, so the lines are not
// empty.
#[test]
fn test_two_spellings_of_one_directory_are_one_directory() {
    let dir = ScatterDir::new();
    let d = dir.add("d", &[0, 1, 2, 3, 4], true);
    let shard = d.join(shard_name(2));
    let mut bytes = fs::read(&shard).expect("read a shard");
    bytes[0] ^= 0x01;
    fs::write(&shard, bytes).expect("write a shard");
    std::os::unix::fs::symlink(&d, dir.root().join("link")).expect("make a symlink");
    let absolute = d.to_str().expect("a UTF-8 path").to_owned();

    let restore_err = b"failed digest at index 2\nrestored 4096 bytes to secret.bin\n";
    let verify_out = report_text(
        3,
        &slot_states(5, &[2], "corrupt"),
        "payload ok: 4096 bytes",
        "damaged",
    );
    let verify_err = format!("failed digest at index 2\n{DAMAGED}\n");

    // One -in, the reference. The Rust binary of P4 gives this output.
    let out = dir.restore(&["d"], "secret.bin");
    assert_streams(&out, 0, b"", restore_err, "restore -in d");
    dir.assert_payload("secret.bin");
    fs::remove_file(dir.root().join("secret.bin")).expect("remove -out");
    let out = dir.verify(&["d"]);
    assert_streams(
        &out,
        1,
        verify_out.as_bytes(),
        verify_err.as_bytes(),
        "verify -in d",
    );

    let spellings: [&[&str]; 6] = [
        &["d/", "d/"],
        &["d", "./d"],
        &["d/", "d"],
        &[&absolute, "d"],
        &["d", "link"],
        &["d", "./d", "d/"],
    ];
    for dirs in spellings {
        let name = dirs.join(" -in ");
        let out = dir.restore(dirs, "secret.bin");
        assert_streams(&out, 0, b"", restore_err, &format!("restore -in {name}"));
        dir.assert_payload("secret.bin");
        fs::remove_file(dir.root().join("secret.bin")).expect("remove -out");
        let out = dir.verify(dirs);
        assert_streams(
            &out,
            1,
            verify_out.as_bytes(),
            verify_err.as_bytes(),
            &format!("verify -in {name}"),
        );
    }
}

// Two authentic manifests that describe different shard sets (ADR 0010): a
// has the Go-written set, and b has a new split of other bytes to the same
// identity. The two inputs have the same length and the same (k, n), so
// only the digests and the MAC differ. Each command fails with the two manifest paths in -in order,
// before it reads a shard: shard-00 of a is corrupt, and no line names it.
// restore writes no file, and verify prints no report.
#[test]
fn test_conflict_between_two_authentic_manifests() {
    let dir = ScatterDir::new();
    let a = dir.add("a", &[0, 1, 2, 3, 4], true);
    let shard = a.join(shard_name(0));
    let mut bytes = fs::read(&shard).expect("read a shard");
    bytes[0] ^= 0x01;
    fs::write(&shard, bytes).expect("write a shard");
    fs::write(dir.root().join("other.bin"), opaque(4096)).expect("write the input");
    let out = dir.run(&[
        "split",
        "-identity",
        "id.txt",
        "-in",
        "other.bin",
        "-out",
        "b",
    ]);
    assert_success(&out, &split_status(4296, 5, b"b"), "split");

    for (dirs, first, second) in [(["a", "b"], "a", "b"), (["b", "a"], "b", "a")] {
        let conflict = format!(
            "conflicting manifests: {first}/manifest.age and {second}/manifest.age \
             describe different shard sets\n"
        );
        let name = dirs.join(" -in ");
        let out = dir.restore(&dirs, "secret.bin");
        assert_streams(
            &out,
            1,
            b"",
            conflict.as_bytes(),
            &format!("restore -in {name}"),
        );
        assert!(
            !dir.root().join("secret.bin").exists(),
            "restore wrote -out"
        );
        assert!(
            !dir.root().join("secret.bin.partial").exists(),
            "restore left a .partial"
        );
        let out = dir.verify(&dirs);
        assert_streams(
            &out,
            1,
            b"",
            conflict.as_bytes(),
            &format!("verify -in {name}"),
        );
    }
}

// The cases of cmd/envelope/indir_test.go that need the pipeline of many
// directories. Each expected stream is the Go text.

impl ScatterDir {
    /// Makes the directory `name` with each shard and `manifest.age`.
    fn add_all(&self, name: &str) -> PathBuf {
        self.add(name, &[0, 1, 2, 3, 4], true)
    }

    /// Changes the first byte of the file `relative`.
    fn flip(&self, relative: &str) {
        let path = self.root().join(relative);
        let mut bytes = fs::read(&path).expect("read a file");
        bytes[0] ^= 0x01;
        fs::write(&path, bytes).expect("write a file");
    }

    /// Asserts a failure of `out` with exit code 1, no stdout and `line` as
    /// the only stderr line. No `-out` and no `.partial` exist.
    fn assert_refused(&self, out: &Output, line: &str, name: &str) {
        assert_streams(out, 1, b"", format!("{line}\n").as_bytes(), name);
        assert!(!self.root().join("secret.bin").exists(), "{name}: -out");
        assert!(
            !self.root().join("secret.bin.partial").exists(),
            "{name}: .partial"
        );
    }
}

// TestFlagAccumulationForms: each flag form gives the directories in the
// order of the command line, and the order is the search order. a has a
// corrupt shard-00: the line names it only if a comes first.
#[test]
fn test_each_flag_form_restores_in_the_given_order() {
    let dir = ScatterDir::new();
    dir.add_all("a");
    dir.add_all("b");
    dir.flip("a/shard-00");
    let forms: [(&[&str], bool); 8] = [
        (&["-in", "a", "-in", "b"], true),
        (&["-in=a", "-in=b"], true),
        (&["--in", "a", "--in", "b"], true),
        (&["--in=a", "--in=b"], true),
        (&["-in", "a", "--in=b"], true),
        (&["--in", "a", "-in=b"], true),
        (&["-in=a", "--in", "b"], true),
        (&["-in", "b", "-in", "a"], false),
    ];
    for (form, a_first) in forms {
        let name = form.join(" ");
        let mut args = vec!["restore", "-identity", "id.txt"];
        args.extend(form);
        args.extend(["-out", "secret.bin"]);
        let out = dir.run(&args);
        let line = if a_first {
            "failed digest at index 0: a/shard-00\n"
        } else {
            ""
        };
        let stderr = format!("{line}restored 4096 bytes to secret.bin\n");
        assert_streams(&out, 0, b"", stderr.as_bytes(), &name);
        dir.assert_payload("secret.bin");
        fs::remove_file(dir.root().join("secret.bin")).expect("remove -out");
    }
}

// TestInDirMustExist: with two or more -in values, each directory is
// checked before any read. One absent -in gives the absent manifest, as
// in P4.
#[test]
fn test_each_in_directory_must_exist() {
    let dir = ScatterDir::new();
    dir.add_all("shards");
    fs::write(dir.root().join("file"), b"").expect("write a file");
    fs::create_dir(dir.root().join("locked")).expect("make a directory");
    for (other, line) in [
        (
            "missing",
            "-in missing: stat missing: no such file or directory",
        ),
        ("file", "-in file: not a directory"),
    ] {
        let out = dir.restore(&["shards", other], "secret.bin");
        dir.assert_refused(&out, line, other);
        let out = dir.verify(&["shards", other]);
        dir.assert_refused(&out, line, other);
    }

    let locked = dir.root().join("locked");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("chmod");
    // The superuser opens a directory of mode 0000.
    if fs::File::open(&locked).is_err() {
        let out = dir.restore(&["shards", "locked"], "secret.bin");
        dir.assert_refused(&out, "-in locked: open locked: permission denied", "0000");
    }
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).expect("chmod");

    let out = dir.restore(&["nope"], "secret.bin");
    dir.assert_refused(
        &out,
        "no manifest.age in the shard directory: nope/manifest.age",
        "one nope",
    );
    let out = dir.restore(&["nope", "nope/"], "secret.bin");
    dir.assert_refused(
        &out,
        "-in nope: stat nope: no such file or directory",
        "two nope",
    );
}

// TestWrongIdentityPrintedOnceScattered: a wrong identity over two
// directories prints its error one time.
#[test]
fn test_wrong_identity_printed_once_scattered() {
    let dir = ScatterDir::new();
    dir.add_all("a");
    dir.add_all("b");
    let out = dir.run(&["keygen", "-out", "other.txt"]);
    assert_streams(&out, 0, b"", b"", "keygen");
    let line = "no identity matched the file: other.txt";
    let out = dir.run(&[
        "restore",
        "-identity",
        "other.txt",
        "-in",
        "a",
        "-in",
        "b",
        "-out",
        "secret.bin",
    ]);
    dir.assert_refused(&out, line, "restore");
    let out = dir.run(&["verify", "-identity", "other.txt", "-in", "a", "-in", "b"]);
    dir.assert_refused(&out, line, "verify");
}

// TestScatteredMarkerNeverReachesOutput: a marker in the payload and the
// identity never reach a stream of a run over two directories. rust_in
// checks each stream for an identity line.
#[test]
fn test_scattered_marker_never_reaches_output() {
    let dir = ScatterDir::new();
    let marker = b"MARKERxyzzy-payload-marker";
    let mut payload = opaque(4096);
    payload[1024..1024 + marker.len()].copy_from_slice(marker);
    fs::write(dir.root().join("in.bin"), &payload).expect("write the input");
    let out = dir.run(&["keygen", "-out", "mine.txt"]);
    assert_streams(&out, 0, b"", b"", "keygen");
    let out = dir.run(&[
        "split",
        "-identity",
        "mine.txt",
        "-in",
        "in.bin",
        "-out",
        "shards",
    ]);
    assert_eq!(out.status.code(), Some(0), "split: {out:?}");
    let shards = dir.root().join("shards");
    for (index, name) in ["a", "b"].iter().enumerate() {
        let target = dir.root().join(name);
        fs::create_dir(&target).expect("make a directory");
        fs::copy(shards.join("manifest.age"), target.join("manifest.age"))
            .expect("copy the manifest");
        for shard in (index..5).step_by(2) {
            fs::copy(
                shards.join(shard_name(shard)),
                target.join(shard_name(shard)),
            )
            .expect("copy a shard");
        }
    }
    let has = |bytes: &[u8]| bytes.windows(marker.len()).any(|w| w == marker);
    let out = dir.run(&[
        "restore",
        "-identity",
        "mine.txt",
        "-in",
        "a",
        "-in",
        "b",
        "-out",
        "out.bin",
    ]);
    assert_streams(&out, 0, b"", b"restored 4096 bytes to out.bin\n", "restore");
    assert!(
        !has(&out.stdout) && !has(&out.stderr),
        "the marker is in a stream"
    );
    assert!(
        has(&fs::read(dir.root().join("out.bin")).expect("read -out")),
        "the marker is not in the restored file"
    );
    let out = dir.run(&["verify", "-identity", "mine.txt", "-in", "a", "-in", "b"]);
    assert_eq!(out.status.code(), Some(0), "verify: {out:?}");
    assert!(
        !has(&out.stdout) && !has(&out.stderr),
        "the marker is in a stream"
    );
}

// TestAsGivenDiagnosticPath: the path of a line is Go filepath.Join of the
// -in value as given: "./a" gives "a/shard-01", never an absolute path.
#[test]
fn test_as_given_diagnostic_path() {
    let dir = ScatterDir::new();
    dir.add_all("a");
    dir.add_all("b");
    dir.flip("a/shard-01");
    let out = dir.restore(&["./a", "./b"], "secret.bin");
    assert_streams(
        &out,
        0,
        b"",
        b"failed digest at index 1: a/shard-01\nrestored 4096 bytes to secret.bin\n",
        "restore",
    );
}

// TestScanDepthDiscriminator (ADR 0011): an unreadable later copy of a slot
// that a holds intact. restore does not open it and does not name it.
// verify opens it, names it and reports a healthy set.
#[test]
fn test_scan_depth_discriminator() {
    let dir = ScatterDir::new();
    dir.add_all("a");
    let b = dir.add_all("b");
    let decoy = b.join(shard_name(2));
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o000)).expect("chmod");
    // The superuser reads a file of mode 0000.
    if fs::File::open(&decoy).is_ok() {
        return;
    }
    let out = dir.restore(&["a", "b"], "secret.bin");
    assert_streams(
        &out,
        0,
        b"",
        b"restored 4096 bytes to secret.bin\n",
        "restore",
    );
    let out = dir.verify(&["a", "b"]);
    assert_streams(
        &out,
        0,
        multi_healthy().as_bytes(),
        b"unusable shard at index 2: b/shard-02\n",
        "verify",
    );
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o644)).expect("chmod");
}

// TestVerifyWritesNothingScattered: neither command writes into -in, also
// with a directory of mode 0555 that holds files of mode 0444.
#[test]
fn test_verify_writes_nothing_scattered() {
    let dir = ScatterDir::new();
    let rw = dir.add_all("rw");
    let ro = dir.add_all("ro");
    for entry in fs::read_dir(&ro).expect("read a directory") {
        let path = entry.expect("an entry").path();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).expect("chmod");
    }
    fs::set_permissions(&ro, fs::Permissions::from_mode(0o555)).expect("chmod");
    let before = (snapshot(&rw), snapshot(&ro));
    let out = dir.verify(&["rw", "ro"]);
    assert_streams(&out, 0, multi_healthy().as_bytes(), b"", "verify");
    assert_eq!(
        (snapshot(&rw), snapshot(&ro)),
        before,
        "verify changed a file"
    );
    let out = dir.restore(&["rw", "ro"], "secret.bin");
    assert_streams(
        &out,
        0,
        b"",
        b"restored 4096 bytes to secret.bin\n",
        "restore",
    );
    dir.assert_payload("secret.bin");
    assert_eq!(
        (snapshot(&rw), snapshot(&ro)),
        before,
        "restore changed a file"
    );
    fs::set_permissions(&ro, fs::Permissions::from_mode(0o755)).expect("chmod");
}

// Phase P6: bundles and manifest v2.
//
// The demo of the phase:
//
//     envelope keygen -out main.txt && envelope keygen -out paper.txt
//     envelope bind -identity main.txt -recipient $(envelope recipient -identity main.txt) \
//                   -recipient $(envelope recipient -identity paper.txt) -out bundle.txt
//     envelope split   -identity bundle.txt -in secret.bin -out shards/
//     envelope restore -identity bundle.txt -identity paper.txt -in shards/ -out restored.bin
//     envelope-go restore -identity bundle.txt -in shards/ -out go.bin
//
// Each run has the scratch directory as its working directory and stdin from
// /dev/null. Each expected stream is the stream of the Go binary of this
// tree, except the refusal of a plugin identity: the Rust binary cannot
// decrypt with a plugin yet (FR-RS-11, known-differences.md).

/// Runs the binary under test of this phase in `dir`.
fn bundle_run<S: AsRef<OsStr>>(dir: &Path, args: &[S]) -> Output {
    rust_in(dir, args)
}

/// The plugin recipient of `fixtures/v2-plugin-and-native/bundle.txt`.
const PLUGIN_RECIPIENT: &str = "age1envfixture1qy94xp7l";

/// Writes the identity in split form `fixtures/<data>` to `path` with mode
/// 0600. The line is assembled at run time.
fn write_split_identity(data: &str, path: &Path) {
    let data = fs::read_to_string(fixtures().join(data)).expect("read the bech32 data");
    fs::write(path, format!("{}{}\n", identity_prefix(), data.trim_end()))
        .expect("write the identity file");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("set the mode");
}

/// Writes the bundle of `fixtures/v2-native` to `path`: `bundle.head`, then
/// one identity line for each name of `bundle.identities`. The bytes must
/// have the digest and the length of `bundle.sha256`.
fn write_native_bundle(path: &Path) {
    let set = fixtures().join("v2-native");
    let mut text = fs::read_to_string(set.join("bundle.head")).expect("read bundle.head");
    let names = fs::read_to_string(set.join("bundle.identities")).expect("read the names");
    for name in names.lines().filter(|name| !name.is_empty()) {
        let data = fs::read_to_string(set.join(name)).expect("read the bech32 data");
        text.push_str(&format!("{}{}\n", identity_prefix(), data.trim_end()));
    }
    let want = fs::read_to_string(set.join("bundle.sha256")).expect("read bundle.sha256");
    let got = format!(
        "{}  {}",
        Sha256::digest(text.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
        text.len()
    );
    assert_eq!(got, want.trim_end(), "the assembled bundle of v2-native");
    fs::write(path, text).expect("write the bundle");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("set the mode");
}

/// The header lines of a bundle: each line that starts with `#`. The lines
/// hold no secret, so a failed assertion can print them.
fn bundle_header(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .expect("read the bundle")
        .lines()
        .filter(|line| line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

/// The value of the field `envelope-<field>` of the bundle at `path`, one
/// item for each line of the field.
fn bundle_field(path: &Path, field: &str) -> Vec<String> {
    let prefix = format!("# envelope-{field}: ");
    bundle_header(path)
        .iter()
        .filter_map(|line| line.strip_prefix(&prefix).map(str::to_owned))
        .collect()
}

/// The SHA-256 of each identity line of the bundle at `path`. A digest
/// compares two lines and holds no secret.
fn identity_digests(path: &Path) -> Vec<Vec<u8>> {
    fs::read_to_string(path)
        .expect("read the bundle")
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .map(|line| Sha256::digest(line.as_bytes()).to_vec())
        .collect()
}

/// A scratch directory for the tests of the bundles.
struct BundleDir {
    dir: ScratchDir,
}

impl BundleDir {
    fn new() -> BundleDir {
        BundleDir {
            dir: ScratchDir::new("envelope-acceptance-bundle"),
        }
    }

    fn root(&self) -> &Path {
        self.dir.root()
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root().join(name)
    }

    /// Runs the binary with `args` in the scratch directory.
    fn run(&self, args: &[&str]) -> Output {
        bundle_run(self.root(), args)
    }

    /// Makes a new identity `name` and gives its recipient string.
    fn keygen(&self, name: &str) -> String {
        let out = self.run(&["keygen", "-out", name]);
        assert_success(&out, b"", "keygen");
        self.recipient(name)
    }

    /// The recipient string of the file identity `name`.
    fn recipient(&self, name: &str) -> String {
        let out = self.run(&["recipient", "-identity", name]);
        assert_eq!(out.status.code(), Some(0), "recipient: {out:?}");
        String::from_utf8(out.stdout)
            .expect("UTF-8")
            .trim_end()
            .to_owned()
    }

    /// Runs `bind` with `args` and asserts a success that prints nothing.
    fn bind(&self, args: &[&str]) {
        let mut list = vec!["bind"];
        list.extend_from_slice(args);
        let out = self.run(&list);
        assert_success(&out, b"", &format!("{list:?}"));
    }

    /// Writes `len` bytes of input to `name`.
    fn input(&self, name: &str, len: usize) {
        fs::write(self.path(name), opaque(len)).expect("write the input");
    }

    /// Copies the shards and the manifest of `fixtures/<set>` to `shards`.
    fn copy_set(&self, set: &str) {
        let fixture = fixtures().join(set);
        let shards = self.path("shards");
        fs::create_dir_all(&shards).expect("create the shard directory");
        for entry in fs::read_dir(&fixture).expect("read the fixture") {
            let entry = entry.expect("read an entry");
            let name = entry.file_name();
            let name = name.to_str().expect("UTF-8");
            if name == "manifest.age" || name.starts_with("shard-") {
                fs::copy(entry.path(), shards.join(name)).expect("copy a fixture file");
            }
        }
    }

    /// Runs `split -identity <identity> -in <input> -out <out>` and asserts
    /// the two status lines of a split of `ciphertext_len` bytes into five
    /// shards.
    fn split(&self, identity: &str, input: &str, out: &str, ciphertext_len: usize) {
        let got = self.run(&["split", "-identity", identity, "-in", input, "-out", out]);
        assert_success(
            &got,
            &split_status(ciphertext_len, 5, out.as_bytes()),
            &format!("split -identity {identity} -out {out}"),
        );
    }

    /// Runs `restore` with the identities `identities`, `-in shards` and
    /// `-out out`.
    fn restore(&self, identities: &[&str], shards: &str, out: &str) -> Output {
        let mut list = vec!["restore"];
        for identity in identities {
            list.extend(["-identity", identity]);
        }
        list.extend(["-in", shards, "-out", out]);
        self.run(&list)
    }

    /// Asserts a restore of `len` bytes to `out` with exactly the status
    /// line on stderr.
    fn assert_restored(&self, out: &Output, len: usize, name: &str) {
        assert_success(
            out,
            format!("restored {len} bytes to {name}\n").as_bytes(),
            name,
        );
        assert_eq!(mode(&self.path(name)), 0o600, "the mode of {name}");
    }
}

// The ciphertext length of a split of 3000 bytes to two X25519 recipients.
// The Go binary of this tree prints it.
const TWO_RECIPIENTS_3000: usize = 3298;

// The demo of the phase. The Rust binary makes two identities and a bundle
// of both recipients, and splits to the bundle. The Rust binary restores
// with the bundle and the paper identity, and the Go binary restores with
// the bundle alone. Each output is the input, byte for byte.
#[test]
fn test_bundles_phase_demo() {
    let dir = BundleDir::new();
    let main = dir.keygen("main.txt");
    let paper = dir.keygen("paper.txt");
    dir.bind(&[
        "-identity",
        "main.txt",
        "-recipient",
        &main,
        "-recipient",
        &paper,
        "-out",
        "bundle.txt",
    ]);
    assert_eq!(
        mode(&dir.path("bundle.txt")),
        0o600,
        "the mode of the bundle"
    );
    dir.input("secret.bin", 3000);
    dir.split("bundle.txt", "secret.bin", "shards/", TWO_RECIPIENTS_3000);
    let shards = dir.path("shards");
    let mut want: Vec<String> = (0..5).map(shard_name).collect();
    want.insert(0, "manifest.age".to_owned());
    assert_eq!(names(&shards), want, "the files of the shard set");
    assert_eq!(mode(&shards), 0o700, "the mode of -out");

    let out = dir.restore(&["bundle.txt", "paper.txt"], "shards/", "restored.bin");
    dir.assert_restored(&out, 3000, "restored.bin");
    assert_same_file(&dir.path("secret.bin"), &dir.path("restored.bin"));

    let out = go_in(
        dir.root(),
        &[
            "restore",
            "-identity",
            "bundle.txt",
            "-in",
            "shards/",
            "-out",
            "go.bin",
        ],
    );
    dir.assert_restored(&out, 3000, "go.bin");
    assert_same_file(&dir.path("secret.bin"), &dir.path("go.bin"));
}

// bind create: the bundle has mode 0600, the header of the Go format with
// the recipients in the order given, and one identity line for each
// -identity. recipient prints the recorded set. An existing -out gives the
// Go text and keeps its bytes.
#[test]
fn test_bind_create_makes_a_bundle() {
    let dir = BundleDir::new();
    let main = dir.keygen("main.txt");
    let paper = dir.keygen("paper.txt");
    dir.bind(&[
        "-identity",
        "main.txt",
        "-identity",
        "paper.txt",
        "-recipient",
        &paper,
        "-recipient",
        &main,
        "-out",
        "bundle.txt",
    ]);
    let bundle = dir.path("bundle.txt");
    assert_eq!(mode(&bundle), 0o600, "the mode of the bundle");
    let header = bundle_header(&bundle);
    assert_eq!(
        header.first().map(String::as_str),
        Some("# envelope-bundle: v1")
    );
    let key_id = bundle_field(&bundle, "mac-key-id");
    assert!(
        matches!(key_id.as_slice(), [id] if id.len() == 32
            && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))),
        "the key id: {key_id:?}"
    );
    assert_eq!(
        bundle_field(&bundle, "recipient"),
        [paper.clone(), main.clone()]
    );
    assert_eq!(bundle_field(&bundle, "pin").len(), 1, "one pin line");
    let lines: Vec<Vec<u8>> = ["main.txt", "paper.txt"]
        .iter()
        .flat_map(|name| identity_digests(&dir.path(name)))
        .collect();
    assert_eq!(identity_digests(&bundle), lines, "the identity lines");

    let out = dir.run(&["recipient", "-identity", "bundle.txt"]);
    assert_streams(
        &out,
        0,
        format!("{paper}\n{main}\n").as_bytes(),
        b"",
        "recipient",
    );

    let before = fs::read(&bundle).expect("read the bundle");
    let out = dir.run(&[
        "bind",
        "-identity",
        "main.txt",
        "-recipient",
        &main,
        "-out",
        "bundle.txt",
    ]);
    assert_streams(
        &out,
        1,
        b"",
        b"identity file already exists\n",
        "bind onto a bundle",
    );
    assert!(
        fs::read(&bundle).expect("read") == before,
        "bind changed the bundle"
    );

    let out = dir.run(&["bind", "-identity", "main.txt", "-out", "none.txt"]);
    assert_streams(
        &out,
        1,
        b"",
        b"identity bundle requires at least one recipient: get the public recipient from the \
          plugin's own listing\n",
        "bind with no recipient",
    );
    assert!(!dir.path("none.txt").exists(), "bind made -out");
}

// bind -add-recipient keeps the key id and adds the recipient. A set that
// was split before the update still restores with the bundle. A set that is
// split after the update restores with the new recipient (TestBindAddRecipientOldSet).
#[test]
fn test_bind_add_recipient_keeps_the_key_id() {
    let dir = BundleDir::new();
    let main = dir.keygen("main.txt");
    let paper = dir.keygen("paper.txt");
    dir.bind(&[
        "-identity",
        "main.txt",
        "-recipient",
        &main,
        "-out",
        "bundle.txt",
    ]);
    let bundle = dir.path("bundle.txt");
    let key_id = bundle_field(&bundle, "mac-key-id");
    dir.input("secret.bin", 3000);
    let old = dir.run(&[
        "split",
        "-identity",
        "bundle.txt",
        "-in",
        "secret.bin",
        "-out",
        "old",
    ]);
    assert_eq!(
        old.status.code(),
        Some(0),
        "split before the update: {old:?}"
    );

    dir.bind(&["-bundle", "bundle.txt", "-add-recipient", &paper]);
    assert_eq!(
        bundle_field(&bundle, "mac-key-id"),
        key_id,
        "the key id changed"
    );
    assert_eq!(bundle_field(&bundle, "recipient"), [main, paper]);
    assert_eq!(mode(&bundle), 0o600, "the mode of the bundle");

    let out = dir.restore(&["bundle.txt"], "old", "old.bin");
    dir.assert_restored(&out, 3000, "old.bin");
    assert_same_file(&dir.path("secret.bin"), &dir.path("old.bin"));

    dir.split("bundle.txt", "secret.bin", "new", TWO_RECIPIENTS_3000);
    fs::copy(&bundle, dir.path("paper-bundle.txt")).expect("copy the bundle");
    dir.bind(&[
        "-bundle",
        "paper-bundle.txt",
        "-replace-identity",
        "paper.txt",
    ]);
    let out = dir.restore(&["paper-bundle.txt"], "new", "new.bin");
    dir.assert_restored(&out, 3000, "new.bin");
    assert_same_file(&dir.path("secret.bin"), &dir.path("new.bin"));
}

// bind -replace-identity keeps the header byte for byte, also the pin, and
// replaces the identity lines. A set that was split with the old bundle
// restores with the new bundle alone (TestBindReplaceIdentityRestores).
#[test]
fn test_bind_replace_identity_keeps_the_pin() {
    let dir = BundleDir::new();
    let main = dir.keygen("main.txt");
    let paper = dir.keygen("paper.txt");
    dir.bind(&[
        "-identity",
        "main.txt",
        "-recipient",
        &main,
        "-recipient",
        &paper,
        "-out",
        "bundle.txt",
    ]);
    let bundle = dir.path("bundle.txt");
    let header = bundle_header(&bundle);
    dir.input("secret.bin", 3000);
    dir.split("bundle.txt", "secret.bin", "shards", TWO_RECIPIENTS_3000);

    dir.bind(&["-bundle", "bundle.txt", "-replace-identity", "paper.txt"]);
    assert_eq!(bundle_header(&bundle), header, "the header changed");
    assert_eq!(
        identity_digests(&bundle),
        identity_digests(&dir.path("paper.txt")),
        "the identity lines"
    );
    assert_eq!(mode(&bundle), 0o600, "the mode of the bundle");
    let out = dir.restore(&["bundle.txt"], "shards", "out.bin");
    dir.assert_restored(&out, 3000, "out.bin");
    assert_same_file(&dir.path("secret.bin"), &dir.path("out.bin"));
}

// recipient of a bundle prints the recorded set, one line for each
// recipient, in bundle order: the Go-written bundles of fixtures/v2-native
// and fixtures/v2-plugin-and-native.
#[test]
fn test_recipient_of_a_bundle_prints_the_recorded_set() {
    let dir = BundleDir::new();
    write_native_bundle(&dir.path("native.txt"));
    fs::copy(
        fixtures().join("v2-plugin-and-native/bundle.txt"),
        dir.path("plugin.txt"),
    )
    .expect("copy the bundle");
    for name in ["native.txt", "plugin.txt"] {
        let recorded = bundle_field(&dir.path(name), "recipient");
        assert_eq!(recorded.len(), 2, "{name}");
        let out = dir.run(&["recipient", "-identity", name]);
        let want: String = recorded.iter().map(|r| format!("{r}\n")).collect();
        assert_streams(&out, 0, want.as_bytes(), b"", name);
    }
}

// The Go-written set of fixtures/v2-native: restore with the bundle gives
// the payload, verify reports a healthy set, and each identity alone in a
// copy of the bundle restores the set (TestFixtureV2NativeEachRecipient).
#[test]
fn test_restore_the_go_v2_native_set() {
    let dir = BundleDir::new();
    dir.copy_set("v2-native");
    write_native_bundle(&dir.path("bundle.txt"));
    let payload = Payload::of(&fixtures().join("v2-native"));

    let out = dir.restore(&["bundle.txt"], "shards", "out.bin");
    dir.assert_restored(&out, payload.len, "out.bin");
    assert_eq!(Payload::of_file(&dir.path("out.bin")), payload);

    let before = snapshot(dir.root());
    let out = dir.run(&["verify", "-identity", "bundle.txt", "-in", "shards"]);
    let report = report_text(
        3,
        &slot_states(5, &[], ""),
        &format!("payload ok: {} bytes", payload.len),
        "healthy",
    );
    assert_streams(&out, 0, report.as_bytes(), b"", "verify");
    assert_eq!(snapshot(dir.root()), before, "verify changed a file");

    for name in ["a", "b"] {
        let identity = format!("{name}.identity.txt");
        write_split_identity(
            &format!("v2-native/{name}.identity.bech32data"),
            &dir.path(&identity),
        );
        let copy = format!("{name}-bundle.txt");
        fs::copy(dir.path("bundle.txt"), dir.path(&copy)).expect("copy the bundle");
        dir.bind(&["-bundle", &copy, "-replace-identity", &identity]);
        let out_name = format!("{name}.bin");
        let out = dir.restore(&[&copy], "shards", &out_name);
        dir.assert_restored(&out, payload.len, &out_name);
        assert_eq!(Payload::of_file(&dir.path(&out_name)), payload, "{name}");
    }
}

// The Go-written set of fixtures/v2-plugin-and-native, split to a plugin
// recipient and the paper recipient: the bundle and the paper identity
// restore it, and verify reports a healthy set. The native paper identity
// comes first and opens each blob, so no plugin starts and the run needs
// no terminal. As in Go, the set has a plugin identity, so stderr starts
// with the budget line, and it has no `using <path>` line, because the set
// has a native X25519 identity.
#[test]
fn test_restore_the_plugin_and_native_set_with_the_paper_identity() {
    let dir = BundleDir::new();
    dir.copy_set("v2-plugin-and-native");
    fs::copy(
        fixtures().join("v2-plugin-and-native/bundle.txt"),
        dir.path("bundle.txt"),
    )
    .expect("copy the bundle");
    write_split_identity(
        "v2-plugin-and-native/paper.identity.bech32data",
        &dir.path("paper.txt"),
    );
    let payload = Payload::of(&fixtures().join("v2-plugin-and-native"));

    let out = dir.restore(&["bundle.txt", "paper.txt"], "shards", "out.bin");
    assert_success(
        &out,
        format!("{BUDGET_LINE}restored {} bytes to out.bin\n", payload.len).as_bytes(),
        "restore",
    );
    assert_eq!(mode(&dir.path("out.bin")), 0o600, "the mode of out.bin");
    assert_eq!(Payload::of_file(&dir.path("out.bin")), payload);

    let out = dir.run(&[
        "verify",
        "-identity",
        "bundle.txt",
        "-identity",
        "paper.txt",
        "-in",
        "shards",
    ]);
    let report = report_text(
        3,
        &slot_states(5, &[], ""),
        &format!("payload ok: {} bytes", payload.len),
        "healthy",
    );
    assert_streams(&out, 0, report.as_bytes(), BUDGET_LINE.as_bytes(), "verify");
}

/// The Go budget line of a run with one plugin identity, one directory,
/// one manifest copy and a pin.
const BUDGET_LINE: &str = "this run needs 3 plugin interactions, each of which may prompt\n";

/// The Go text of `ErrNoPinTerminal`.
const NO_PIN_TERMINAL: &str = "this identity needs a PIN and there is no terminal to ask on\n";

#[test]
fn new_session_helper() {
    new_session::helper();
}

// A bundle whose only identity is a plugin stub, with no plugin on PATH and
// no terminal. restore stops before any plugin starts with the Go text of
// ErrNoPinTerminal and exit code 1, and writes no file. split to the
// recorded set, which holds a plugin recipient, starts the plugin before
// the pin, as in Go. The wrap fails with the Go text of the plugin client,
// exit code 1, and -out stays empty.
#[test]
fn test_bundle_with_only_a_plugin_stub() {
    let dir = BundleDir::new();
    dir.copy_set("v2-plugin-and-native");
    fs::copy(
        fixtures().join("v2-plugin-and-native/bundle.txt"),
        dir.path("bundle.txt"),
    )
    .expect("copy the bundle");

    let (code, out) = new_session::run_in_new_session(
        Path::new(env!("CARGO_BIN_EXE_envelope")),
        &[
            "restore",
            "-identity",
            "bundle.txt",
            "-in",
            "shards",
            "-out",
            "out.bin",
        ],
        dir.root(),
        &[("PATH", "/nonexistent/envelope-acceptance-no-plugin".into())],
    );
    assert_eq!(code, Some(1), "restore: {out:?}");
    assert!(out.stdout.is_empty(), "restore printed on stdout");
    assert_stderr(&out, NO_PIN_TERMINAL.as_bytes(), "restore");
    assert!(!dir.path("out.bin").exists(), "restore wrote -out");
    assert!(!dir.path("out.bin.partial").exists(), "a .partial is left");

    dir.input("secret.bin", 3000);
    let out = run_with_no_plugin(
        Path::new(env!("CARGO_BIN_EXE_envelope")),
        dir.root(),
        &[
            "split",
            "-identity",
            "bundle.txt",
            "-in",
            "secret.bin",
            "-out",
            "new",
        ],
    );
    assert_streams(&out, 1, b"", missing_plugin().as_bytes(), "split");
    let entries = fs::read_dir(dir.path("new")).expect("-out is made").count();
    assert_eq!(entries, 0, "split wrote a file");
}

/// The Go error of a wrap to `PLUGIN_RECIPIENT` at the position `index`,
/// with no plugin on `PATH`.
fn missing_plugin_at(index: usize) -> String {
    format!(
        "failed to wrap key for recipient #{index}: envfixture plugin: couldn't start plugin: \
         \"envfixture\" plugin not found: exec: \"age-plugin-envfixture\": executable file not \
         found in $PATH\n"
    )
}

/// The Go error of a wrap to `PLUGIN_RECIPIENT` as the first recipient.
fn missing_plugin() -> String {
    missing_plugin_at(0)
}

/// Runs `binary` with `args` in `dir`, with a `PATH` that has no plugin and
/// stdin from /dev/null.
#[expect(
    clippy::disallowed_types,
    reason = "an acceptance test runs the binaries with no plugin"
)]
fn run_with_no_plugin(binary: &Path, dir: &Path, args: &[&str]) -> Output {
    let out = std::process::Command::new(binary)
        .env("PATH", "/nonexistent/envelope-acceptance-no-plugin")
        .env_remove("AGEDEBUG")
        .args(args)
        .current_dir(dir)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run the binary");
    assert_no_identity_text(&out);
    out
}

// A plugin recipient string on split and on bind is a recipient. With no
// plugin on PATH, both binaries fail at the wrap with the same text and
// exit code 1. split prints the sole-recipient warning first, and leaves
// an empty -out. bind writes no bundle.
#[test]
fn test_plugin_recipient_string_with_no_plugin_fails_at_the_wrap() {
    let mut results = Vec::new();
    for binary in [Path::new(env!("CARGO_BIN_EXE_envelope")), go_binary()] {
        let dir = BundleDir::new();
        let main = dir.keygen("main.txt");
        dir.input("secret.bin", 3000);
        let split = run_with_no_plugin(
            binary,
            dir.root(),
            &[
                "split",
                "-identity",
                "main.txt",
                "-recipient",
                PLUGIN_RECIPIENT,
                "-in",
                "secret.bin",
                "-out",
                "shards",
            ],
        );
        let entries = fs::read_dir(dir.path("shards"))
            .expect("-out is made")
            .count();
        assert_eq!(entries, 0, "split wrote a file");
        let bind = run_with_no_plugin(
            binary,
            dir.root(),
            &[
                "bind",
                "-identity",
                "main.txt",
                "-recipient",
                &main,
                "-recipient",
                PLUGIN_RECIPIENT,
                "-out",
                "bundle.txt",
            ],
        );
        assert!(!dir.path("bundle.txt").exists(), "bind wrote a bundle");
        results.push((split, bind));
    }
    let (go_split, go_bind) = results.pop().expect("Go");
    let (split, bind) = results.pop().expect("Rust");
    let warning = format!(
        "only one recipient ({PLUGIN_RECIPIENT}): if that key is lost, reset or replaced by a \
         firmware recall, this payload is gone. `envelope bind -add-recipient` adds a recovery \
         recipient, but only for future splits.\n"
    );
    let want = format!("{warning}{}", missing_plugin());
    assert_streams(&go_split, 1, b"", want.as_bytes(), "go split -recipient");
    assert_streams(&split, 1, b"", want.as_bytes(), "split -recipient");
    let want = missing_plugin_at(1);
    assert_streams(&go_bind, 1, b"", want.as_bytes(), "go bind");
    assert_streams(&bind, 1, b"", want.as_bytes(), "bind -recipient");
}

// Phase P7: hybrid keys.
//
// The demo of the phase:
//
//     envelope bind -identity pq.txt -recipient age1pq1... -out bundle.txt
//     envelope split   -identity bundle.txt -in secret.bin -out shards/
//     envelope restore -identity bundle.txt -in shards/ -out restored.bin
//     envelope-go restore -identity bundle.txt -in shards/ -out go.bin
//     envelope restore -identity go-pq-bundle.txt -in go-shards/ -out from-go.bin
//
// The hybrid identities are the Go-written files of `fixtures/v2-hybrid` and
// `fixtures/age/keys`: the Go binary has no hybrid keygen. Each expected
// stream is the stream of the Go binary of this tree.

/// Runs the binary under test of this phase in `dir`.
fn hybrid_run<S: AsRef<OsStr>>(dir: &Path, args: &[S]) -> Output {
    rust_in(dir, args)
}

/// The ciphertext length of a split of 3000 bytes to one hybrid recipient.
/// The Go binary of this tree prints it.
const ONE_HYBRID_3000: usize = 4659;

/// The ciphertext length of a split of 3000 bytes to two hybrid recipients.
/// The Go binary of this tree prints it.
const TWO_HYBRID_3000: usize = 6216;

/// The recipient string of the hybrid identity of `fixtures/v2-hybrid`.
fn pq_recipient() -> String {
    fs::read_to_string(fixtures().join("v2-hybrid/pq.recipient.txt"))
        .expect("read the hybrid recipient")
        .trim_end()
        .to_owned()
}

/// The recipient string in the `# public key:` comment of the hybrid
/// identity file at `path`. age-keygen writes the comment.
fn public_key_comment(path: &Path) -> String {
    fs::read_to_string(path)
        .expect("read the hybrid identity")
        .lines()
        .find_map(|line| line.strip_prefix("# public key: "))
        .expect("the public key comment")
        .to_owned()
}

/// A scratch directory for the tests of the hybrid keys. It holds a copy of
/// the hybrid identity of `fixtures/v2-hybrid` in `pq.txt`, a copy of the
/// hybrid identity of `fixtures/age/keys` in `other.txt`, and the Go-written
/// set and bundle of `fixtures/v2-hybrid` in `go-shards/` and
/// `go-pq-bundle.txt`.
struct HybridDir {
    dir: BundleDir,
}

impl HybridDir {
    fn new() -> HybridDir {
        let dir = BundleDir::new();
        for (fixture, name) in [
            ("v2-hybrid/pq.identity.txt", "pq.txt"),
            ("age/keys/pq.identity.txt", "other.txt"),
            ("v2-hybrid/bundle.txt", "go-pq-bundle.txt"),
        ] {
            fs::copy(fixtures().join(fixture), dir.path(name)).expect("copy a fixture");
            fs::set_permissions(dir.path(name), fs::Permissions::from_mode(0o600))
                .expect("set the mode");
        }
        dir.copy_set("v2-hybrid");
        fs::rename(dir.path("shards"), dir.path("go-shards")).expect("rename the set");
        HybridDir { dir }
    }

    fn root(&self) -> &Path {
        self.dir.root()
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path(name)
    }

    /// Runs the binary of this phase with `args` in the scratch directory.
    fn run(&self, args: &[&str]) -> Output {
        hybrid_run(self.root(), args)
    }

    /// Runs `bind` with `args` and asserts a success that prints nothing.
    fn bind(&self, args: &[&str]) {
        let mut list = vec!["bind"];
        list.extend_from_slice(args);
        let out = self.run(&list);
        assert_success(&out, b"", &format!("{list:?}"));
    }

    /// Runs `split -identity <identity> -in secret.bin -out <out>` and
    /// asserts the two status lines of a split of `ciphertext_len` bytes
    /// into five shards.
    fn split(&self, identity: &str, out: &str, ciphertext_len: usize) {
        let got = self.run(&[
            "split",
            "-identity",
            identity,
            "-in",
            "secret.bin",
            "-out",
            out,
        ]);
        assert_success(
            &got,
            &split_status(ciphertext_len, 5, out.as_bytes()),
            &format!("split -identity {identity}"),
        );
    }

    /// Runs `restore -identity <identity> -in <shards> -out <out>`.
    fn restore(&self, identity: &str, shards: &str, out: &str) -> Output {
        self.run(&["restore", "-identity", identity, "-in", shards, "-out", out])
    }

    /// Asserts a restore of `len` bytes to `out`.
    fn assert_restored(&self, out: &Output, len: usize, name: &str) {
        self.dir.assert_restored(out, len, name);
    }
}

// The demo of the phase. The binary binds the hybrid identity to its
// recipient, splits to the bundle and restores. The Go binary restores the
// same set. The binary restores the Go-written set of fixtures/v2-hybrid
// with the Go-written bundle.
#[test]
fn test_hybrid_keys_phase_demo() {
    let dir = HybridDir::new();
    let pq = pq_recipient();
    dir.bind(&[
        "-identity",
        "pq.txt",
        "-recipient",
        &pq,
        "-out",
        "bundle.txt",
    ]);
    assert_eq!(
        mode(&dir.path("bundle.txt")),
        0o600,
        "the mode of the bundle"
    );
    assert_eq!(bundle_field(&dir.path("bundle.txt"), "recipient"), [pq]);
    dir.dir.input("secret.bin", 3000);
    dir.split("bundle.txt", "shards/", ONE_HYBRID_3000);

    let out = dir.restore("bundle.txt", "shards/", "restored.bin");
    dir.assert_restored(&out, 3000, "restored.bin");
    assert_same_file(&dir.path("secret.bin"), &dir.path("restored.bin"));

    let out = go_in(
        dir.root(),
        &[
            "restore",
            "-identity",
            "bundle.txt",
            "-in",
            "shards/",
            "-out",
            "go.bin",
        ],
    );
    dir.assert_restored(&out, 3000, "go.bin");
    assert_same_file(&dir.path("secret.bin"), &dir.path("go.bin"));

    let payload = Payload::of(&fixtures().join("v2-hybrid"));
    let out = dir.restore("go-pq-bundle.txt", "go-shards/", "from-go.bin");
    dir.assert_restored(&out, payload.len, "from-go.bin");
    assert_eq!(Payload::of_file(&dir.path("from-go.bin")), payload);
}

// The Go-written set of fixtures/v2-hybrid: the Go-written bundle restores
// it to the recorded digest, and verify reports a healthy set and changes no
// file.
#[test]
fn test_restore_and_verify_the_go_v2_hybrid_set() {
    let dir = HybridDir::new();
    let payload = Payload::of(&fixtures().join("v2-hybrid"));
    let out = dir.restore("go-pq-bundle.txt", "go-shards", "out.bin");
    dir.assert_restored(&out, payload.len, "out.bin");
    assert_eq!(Payload::of_file(&dir.path("out.bin")), payload);

    let before = snapshot(dir.root());
    let out = dir.run(&[
        "verify",
        "-identity",
        "go-pq-bundle.txt",
        "-in",
        "go-shards",
    ]);
    let report = report_text(
        3,
        &slot_states(5, &[], ""),
        &format!("payload ok: {} bytes", payload.len),
        "healthy",
    );
    assert_streams(&out, 0, report.as_bytes(), b"", "verify");
    assert_eq!(snapshot(dir.root()), before, "verify changed a file");
}

// recipient of the Go-written hybrid bundle prints the recorded hybrid
// recipient on one line, and changes no file.
#[test]
fn test_recipient_of_a_hybrid_bundle_prints_the_recorded_set() {
    let dir = HybridDir::new();
    let before = snapshot(dir.root());
    let out = dir.run(&["recipient", "-identity", "go-pq-bundle.txt"]);
    let want = format!("{}\n", pq_recipient());
    assert_streams(&out, 0, want.as_bytes(), b"", "recipient");
    assert_eq!(snapshot(dir.root()), before, "recipient changed a file");
}

// A bundle of another hybrid identity does not open the Go-written set:
// restore and verify give "no identity matched", exit code 1, and change no
// file.
#[test]
fn test_restore_with_a_wrong_hybrid_identity() {
    let dir = HybridDir::new();
    let other = public_key_comment(&dir.path("other.txt"));
    dir.bind(&[
        "-identity",
        "other.txt",
        "-recipient",
        &other,
        "-out",
        "wrong.txt",
    ]);
    let before = snapshot(dir.root());
    let want = b"no identity matched the file: wrong.txt\n";
    let out = dir.restore("wrong.txt", "go-shards", "out.bin");
    assert_streams(&out, 1, b"", want, "restore");
    let out = dir.run(&["verify", "-identity", "wrong.txt", "-in", "go-shards"]);
    assert_streams(&out, 1, b"", want, "verify");
    assert_eq!(snapshot(dir.root()), before, "a file changed");
}

// A bundle of two hybrid recipients: the split restores with the bundle,
// and with a copy of the bundle that holds the other identity. The Go binary
// restores the set with each bundle.
#[test]
fn test_split_to_two_hybrid_recipients() {
    let dir = HybridDir::new();
    let (pq, other) = (pq_recipient(), public_key_comment(&dir.path("other.txt")));
    dir.bind(&[
        "-identity",
        "pq.txt",
        "-recipient",
        &pq,
        "-recipient",
        &other,
        "-out",
        "two.txt",
    ]);
    assert_eq!(bundle_field(&dir.path("two.txt"), "recipient"), [pq, other]);
    fs::copy(dir.path("two.txt"), dir.path("two-other.txt")).expect("copy the bundle");
    dir.bind(&["-bundle", "two-other.txt", "-replace-identity", "other.txt"]);
    dir.dir.input("secret.bin", 3000);
    dir.split("two.txt", "shards", TWO_HYBRID_3000);

    for bundle in ["two.txt", "two-other.txt"] {
        let name = format!("{bundle}.bin");
        let out = dir.restore(bundle, "shards", &name);
        dir.assert_restored(&out, 3000, &name);
        assert_same_file(&dir.path("secret.bin"), &dir.path(&name));
        let go_name = format!("{bundle}.go.bin");
        let out = go_in(
            dir.root(),
            &[
                "restore",
                "-identity",
                bundle,
                "-in",
                "shards",
                "-out",
                &go_name,
            ],
        );
        dir.assert_restored(&out, 3000, &go_name);
        assert_same_file(&dir.path("secret.bin"), &dir.path(&go_name));
    }
}

/// The bech32 characters, in the order of their values.
const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// The bech32 checksum of the values `values`.
fn bech32_polymod(values: &[u8]) -> u32 {
    const GENERATOR: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, g) in GENERATOR.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

/// The lowercase bech32 string of `data` with the human-readable part `hrp`,
/// with no length limit.
fn bech32_encode(hrp: &str, data: &[u8]) -> String {
    let mut groups = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            groups.push(u8::try_from((acc >> bits) & 31).expect("5 bits"));
        }
    }
    if bits > 0 {
        groups.push(u8::try_from((acc << (5 - bits)) & 31).expect("5 bits"));
    }
    let mut values: Vec<u8> = hrp.bytes().map(|c| c >> 5).collect();
    values.push(0);
    values.extend(hrp.bytes().map(|c| c & 31));
    values.extend(&groups);
    values.extend([0; 6]);
    let pm = bech32_polymod(&values) ^ 1;
    groups.extend((0..6).map(|i| u8::try_from((pm >> (5 * (5 - i))) & 31).expect("5 bits")));
    let mut s = format!("{hrp}1");
    s.extend(
        groups
            .iter()
            .map(|&g| char::from(BECH32_CHARSET[usize::from(g)])),
    );
    s
}

/// The data bytes of the lowercase bech32 string `s`, with no check of the
/// checksum.
fn bech32_data(s: &str) -> Vec<u8> {
    let (_, data) = s.rsplit_once('1').expect("a separator");
    let data = &data.as_bytes()[..data.len() - 6];
    let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for &c in data {
        let value = BECH32_CHARSET
            .iter()
            .position(|&x| x == c)
            .expect("a bech32 character");
        acc = (acc << 5) | u32::try_from(value).expect("5 bits");
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).expect("8 bits"));
        }
    }
    out
}

/// The rows of a mixed set with a low-order key: an X25519 recipient of the
/// point 0, and the hybrid recipient `pq` with the X25519 point 0. age
/// parses each one and refuses it at the wrap. Go wraps in list order, so
/// the wrap error comes before the label error, with the index of the
/// recipient. Each row is in each order, on split, bind create and bind
/// -add-recipient.
fn low_order_rows(x25519: &str, pq: &str) -> Vec<(&'static str, Vec<String>)> {
    let low_x25519 = bech32_encode("age", &[0; 32]);
    let mut key = bech32_data(pq);
    let at = key.len() - 32;
    key[at..].fill(0);
    let low_hybrid = bech32_encode("age1pq", &key);
    let own = |args: &[&str]| args.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>();
    let pairs: [(&'static str, &'static str, &str, &str); 4] = [
        (
            "split, x25519, low hybrid",
            "bind, x25519, low hybrid",
            x25519,
            &low_hybrid,
        ),
        (
            "split, low hybrid, x25519",
            "bind, low hybrid, x25519",
            &low_hybrid,
            x25519,
        ),
        (
            "split, low x25519, hybrid",
            "bind, low x25519, hybrid",
            &low_x25519,
            pq,
        ),
        (
            "split, hybrid, low x25519",
            "bind, hybrid, low x25519",
            pq,
            &low_x25519,
        ),
    ];
    let mut rows = Vec::new();
    for (split, bind, first, second) in pairs {
        rows.push((
            split,
            own(&[
                "split",
                "-identity",
                "x.txt",
                "-recipient",
                first,
                "-recipient",
                second,
                "-in",
                "secret.bin",
                "-out",
                "shards",
            ]),
        ));
        rows.push((
            bind,
            own(&[
                "bind",
                "-identity",
                "x.txt",
                "-recipient",
                first,
                "-recipient",
                second,
                "-out",
                "new.txt",
            ]),
        ));
    }
    // The bundle records an X25519 recipient, or the hybrid recipient pq.
    rows.push((
        "add, low hybrid to an X25519 bundle",
        own(&[
            "bind",
            "-bundle",
            "x-bundle.txt",
            "-add-recipient",
            &low_hybrid,
        ]),
    ));
    rows.push((
        "add, low x25519 to the hybrid bundle",
        own(&[
            "bind",
            "-bundle",
            "go-pq-bundle.txt",
            "-add-recipient",
            &low_x25519,
        ]),
    ));
    rows
}

// A mixed recipient set on split -recipient, bind -recipient and bind
// -add-recipient, and the hybrid inputs near it: the binary gives the exit
// code, the stdout and the stderr of the Go binary. The rows are the cases
// of the review: the errors that Go gives before its encrypt (a -out with an
// entry, a -out that is a file, a missing -in), a hybrid identity that Go
// does not load, the disjoint warning of the hybrid bundle, an age1pq
// string of a wrong length, and recipient of a bare hybrid identity. Go
// makes -out before its encrypt refuses the set. The binary makes no file
// (known-differences.md).
#[test]
fn test_mixed_recipient_set_gives_the_go_refusal() {
    let dir = HybridDir::new();
    let x25519 = dir.dir.keygen("x.txt");
    dir.dir.bind(&[
        "-identity",
        "x.txt",
        "-recipient",
        &x25519,
        "-out",
        "x-bundle.txt",
    ]);
    dir.dir.input("secret.bin", 3000);
    fs::create_dir(dir.path("full")).expect("mkdir");
    fs::write(dir.path("full/entry"), b"x").expect("write");
    fs::write(dir.path("file.out"), b"x").expect("write");
    let pq_line = fs::read_to_string(dir.path("pq.txt")).expect("read");
    fs::write(dir.path("garbage.txt"), format!("{pq_line}garbage\n")).expect("write");
    fs::copy(
        fixtures().join("malformed/identity-hybrid-corrupt/pq.identity.txt"),
        dir.path("corrupt.txt"),
    )
    .expect("copy");
    let pq = pq_recipient();
    let other = public_key_comment(&dir.path("other.txt"));
    let split = |identity: &'static str, out: &'static str, input: &'static str| {
        move |recipients: &[&str]| {
            let mut args = vec!["split", "-identity", identity, "-in", input, "-out", out];
            for recipient in recipients {
                args.extend(["-recipient", recipient]);
            }
            args.iter()
                .map(|arg| (*arg).to_owned())
                .collect::<Vec<String>>()
        }
    };
    let owned = |args: &[&str]| {
        args.iter()
            .map(|arg| (*arg).to_owned())
            .collect::<Vec<String>>()
    };
    let rows: Vec<(&str, Vec<String>)> = vec![
        (
            "split",
            split("x.txt", "shards", "secret.bin")(&[&x25519, &pq]),
        ),
        (
            "split, hybrid first",
            split("x.txt", "shards", "secret.bin")(&[&pq, &x25519]),
        ),
        (
            "split, -out with an entry",
            split("x.txt", "full", "secret.bin")(&[&x25519, &pq]),
        ),
        (
            "split, -out is a file",
            split("x.txt", "file.out", "secret.bin")(&[&x25519, &pq]),
        ),
        (
            "split, missing -in",
            split("x.txt", "shards", "nope.bin")(&[&x25519, &pq]),
        ),
        (
            "split, bare hybrid",
            split("pq.txt", "shards", "secret.bin")(&[&x25519, &pq]),
        ),
        (
            "split, corrupt hybrid",
            split("corrupt.txt", "shards", "secret.bin")(&[&x25519, &pq]),
        ),
        (
            "split, hybrid and garbage",
            split("garbage.txt", "shards", "secret.bin")(&[&x25519, &pq]),
        ),
        (
            "split, hybrid bundle, disjoint",
            split("go-pq-bundle.txt", "shards", "secret.bin")(&[&other, &x25519]),
        ),
        (
            "split, short age1pq",
            split("x.txt", "shards", "secret.bin")(&[&x25519, "age1pq1kvzza2"]),
        ),
        (
            "bind",
            owned(&[
                "bind",
                "-identity",
                "x.txt",
                "-recipient",
                &pq,
                "-recipient",
                &x25519,
                "-out",
                "new.txt",
            ]),
        ),
        (
            "bind, hybrid line",
            owned(&[
                "bind",
                "-identity",
                "pq.txt",
                "-recipient",
                &pq,
                "-recipient",
                &x25519,
                "-out",
                "new.txt",
            ]),
        ),
        (
            "bind, hybrid line and garbage",
            owned(&[
                "bind",
                "-identity",
                "garbage.txt",
                "-recipient",
                &pq,
                "-recipient",
                &x25519,
                "-out",
                "new.txt",
            ]),
        ),
        (
            "bind -add-recipient",
            owned(&["bind", "-bundle", "x-bundle.txt", "-add-recipient", &pq]),
        ),
        (
            "bind -add-recipient, short age1pq",
            owned(&[
                "bind",
                "-bundle",
                "x-bundle.txt",
                "-add-recipient",
                "age1pq1kvzza2",
            ]),
        ),
        (
            "recipient, bare hybrid",
            owned(&["recipient", "-identity", "pq.txt"]),
        ),
        (
            "recipient, corrupt hybrid",
            owned(&["recipient", "-identity", "corrupt.txt"]),
        ),
    ];
    let mut rows = rows;
    rows.extend(low_order_rows(&x25519, &pq));
    for (name, args) in rows {
        let go = go_in(dir.root(), &args);
        assert_ne!(go.status.code(), Some(0), "{name}: Go {go:?}");
        // Go leaves the empty -out of the split. Remove it before the run of
        // the binary. remove_dir refuses a directory that is not empty.
        let _ = fs::remove_dir(dir.path("shards"));
        let before = snapshot(dir.root());
        let out = rust_in(dir.root(), &args);
        let code = go.status.code().expect("an exit code");
        assert_streams(&out, code, &go.stdout, &go.stderr, name);
        assert_eq!(snapshot(dir.root()), before, "{name}: a file changed");
    }
}
