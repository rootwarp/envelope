//! The acceptance tests of each phase of the port, against the built binary.
//!
//! The first issue of a phase writes the acceptance tests of the phase with
//! the mark `#[ignore = "<phase>"]`. The last issue of the phase removes the
//! mark. A phase is complete when no test has its mark.
//!
//! No tracked file holds a native identity line, so a test assembles the
//! prefix of the line at run time.

#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Output;

use common::ScratchDir;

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
