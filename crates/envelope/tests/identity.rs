//! The behaviour of `keygen` and `recipient` with a file identity, in the
//! process through `run`.
//!
//! The Go sources of the tests are `cmd/envelope/recipient_test.go`,
//! `main_test.go` and `streams_test.go`. Each expected stderr is the full
//! stderr of the Go binary of this tree for the same input. No tracked file
//! holds a native identity line, so a test makes each identity line at run
//! time.

#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod common;

use std::ffi::OsString;
use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use common::ScratchDir;
use envelope_pipeline::{Cancel, Session};

const EXIT_OK: i32 = 0;
const EXIT_FAILURE: i32 = 1;

/// The human-readable part of a native identity line.
const IDENTITY_HRP: &str = "AGE-SECRET-KEY-";

/// The bech32 data characters.
const BECH32: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// The streams and the exit code of one run.
#[derive(Debug)]
struct Outcome {
    code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl Outcome {
    fn err_text(&self) -> String {
        String::from_utf8(self.stderr.clone()).expect("stderr is UTF-8")
    }

    /// Asserts a failure with exactly the line `want` on stderr and nothing
    /// on stdout.
    fn assert_failure(&self, name: &str, want: &str) {
        assert_eq!(self.code, EXIT_FAILURE, "{name}: {self:?}");
        assert!(self.stdout.is_empty(), "{name}: stdout {:?}", self.stdout);
        assert_eq!(self.err_text(), format!("{want}\n"), "{name}");
    }
}

/// Runs `args` in the process. The run asserts that no stream holds the
/// identity prefix before a test can print the streams, so that no test log
/// holds a secret.
fn run_os(args: &[OsString]) -> Outcome {
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let code = envelope::run(args, &mut stdout, &mut stderr, Arc::default());
    for stream in [&stdout, &stderr] {
        let upper = String::from_utf8_lossy(stream).to_ascii_uppercase();
        assert!(
            !upper.contains(IDENTITY_HRP),
            "a stream holds the identity prefix"
        );
    }
    Outcome {
        code,
        stdout,
        stderr,
    }
}

fn run(args: &[&str]) -> Outcome {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    run_os(&args)
}

fn text(path: &Path) -> &str {
    path.to_str().expect("the scratch path is UTF-8")
}

fn keygen(path: &Path) {
    let out = run(&["keygen", "-out", text(path)]);
    assert_eq!(out.code, EXIT_OK, "keygen: {out:?}");
    assert!(
        out.stdout.is_empty() && out.stderr.is_empty(),
        "keygen printed"
    );
}

fn recipient(path: &Path) -> Outcome {
    run(&["recipient", "-identity", text(path)])
}

/// Tells if `line` is `age1`, 58 bech32 characters and a newline.
fn is_recipient_line(line: &[u8]) -> bool {
    let Some(data) = line
        .strip_prefix(b"age1")
        .and_then(|rest| rest.strip_suffix(b"\n"))
    else {
        return false;
    };
    data.len() == 58 && data.iter().all(|&b| BECH32.as_bytes().contains(&b))
}

/// The assertRecipientNoLeak of the Go test: no stream holds the identity
/// prefix or a line of the identity file.
fn assert_no_leak(name: &str, out: &Outcome, identity_file: &[u8]) {
    for stream in [&out.stdout, &out.stderr] {
        let upper = String::from_utf8_lossy(stream).to_ascii_uppercase();
        assert!(
            !upper.contains(IDENTITY_HRP),
            "{name}: a stream holds the identity prefix"
        );
        for line in identity_file.split(|&b| b == b'\n') {
            if line.is_empty() || line[0] == b'#' {
                continue;
            }
            assert!(
                !stream.windows(line.len()).any(|w| w == line),
                "{name}: a stream holds a line of the identity file"
            );
        }
    }
}

// TestRecipient: recipient prints the age recipient and nothing else.
#[test]
fn test_recipient() {
    let dir = ScratchDir::new("envelope-identity-recipient");
    let id = dir.root().join("identity.txt");
    keygen(&id);
    let out = recipient(&id);
    assert_eq!(out.code, EXIT_OK, "{out:?}");
    assert!(out.stderr.is_empty());
    assert!(is_recipient_line(&out.stdout), "not a recipient line");
    let want = Session::new(Cancel::default())
        .recipient(&id)
        .expect("recipient");
    assert_eq!(out.stdout, format!("{}\n", want[0]).as_bytes());
}

// TestRecipientNeverLeaks: failures and successes print no identity
// material. The case "non-X25519" needs the hybrid identity of P7.
#[test]
fn test_recipient_never_leaks() {
    let dir = ScratchDir::new("envelope-identity-leaks");
    let path = |name: &str| dir.root().join(name);
    let good = path("good.txt");
    keygen(&good);
    let zero = path("zero.txt");
    fs::write(&zero, "# comment only\n\n").expect("write");
    let (a, b) = (path("a.txt"), path("b.txt"));
    keygen(&a);
    keygen(&b);
    let two = path("two.txt");
    let joined = [fs::read(&a).expect("read"), fs::read(&b).expect("read")].concat();
    fs::write(&two, joined).expect("write");
    let good_bytes = fs::read(&good).expect("read");
    let malformed = path("malformed.txt");
    fs::write(&malformed, &good_bytes[..good_bytes.len() / 2]).expect("write");
    let missing = path("missing.txt");

    let missing_text = format!("open {}: no such file or directory", text(&missing));
    let cases: [(&str, &PathBuf, Option<&str>); 5] = [
        ("success", &good, None),
        ("missing file", &missing, Some(&missing_text)),
        (
            "zero identities",
            &zero,
            Some("identity file must contain exactly one identity"),
        ),
        (
            "two identities",
            &two,
            Some("identity file must contain exactly one identity"),
        ),
        ("malformed", &malformed, Some("identity file is invalid")),
    ];
    for (name, file, error) in cases {
        let identity_file = fs::read(file).unwrap_or_default();
        let out = recipient(file);
        assert_no_leak(name, &out, &identity_file);
        match error {
            None => {
                assert_eq!(out.code, EXIT_OK, "{name}: {out:?}");
                assert!(out.stderr.is_empty(), "{name}");
            }
            Some(want) => out.assert_failure(name, want),
        }
    }
}

// TestRecipientRefusesOversizedIdentity.
#[test]
fn test_recipient_refuses_oversized_identity() {
    let dir = ScratchDir::new("envelope-identity-huge");
    let path = dir.root().join("huge.txt");
    File::create(&path)
        .expect("create")
        .set_len(1 << 30)
        .expect("truncate");
    recipient(&path).assert_failure("huge", "identity file exceeds size limit");
}

// TestRecipientLeavesIdentity: recipient does not change the identity file.
#[test]
fn test_recipient_leaves_identity() {
    let dir = ScratchDir::new("envelope-identity-leaves");
    let id = dir.root().join("identity.txt");
    keygen(&id);
    let before = fs::read(&id).expect("read");
    let meta = fs::metadata(&id).expect("stat");
    let out = recipient(&id);
    assert_eq!(out.code, EXIT_OK, "{out:?}");
    assert!(fs::read(&id).expect("read") == before, "the file changed");
    let after = fs::metadata(&id).expect("stat");
    assert_eq!(after.permissions().mode(), meta.permissions().mode());
    assert_eq!(after.len(), meta.len());
}

// TestRunIsCallableWithBuffers, the case "success" of TestExitCodes and the
// keygen step of TestStatusLinesOnStderr.
#[test]
fn test_run_is_callable_with_buffers() {
    let dir = ScratchDir::new("envelope-identity-buffers");
    let id = dir.root().join("identity.txt");
    let out = run(&["keygen", "-out", text(&id)]);
    assert_eq!(out.code, EXIT_OK, "{out:?}");
    assert!(out.stdout.is_empty(), "keygen stdout");
    assert!(out.stderr.is_empty(), "keygen stderr");
    assert!(id.exists(), "identity file was not created");
}

// TestErrorPrintedOnce: the cases "existing keygen -out" and "recipient
// missing file".
#[test]
fn test_error_printed_once() {
    let dir = ScratchDir::new("envelope-identity-once");
    let existing = dir.root().join("identity.txt");
    fs::write(&existing, [7u8; 32]).expect("write");
    let missing = dir.root().join("missing.txt");
    for args in [
        vec!["keygen", "-out", text(&existing)],
        vec!["recipient", "-identity", text(&missing)],
    ] {
        let out = run(&args);
        assert_eq!(out.code, EXIT_FAILURE, "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        let stderr = out.err_text();
        let line = stderr.lines().last().expect("stderr empty");
        assert_eq!(stderr.matches(line).count(), 1, "{args:?}: {stderr:?}");
    }
}

/// A new identity line, from the binary.
fn new_line(dir: &Path) -> String {
    let path = dir.join(format!(
        "line-{}.txt",
        fs::read_dir(dir).expect("read").count()
    ));
    keygen(&path);
    let line = fs::read_to_string(&path).expect("read");
    fs::remove_file(&path).expect("remove");
    line.trim_end().to_owned()
}

/// The malformed identity files of `fixtures/malformed`, with the stderr
/// that each `stderr` file of the fixture records. The plugin and hybrid
/// cases are in `test_recipient_features_that_are_not_built_yet`.
const MALFORMED_FIXTURES: [(&str, &str); 3] = [
    (
        "identity-empty/id.txt",
        "identity file must contain exactly one identity",
    ),
    (
        "identity-comment-only/id.txt",
        "identity file must contain exactly one identity",
    ),
    ("identity-garbage/id.txt", "identity file is invalid"),
];

// The full stderr of the Go binary for each bad identity file. A parse
// failure of envelope-age is never shown: each gives the Go sentinel.
#[test]
fn test_recipient_errors_are_the_go_stderr() {
    let dir = ScratchDir::new("envelope-identity-go-stderr");
    let line = new_line(dir.root());
    let lower = line.to_ascii_lowercase();
    let mut flipped = line.clone().into_bytes();
    let last = flipped.len() - 1;
    flipped[last] = if flipped[last] == b'Q' { b'P' } else { b'Q' };
    let flipped = String::from_utf8(flipped).expect("ASCII");
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "empty",
            Vec::new(),
            "identity file must contain exactly one identity",
        ),
        (
            "comment",
            b"# c\n\n".to_vec(),
            "identity file must contain exactly one identity",
        ),
        ("garbage", b"garbage\n".to_vec(), "identity file is invalid"),
        (
            "two",
            format!("{line}\n{line}\n").into_bytes(),
            "identity file must contain exactly one identity",
        ),
        (
            "leading space",
            format!(" {line}\n").into_bytes(),
            "identity file is invalid",
        ),
        (
            "trailing space",
            format!("{line} \n").into_bytes(),
            "identity file is invalid",
        ),
        (
            "lowercase",
            format!("{lower}\n").into_bytes(),
            "identity file is invalid",
        ),
        (
            "checksum",
            format!("{flipped}\n").into_bytes(),
            "identity file is invalid",
        ),
        (
            "not UTF-8",
            b"\xff\xfe\n".to_vec(),
            "identity file is invalid",
        ),
    ];
    for (name, content, want) in cases {
        let path = dir.root().join("bad.txt");
        fs::write(&path, &content).expect("write");
        let out = recipient(&path);
        assert_no_leak(name, &out, &content);
        out.assert_failure(name, want);
    }

    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/malformed");
    for (file, want) in MALFORMED_FIXTURES {
        let recorded = fs::read_to_string(fixtures.join(file).with_file_name("stderr"))
            .expect("read the recorded stderr");
        assert_eq!(recorded, format!("{want}\n"), "{file}: the fixture record");
        recipient(&fixtures.join(file)).assert_failure(file, want);
    }

    let missing = dir.root().join("absent.txt");
    recipient(&missing).assert_failure(
        "missing",
        &format!("open {}: no such file or directory", text(&missing)),
    );
    recipient(dir.root()).assert_failure(
        "directory",
        &format!("read {}: is a directory", text(dir.root())),
    );
    recipient(Path::new("/dev/null")).assert_failure(
        "/dev/null",
        "identity file must contain exactly one identity",
    );
    let big = dir.root().join("big.txt");
    File::create(&big)
        .expect("create")
        .set_len((16 << 20) + 1)
        .expect("truncate");
    recipient(&big).assert_failure("big", "identity file exceeds size limit");
}

#[test]
fn test_recipient_of_an_unreadable_file_is_the_go_stderr() {
    let dir = ScratchDir::new("envelope-identity-unreadable");
    let id = dir.root().join("id.txt");
    keygen(&id);
    fs::set_permissions(&id, fs::Permissions::from_mode(0o000)).expect("chmod");
    let out = recipient(&id);
    fs::set_permissions(&id, fs::Permissions::from_mode(0o600)).expect("chmod");
    out.assert_failure(
        "mode 000",
        &format!("open {}: permission denied", text(&id)),
    );
}

#[test]
fn test_keygen_errors_are_the_go_stderr() {
    let dir = ScratchDir::new("envelope-identity-keygen-stderr");
    let id = dir.root().join("id.txt");
    keygen(&id);
    let out = run(&["keygen", "-out", text(&id)]);
    out.assert_failure("existing", "identity file already exists");
    run(&["keygen", "-out", text(dir.root())])
        .assert_failure("directory", "identity file already exists");
    let nodir = dir.root().join("nodir").join("id.txt");
    run(&["keygen", "-out", text(&nodir)]).assert_failure(
        "no directory",
        &format!("open {}: no such file or directory", text(&nodir)),
    );
    assert!(!nodir.exists());
}

// The Go binary writes the bytes of a path that are not UTF-8 as they are.
#[test]
fn test_error_keeps_the_bytes_of_the_path() {
    use std::os::unix::ffi::OsStrExt;

    let dir = ScratchDir::new("envelope-identity-bytes");
    let mut missing = dir.root().as_os_str().as_bytes().to_vec();
    missing.extend_from_slice(b"/miss\xffing.txt");
    let missing = OsString::from(std::ffi::OsStr::from_bytes(&missing));
    let out = run_os(&[
        OsString::from("recipient"),
        OsString::from("-identity"),
        missing.clone(),
    ]);
    let mut want = b"open ".to_vec();
    want.extend_from_slice(missing.as_bytes());
    want.extend_from_slice(b": no such file or directory\n");
    assert_eq!(out.code, EXIT_FAILURE);
    assert_eq!(out.stderr, want);
}

/// Asserts that `recipient` of `path` fails with exactly `want`, prints
/// nothing on stdout, and does not change the file.
fn assert_recipient_not_built(path: &Path, want: &str) {
    let before = fs::read(path).expect("read");
    let out = recipient(path);
    assert_no_leak(text(path), &out, &before);
    out.assert_failure(text(path), want);
    assert!(
        fs::read(path).expect("read") == before,
        "recipient changed the file"
    );
}

// A feature of recipient that a later phase adds gives "<feature> is not
// built yet" and exit code 1 (architecture section 17). For a bundle with
// X25519 lines, the Go binary prints the recorded recipients, so the Rust
// binary must not print one line of its own.
#[test]
fn test_recipient_features_that_are_not_built_yet() {
    let dir = ScratchDir::new("envelope-identity-not-built");
    let line = new_line(dir.root());
    let bundle = dir.root().join("bundle.txt");
    fs::write(
        &bundle,
        format!(
            "# envelope-bundle: v1\n# envelope-recipient: age1a\n# envelope-recipient: age1b\n{line}\n"
        ),
    )
    .expect("write");
    assert_recipient_not_built(&bundle, "recipient with a bundle is not built yet");

    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
    for (file, want) in [
        (
            "v2-hybrid/bundle.txt",
            "recipient with a bundle is not built yet",
        ),
        (
            "v2-plugin-and-native/bundle.txt",
            "recipient with a bundle is not built yet",
        ),
        ("v2-hybrid/pq.identity.txt", "hybrid keys are not built yet"),
        (
            "malformed/identity-hybrid-on-v1/pq.identity.txt",
            "hybrid keys are not built yet",
        ),
        (
            "malformed/identity-hybrid-corrupt/pq.identity.txt",
            "hybrid keys are not built yet",
        ),
        (
            "malformed/identity-plugin-malformed/id.txt",
            "plugin identities are not built yet",
        ),
    ] {
        assert_recipient_not_built(&fixtures.join(file), want);
    }
}
