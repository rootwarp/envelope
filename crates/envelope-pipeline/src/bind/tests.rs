//! The ported cases of `internal/pipeline/bind_test.go` and
//! `bind_cancel_test.go` that need no plugin process.

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use envelope_key::Bundle;

use super::*;
use crate::deps::Deps;
use crate::tests::kit::{TempDir, bind_create, native, plugin_stub};
use crate::{Cancel, RestoreOptions, SplitOptions, VerifyOptions, VerifyResult};

fn session() -> Session {
    Session::new(Cancel::default())
}

fn strings(recipients: &[&str]) -> Vec<OsString> {
    recipients.iter().map(OsString::from).collect()
}

/// Runs `bind` with `mode` and the seams `deps`.
fn bind_with(mode: BindMode, deps: Deps) -> Result<BindReport, Error> {
    let session = Session::with_deps(Cancel::default(), deps);
    session.bind(&BindOptions { mode }, &mut Vec::new())
}

fn run(mode: BindMode) -> Result<BindReport, Error> {
    bind_with(mode, Deps::default())
}

fn create(identities: &[PathBuf], recipients: &[&str], out: &Path) -> BindMode {
    BindMode::Create {
        identity_paths: identities.to_vec(),
        recipients: strings(recipients),
        out_path: out.to_path_buf(),
    }
}

fn add(bundle: &Path, recipients: &[&str]) -> BindMode {
    BindMode::AddRecipient {
        bundle_path: bundle.to_path_buf(),
        recipients: strings(recipients),
    }
}

fn replace(bundle: &Path, identities: &[PathBuf]) -> BindMode {
    BindMode::ReplaceIdentity {
        bundle_path: bundle.to_path_buf(),
        identity_paths: identities.to_vec(),
    }
}

fn read_bundle(path: &Path) -> Bundle {
    Bundle::read(path).expect("read the bundle")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The seed of the bundle at `bundle`, unwrapped with the identity file
/// `identity`.
fn seed(identity: &Path, bundle: &Path) -> Vec<u8> {
    let set = Set::load(&[identity.to_path_buf()], Arc::default()).expect("load");
    let (plain, _) = set
        .decrypt_bytes(read_bundle(bundle).pin())
        .expect("unwrap the pin");
    plain.to_vec()
}

/// The identity lines of the file `path`, as the bundle records them.
fn lines_of(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .expect("read")
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

/// Splits `payload` with the identity file `identity` into the directory
/// `name` of `dir`. Gives the input path and the shard directory.
fn split_to(identity: &Path, payload: &[u8], dir: &TempDir, name: &str) -> (PathBuf, PathBuf) {
    let input = dir.join(&format!("{name}.in"));
    fs::write(&input, payload).expect("write the input");
    let out = dir.join(name);
    session()
        .split(
            &SplitOptions {
                identity_path: identity.to_path_buf(),
                in_path: input.clone(),
                out_dir: out.clone(),
                recipients: Vec::new(),
                k: 3,
                n: 5,
            },
            &mut Vec::new(),
        )
        .expect("split");
    (input, out)
}

fn restore(identities: &[PathBuf], shards: &Path, out: &Path) -> Result<(), Error> {
    session().restore(
        &RestoreOptions {
            identity_paths: identities.to_vec(),
            in_dirs: vec![shards.to_path_buf()],
            out_path: out.to_path_buf(),
        },
        &mut Vec::new(),
    )
}

// TestBindMissingBundleReportsStat: each update mode gives the Go text of
// the stat. create with a directory gives the Go text of the read.
#[test]
fn test_bind_missing_bundle_reports_the_stat() {
    let dir = TempDir::new();
    let missing = dir.join("missing-bundle.txt");
    for mode in [
        add(&missing, &["age1x"]),
        replace(&missing, &[dir.join("x")]),
    ] {
        let error = run(mode.clone()).expect_err("missing");
        assert_eq!(
            error.to_string(),
            format!("stat {}: no such file or directory", missing.display()),
            "{mode:?}"
        );
    }
    let error = run(create(
        &[dir.path().to_path_buf()],
        &[],
        &dir.join("out.txt"),
    ))
    .expect_err("a directory");
    assert_eq!(
        error.to_string(),
        format!("read {}: is a directory", dir.path().display())
    );
}

// TestBindCreateNative: the report holds the path, the recipients, the key
// id in hex and the number of identity lines. The bundle has mode 0600, is
// UTF-8, and holds no seed.
#[test]
fn test_bind_create_native() {
    let dir = TempDir::new();
    let (path, rec) = native(&dir, "id.txt");
    let out = dir.join("bundle.txt");
    let report = run(create(std::slice::from_ref(&path), &[&rec], &out)).expect("create");
    let bundle = read_bundle(&out);
    assert_eq!(
        report,
        BindReport {
            path: out.clone(),
            recipients: vec![rec.clone()],
            mac_key_id: hex(bundle.mac_key_id()),
            identities: 1,
        }
    );
    assert_eq!(report.mac_key_id.len(), 32);
    assert_eq!(
        fs::metadata(&out).expect("stat").permissions().mode() & 0o777,
        0o600
    );
    let data = fs::read(&out).expect("read");
    assert!(std::str::from_utf8(&data).is_ok(), "not UTF-8");
    let seed = seed(&path, &out);
    assert_eq!(seed.len(), 32);
    assert!(
        !data.windows(seed.len()).any(|window| window == seed),
        "the bundle holds the seed"
    );
    assert_eq!(lines_of(&out), lines_of(&path));
}

// TestBindCreateExistingOut: an existing -out gives ErrIdentityExists and
// keeps its bytes.
#[test]
fn test_bind_create_existing_out() {
    let dir = TempDir::new();
    let (path, rec) = native(&dir, "id.txt");
    let out = dir.join("bundle.txt");
    fs::write(&out, b"keep-me\n").expect("write");
    let error = run(create(&[path], &[&rec], &out)).expect_err("exists");
    assert!(
        matches!(error, Error::Key(envelope_key::Error::IdentityExists)),
        "{error:?}"
    );
    assert_eq!(fs::read(&out).expect("read"), b"keep-me\n");
}

// TestBindCreateNoRecipient: no recipient gives ErrBundleNoRecipient with
// the hint of Go errNoRecipient, and no file.
#[test]
fn test_bind_create_no_recipient() {
    let dir = TempDir::new();
    let (path, _) = native(&dir, "id.txt");
    let out = dir.join("bundle.txt");
    let error = run(create(&[path], &[], &out)).expect_err("no recipient");
    assert_eq!(
        error.to_string(),
        "identity bundle requires at least one recipient: get the public recipient from the \
         plugin's own listing"
    );
    assert!(!out.exists(), "wrote a bundle with no recipient");
}

// TestBindCreateBadRecipient: a bad string gives ErrBadRecipient, and no
// file. A plugin recipient gives the same sentinel with the reason of this
// build (FR-RS-11).
#[test]
fn test_bind_create_bad_recipient() {
    let dir = TempDir::new();
    let (path, rec) = native(&dir, "id.txt");
    let out = dir.join("bundle.txt");
    for (bad, want) in [
        (
            "not-a-recipient",
            r#"not an age recipient: "not-a-recipient""#,
        ),
        (
            "age1envfixture1qy94xp7l",
            r#"not an age recipient: "age1envfixture1qy94xp7l": this build has no plugin support (use envelope-legacy)"#,
        ),
    ] {
        let error = run(create(std::slice::from_ref(&path), &[&rec, bad], &out))
            .expect_err("a bad recipient");
        assert!(error.is_bad_recipient(), "{bad}: {error:?}");
        assert_eq!(error.to_string(), want);
        assert!(!out.exists(), "{bad}: wrote a bundle");
    }
}

// The identity lines of each -identity file, in path order. No path, and a
// file with no identity line, give ErrInvalidIdentity. A hybrid line is an
// identity line.
#[test]
fn test_bind_create_reads_the_identity_lines_in_path_order() {
    let dir = TempDir::new();
    let (a, rec) = native(&dir, "a.txt");
    let (b, _) = native(&dir, "b.txt");
    let out = dir.join("bundle.txt");
    let report = run(create(&[b.clone(), a.clone()], &[&rec], &out)).expect("create");
    assert_eq!(report.identities, 2);
    assert_eq!(lines_of(&out), [lines_of(&b), lines_of(&a)].concat());

    let comment = dir.join("comment.txt");
    fs::write(&comment, b"# only a comment\n\n").expect("write");
    let corrupt = crate::tests::kit::fixture("malformed/identity-hybrid-corrupt/pq.identity.txt");
    for (paths, want) in [
        (vec![], "identity file is invalid"),
        (vec![a.clone(), comment], "identity file is invalid"),
        (vec![corrupt], "identity file is invalid"),
    ] {
        let other = dir.join("other.txt");
        let error = run(create(&paths, &[&rec], &other)).expect_err("refused");
        assert_eq!(error.to_string(), want, "{paths:?}");
        assert!(!other.exists());
    }
}

// Go keeps an identity line that is not UTF-8 as a string, and refuses it
// only in normalizeIdentityLines. Thus a bad recipient string and an empty
// set come first, and the line then gives ErrInvalidIdentity in create and
// in -replace-identity. No file changes.
#[test]
fn test_bind_line_that_is_not_utf8_is_refused_at_the_bundle_check() {
    let dir = TempDir::new();
    let (a, rec_a) = native(&dir, "a.txt");
    let bad = dir.join("bad.txt");
    fs::write(&bad, b"\xff\n").expect("write");
    let out = dir.join("bundle.txt");
    let error = run(create(std::slice::from_ref(&bad), &["bogus"], &out)).expect_err("bogus");
    assert!(error.is_bad_recipient(), "{error:?}");
    assert_eq!(error.to_string(), r#"not an age recipient: "bogus""#);
    let error = run(create(std::slice::from_ref(&bad), &[], &out)).expect_err("no recipient");
    assert_eq!(
        error.to_string(),
        "identity bundle requires at least one recipient: get the public recipient from the \
         plugin's own listing"
    );
    let error = run(create(std::slice::from_ref(&bad), &[&rec_a], &out)).expect_err("invalid");
    assert!(
        matches!(error, Error::Key(envelope_key::Error::InvalidIdentity)),
        "{error:?}"
    );
    assert!(!out.exists(), "a bundle was written");

    bind_create(&[a], &[&rec_a], &out);
    let before = fs::read(&out).expect("read");
    let error = run(replace(&out, &[bad])).expect_err("invalid");
    assert_eq!(error.to_string(), "identity file is invalid");
    assert_eq!(fs::read(&out).expect("read"), before);
}

// Each mode of bind with hybrid keys gives the Go result. A hybrid
// identity line and a hybrid recipient make a bundle, and -replace-identity
// takes a hybrid line. A set of a hybrid recipient and an X25519 recipient
// gives the Go text of the label error in -add-recipient, and the bundle
// does not change. The Go binary gives each result.
#[test]
fn test_bind_modes_with_hybrid_keys() {
    let dir = TempDir::new();
    let (a, rec_a) = native(&dir, "a.txt");
    let fixture = crate::tests::kit::fixture;
    let pq = fixture("v2-hybrid/pq.identity.txt");
    let pq_rec = hybrid_recipient();
    let bundle = dir.join("bundle.txt");
    bind_create(std::slice::from_ref(&a), &[&rec_a], &bundle);
    let hybrid_bundle = dir.join("hybrid.txt");
    fs::copy(fixture("v2-hybrid/bundle.txt"), &hybrid_bundle).expect("copy");
    let before = [
        fs::read(&bundle).expect("read"),
        fs::read(&hybrid_bundle).expect("read"),
    ];
    for mode in [add(&bundle, &[&pq_rec]), add(&hybrid_bundle, &[&rec_a])] {
        let error = run(mode.clone()).expect_err("a mixed set");
        assert_eq!(error.to_string(), MIXED, "{mode:?}");
    }
    let after = [
        fs::read(&bundle).expect("read"),
        fs::read(&hybrid_bundle).expect("read"),
    ];
    assert!(after == before, "a bundle changed");

    let created = [
        (
            create(std::slice::from_ref(&pq), &[&rec_a], &dir.join("1.txt")),
            &rec_a,
        ),
        (
            create(std::slice::from_ref(&a), &[&pq_rec], &dir.join("2.txt")),
            &pq_rec,
        ),
        (
            create(std::slice::from_ref(&pq), &[&pq_rec], &dir.join("3.txt")),
            &pq_rec,
        ),
    ];
    for (mode, recipient) in created {
        let report = run(mode.clone()).expect("create");
        assert_eq!(
            report.recipients,
            std::slice::from_ref(recipient),
            "{mode:?}"
        );
    }
    let key_id = *read_bundle(&bundle).mac_key_id();
    run(replace(&bundle, std::slice::from_ref(&pq))).expect("a hybrid line");
    assert_eq!(lines_of(&bundle), lines_of(&pq));
    assert_eq!(read_bundle(&bundle).mac_key_id(), &key_id);
    run(add(&hybrid_bundle, &[&pq_rec])).expect("the recorded hybrid recipient");
    run(replace(&hybrid_bundle, std::slice::from_ref(&a))).expect("an X25519 line");
    assert_eq!(lines_of(&hybrid_bundle), lines_of(&a));
}

// The acceptance criterion: bind with one hybrid recipient and its identity,
// then split, verify and restore with the bundle. The manifest is v2, and
// the hybrid identity of the bundle unwraps the pin.
#[test]
fn test_bind_hybrid_then_split_verify_and_restore() {
    let dir = TempDir::new();
    let pq = crate::tests::kit::fixture("v2-hybrid/pq.identity.txt");
    let bundle = dir.join("bundle.txt");
    let made = run(create(
        std::slice::from_ref(&pq),
        &[&hybrid_recipient()],
        &bundle,
    ));
    assert!(made.is_ok(), "bind: {made:?}");
    let payload = b"a payload to a hybrid recipient".repeat(100);
    let (input, shards) = split_to(&bundle, &payload, &dir, "shards");
    let outcome = session()
        .verify(
            &crate::VerifyOptions {
                identity_paths: vec![bundle.clone()],
                in_dirs: vec![shards.clone()],
            },
            &mut Vec::new(),
        )
        .expect("a report");
    assert_eq!(outcome.report.result, crate::VerifyResult::Healthy);
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    let out = dir.join("out.bin");
    let restored = restore(std::slice::from_ref(&bundle), &shards, &out);
    assert!(restored.is_ok(), "restore: {restored:?}");
    assert_eq!(
        fs::read(&out).expect("read"),
        fs::read(input).expect("read")
    );
    // The bare hybrid identity has no scalar and no pin. Go probes the v1
    // key before it reads the manifest, and gives ErrNoScalar.
    let error = restore(&[pq], &shards, &dir.join("bare.bin")).expect_err("no pin");
    assert_eq!(error.to_string(), "identity has no X25519 scalar");
}

// The acceptance criterion: a bundle of two hybrid recipients. The split to
// the bundle restores with the bundle, and with a copy of the bundle that
// holds the other hybrid identity.
#[test]
fn test_bind_two_hybrid_recipients_restore_with_each_identity() {
    let dir = TempDir::new();
    let fixture = crate::tests::kit::fixture;
    let pq = fixture("v2-hybrid/pq.identity.txt");
    let other = fixture("age/keys/pq.identity.txt");
    let other_rec = fs::read_to_string(&other)
        .expect("read")
        .lines()
        .find_map(|line| line.strip_prefix("# public key: ").map(str::to_owned))
        .expect("the public key comment");
    let bundle = dir.join("two.txt");
    bind_create(
        std::slice::from_ref(&pq),
        &[&hybrid_recipient(), &other_rec],
        &bundle,
    );
    let copy = dir.join("two-other.txt");
    fs::copy(&bundle, &copy).expect("copy");
    run(replace(&copy, std::slice::from_ref(&other))).expect("replace");
    let payload = b"two hybrid recipients".repeat(50);
    let (input, shards) = split_to(&bundle, &payload, &dir, "shards");
    for (n, identity) in [bundle, copy].into_iter().enumerate() {
        let out = dir.join(&format!("out-{n}.bin"));
        let restored = restore(&[identity], &shards, &out);
        assert!(restored.is_ok(), "{n}: {restored:?}");
        assert_eq!(
            fs::read(&out).expect("read"),
            fs::read(&input).expect("read")
        );
    }
}

// TestBindInteractions "create 0" and "replace-identity 0", with no plugin
// process: a plugin stub is a valid identity line of a bundle. The bundle
// of the stub and a native recipient loads, and its recipient set is the
// native string.
#[test]
fn test_bind_with_a_plugin_stub_line() {
    let dir = TempDir::new();
    let stub = dir.join("stub.txt");
    fs::write(&stub, format!("{}\n", plugin_stub())).expect("write the stub");
    let (path, rec) = native(&dir, "id.txt");
    let out = dir.join("bundle.txt");
    run(create(std::slice::from_ref(&stub), &[&rec], &out)).expect("create");
    assert_eq!(lines_of(&out), [plugin_stub()]);
    let before = read_bundle(&out);
    run(replace(&out, &[stub, path])).expect("replace");
    let after = read_bundle(&out);
    assert_eq!(after.pin(), before.pin());
    assert_eq!(after.identity_lines().len(), 2);
    assert_eq!(session().recipient(&out).expect("recipient"), [rec]);
}

// TestBindAddRecipientNative: the key id does not change, and the recorded
// set is the old set, then the new recipient.
#[test]
fn test_bind_add_recipient_native() {
    let dir = TempDir::new();
    let (a, rec_a) = native(&dir, "a.txt");
    let (b, rec_b) = native(&dir, "b.txt");
    let out = dir.join("bundle.txt");
    bind_create(&[a], &[&rec_a], &out);
    let want = *read_bundle(&out).mac_key_id();
    let report = run(add(&out, &[&rec_b])).expect("add");
    let after = read_bundle(&out);
    assert_eq!(
        after.mac_key_id(),
        &want,
        "add-recipient changed the key id"
    );
    assert_eq!(report.recipients, [rec_a.clone(), rec_b.clone()]);
    assert_eq!(after.recipients(), [rec_a, rec_b]);
    assert_eq!(report.mac_key_id, hex(&want));
    // The new recipient unwraps the same seed.
    let mut copy = read_bundle(&out);
    copy.replace_identities(&lines_of(&b)).expect("replace");
    let other = dir.join("b-bundle.txt");
    copy.write_new(&other).expect("write");
    assert_eq!(seed(&b, &other), seed(&dir.join("a.txt"), &out));
    assert_eq!(
        fs::metadata(&out).expect("stat").permissions().mode() & 0o777,
        0o600
    );
}

// The -add-recipient strings are parsed before the bundle is loaded: a bad
// string gives ErrBadRecipient, and the bundle does not change. A bundle
// that records a plugin recipient is refused with the reason of this build,
// because this build cannot wrap the seed to it.
#[test]
fn test_bind_add_recipient_refuses_a_bad_set() {
    let dir = TempDir::new();
    let (a, rec_a) = native(&dir, "a.txt");
    let out = dir.join("bundle.txt");
    bind_create(&[a], &[&rec_a], &out);
    let before = fs::read(&out).expect("read");
    let error = run(add(&out, &["bogus"])).expect_err("bad");
    assert!(error.is_bad_recipient(), "{error:?}");
    assert_eq!(error.to_string(), r#"not an age recipient: "bogus""#);
    assert_eq!(fs::read(&out).expect("read"), before);

    let plugin = dir.join("plugin.txt");
    fs::copy(
        crate::tests::kit::fixture("v2-plugin-and-native/bundle.txt"),
        &plugin,
    )
    .expect("copy");
    let before = fs::read(&plugin).expect("read");
    let error = run(add(&plugin, &[&rec_a])).expect_err("a recorded plugin recipient");
    assert!(error.is_bad_recipient(), "{error:?}");
    assert_eq!(
        error.to_string(),
        r#"not an age recipient: "age1envfixture1qy94xp7l": this build has no plugin support (use envelope-legacy)"#
    );
    assert_eq!(fs::read(&plugin).expect("read"), before);
}

/// The text of the label error of age v1.3.1 for a mixed recipient set.
const MIXED: &str = "incompatible recipients: can't mix post-quantum and classic recipients, \
                     or the file would be vulnerable to quantum computers";

/// The recipient string of `fixtures/v2-hybrid`.
fn hybrid_recipient() -> String {
    fs::read_to_string(crate::tests::kit::fixture("v2-hybrid/pq.recipient.txt"))
        .expect("read the hybrid recipient")
        .trim_end()
        .to_owned()
}

// bind create with a mixed -recipient set, in each order, and with an X25519
// or a hybrid identity file: the Go text of the label error, not a usage
// error, and no bundle. The Go binary gives each text.
#[test]
fn test_bind_create_refuses_a_mixed_set() {
    let dir = TempDir::new();
    let (a, rec) = native(&dir, "a.txt");
    let hybrid = hybrid_recipient();
    let pq = crate::tests::kit::fixture("v2-hybrid/pq.identity.txt");
    for identity in [a, pq] {
        for strs in [[&rec, &hybrid], [&hybrid, &rec]] {
            let out = dir.join("bundle.txt");
            let error = run(create(
                std::slice::from_ref(&identity),
                &strs.map(String::as_str),
                &out,
            ))
            .expect_err("a mixed set");
            assert!(
                matches!(
                    error,
                    Error::Key(envelope_key::Error::IncompatibleRecipients)
                ),
                "{error:?}"
            );
            assert_eq!(error.to_string(), MIXED);
            assert!(!error.is_bad_recipient());
            assert!(!out.exists(), "wrote a bundle");
        }
    }
}

// The checks that Go makes before the encrypt win over the mixed set: a
// line that Go does not parse after a hybrid line gives ErrInvalidIdentity,
// and an age1pq string of a wrong key length gives ErrBadRecipient on
// create and on -add-recipient. No file changes.
#[test]
fn test_bind_go_errors_win_over_the_mixed_set() {
    let dir = TempDir::new();
    let (a, rec) = native(&dir, "a.txt");
    let hybrid = hybrid_recipient();
    let pq =
        fs::read_to_string(crate::tests::kit::fixture("v2-hybrid/pq.identity.txt")).expect("read");
    let garbage = dir.join("garbage.txt");
    fs::write(&garbage, format!("{pq}garbage\n")).expect("write");
    let out = dir.join("bundle.txt");
    let error = run(create(&[garbage], &[&rec, &hybrid], &out)).expect_err("garbage");
    assert_eq!(error.to_string(), "identity file is invalid");
    assert!(!out.exists(), "wrote a bundle");

    let short = "age1pq1kvzza2";
    let error = run(create(std::slice::from_ref(&a), &[&rec, short], &out)).expect_err("short");
    assert!(error.is_bad_recipient(), "{error:?}");
    assert!(!out.exists(), "wrote a bundle");
    bind_create(&[a], &[&rec], &out);
    let before = fs::read(&out).expect("read");
    let error = run(add(&out, &[short])).expect_err("short");
    assert!(error.is_bad_recipient(), "{error:?}");
    assert_eq!(
        error.to_string(),
        format!("not an age recipient: \"{short}\"")
    );
    assert_eq!(fs::read(&out).expect("read"), before);
}

// bind -add-recipient of a hybrid recipient to a bundle of X25519
// recipients: the Go text of the label error, and the bundle does not
// change. No temporary file stays.
#[test]
fn test_bind_add_recipient_refuses_a_mixed_set() {
    let dir = TempDir::new();
    let (a, rec_a) = native(&dir, "a.txt");
    let out = dir.join("bundle.txt");
    bind_create(&[a], &[&rec_a], &out);
    let before = fs::read(&out).expect("read");
    let error = run(add(&out, &[&hybrid_recipient()])).expect_err("a mixed set");
    assert!(
        matches!(
            error,
            Error::Key(envelope_key::Error::IncompatibleRecipients)
        ),
        "{error:?}"
    );
    assert_eq!(error.to_string(), MIXED);
    assert!(!error.is_bad_recipient());
    assert_eq!(fs::read(&out).expect("read"), before);
    assert!(!dir.join("bundle.txt.tmp").exists(), "a temporary file");
}

// TestBindReplaceIdentityNative: the key id, the pin and the recipients do
// not change, and the identity line is the new line.
#[test]
fn test_bind_replace_identity_native() {
    let dir = TempDir::new();
    let (a, rec_a) = native(&dir, "a.txt");
    let (b, _) = native(&dir, "b.txt");
    let out = dir.join("bundle.txt");
    bind_create(&[a], &[&rec_a], &out);
    let before = read_bundle(&out);
    let report = run(replace(&out, std::slice::from_ref(&b))).expect("replace");
    let after = read_bundle(&out);
    assert_eq!(after.mac_key_id(), before.mac_key_id());
    assert_eq!(
        after.pin(),
        before.pin(),
        "replace-identity re-wrapped the pin"
    );
    assert_eq!(after.recipients(), before.recipients());
    assert_eq!(lines_of(&out), lines_of(&b));
    assert_eq!(report.identities, 1);
}

// TestBindAddRecipientOldSetRestores: a set that was split before the
// update still restores and verifies. The new recipient does not restore
// the old set, and leaves no file.
#[test]
fn test_bind_add_recipient_old_set_restores() {
    let dir = TempDir::new();
    let (a, rec_a) = native(&dir, "a.txt");
    let (b, rec_b) = native(&dir, "b.txt");
    let bundle = dir.join("bundle.txt");
    bind_create(std::slice::from_ref(&a), &[&rec_a], &bundle);
    let before = *read_bundle(&bundle).mac_key_id();
    let payload = b"bind-old-set-payload";
    let (_, shards) = split_to(&bundle, payload, &dir, "old");

    run(add(&bundle, &[&rec_b])).expect("add");
    assert_eq!(read_bundle(&bundle).mac_key_id(), &before);
    let out = dir.join("out.bin");
    restore(std::slice::from_ref(&bundle), &shards, &out).expect("restore");
    assert_eq!(fs::read(&out).expect("read"), payload);
    let outcome = session()
        .verify(
            &VerifyOptions {
                identity_paths: vec![bundle.clone()],
                in_dirs: vec![shards.clone()],
            },
            &mut Vec::new(),
        )
        .expect("verify");
    assert_eq!(outcome.report.result, VerifyResult::Healthy);

    let mut copy = read_bundle(&bundle);
    copy.replace_identities(&lines_of(&b)).expect("replace");
    let b_bundle = dir.join("b-bundle.txt");
    copy.write_new(&b_bundle).expect("write");
    let out_b = dir.join("b.bin");
    restore(&[b_bundle], &shards, &out_b).expect_err("the new recipient restored the old set");
    assert!(!out_b.exists());
    assert!(!dir.join("b.bin.partial").exists());
}

// TestBindReplaceIdentityRestores: the pin and the key id are the same
// bytes, and a set that was split before restores with the new bundle.
#[test]
fn test_bind_replace_identity_restores() {
    let dir = TempDir::new();
    let (a, rec_a) = native(&dir, "a.txt");
    let bundle = dir.join("bundle.txt");
    bind_create(std::slice::from_ref(&a), &[&rec_a], &bundle);
    let before = read_bundle(&bundle);
    let payload = b"bind-replace-payload";
    let (_, shards) = split_to(&bundle, payload, &dir, "shards");
    let replacement = dir.join("replacement.txt");
    fs::copy(&a, &replacement).expect("copy");
    run(replace(&bundle, &[replacement])).expect("replace");
    let after = read_bundle(&bundle);
    assert_eq!(after.pin(), before.pin());
    assert_eq!(after.mac_key_id(), before.mac_key_id());
    let out = dir.join("out.bin");
    restore(&[bundle], &shards, &out).expect("restore");
    assert_eq!(fs::read(&out).expect("read"), payload);
}

// TestBindAddRecipientUnusablePin: a pin that does not give the seed of
// the recorded key id gives ErrPinCorrupt, the bundle does not change, and
// no .tmp is left. The pin here is the pin of another bundle of the same
// recipient, so it decrypts to a seed of another key id.
#[test]
fn test_bind_add_recipient_unusable_pin() {
    let dir = TempDir::new();
    let (a, rec_a) = native(&dir, "a.txt");
    let (_, rec_b) = native(&dir, "b.txt");
    let bundle = dir.join("bundle.txt");
    let other = dir.join("other.txt");
    bind_create(std::slice::from_ref(&a), &[&rec_a], &bundle);
    bind_create(&[a], &[&rec_a], &other);
    let pin_line = |path: &Path| {
        fs::read_to_string(path)
            .expect("read")
            .lines()
            .find(|line| line.starts_with("# envelope-pin: "))
            .expect("a pin line")
            .to_owned()
    };
    let text = fs::read_to_string(&bundle)
        .expect("read")
        .replace(&pin_line(&bundle), &pin_line(&other));
    fs::write(&bundle, &text).expect("write");
    let error = run(add(&bundle, &[&rec_b])).expect_err("corrupt");
    assert!(
        matches!(error, Error::Key(envelope_key::Error::PinCorrupt(_))),
        "{error:?}"
    );
    assert_eq!(error.to_string(), "identity bundle pin is corrupt");
    assert_eq!(fs::read_to_string(&bundle).expect("read"), text);
    assert!(!dir.join("bundle.txt.tmp").exists(), "a .tmp is left");
}

// TestBindReplaceInterrupted: a rename that fails keeps the bundle byte for
// byte, and the .tmp is removed.
#[test]
fn test_bind_replace_interrupted() {
    let dir = TempDir::new();
    let (a, rec_a) = native(&dir, "a.txt");
    let (b, _) = native(&dir, "b.txt");
    let bundle = dir.join("bundle.txt");
    bind_create(&[a], &[&rec_a], &bundle);
    let original = fs::read(&bundle).expect("read");
    let deps = Deps {
        txn: Some(Box::new(|| envelope_filetxn::Options {
            rename: Some(Box::new(|_, _| {
                Err(envelope_filetxn::Error::Os(envelope_filetxn::OsError::new(
                    "rename",
                    "seam",
                    std::io::Error::from_raw_os_error(5),
                )))
            })),
            ..envelope_filetxn::Options::default()
        })),
        ..Deps::default()
    };
    let error = bind_with(replace(&bundle, &[b]), deps).expect_err("rename fails");
    assert_eq!(error.to_string(), "rename seam: input/output error");
    assert_eq!(fs::read(&bundle).expect("read"), original);
    assert!(!dir.join("bundle.txt.tmp").exists(), "a .tmp is left");
}

// TestBindReportMACKeyIDNotSeed: the report key id is 32 hex characters
// and is not the hex of the seed.
#[test]
fn test_bind_report_mac_key_id_is_not_the_seed() {
    let dir = TempDir::new();
    let (path, rec) = native(&dir, "id.txt");
    let out = dir.join("bundle.txt");
    let report = run(create(std::slice::from_ref(&path), &[&rec], &out)).expect("create");
    let seed = seed(&path, &out);
    assert_ne!(report.mac_key_id, hex(&seed), "the key id is the seed");
    assert_eq!(report.mac_key_id.len(), 32);
    assert!(!format!("{report:?}").contains(&hex(&seed)));
}

/// The body of the function `name` in `source`: from its signature to the
/// first line that is `}` at the start of the line.
fn body<'a>(source: &'a str, name: &str) -> &'a str {
    let start = source
        .find(&format!("\nfn {name}("))
        .unwrap_or_else(|| panic!("no fn {name}"));
    let rest = &source[start..];
    let end = rest
        .find("\n}\n")
        .unwrap_or_else(|| panic!("no end of {name}"));
    &rest[..end]
}

// TestBindModifyDoesNotMintSeed: the update modes and their commit never
// make a bundle or read the random source. Only create makes a seed.
#[test]
fn test_bind_modify_does_not_mint_a_seed() {
    let source = include_str!("../bind.rs");
    for name in ["add_recipient", "replace_identity", "commit"] {
        let body = body(source, name);
        for call in ["new_bundle", "getrandom", "Seed::", "generate"] {
            assert!(!body.contains(call), "{name} calls {call}");
        }
    }
    assert!(body(source, "create").contains("new_bundle("));
}

// TestBindCanceledContext: a token set before the run gives the cancel in
// each mode, before any file is read, and no file.
#[test]
fn test_bind_canceled_before_the_run() {
    let dir = TempDir::new();
    let (path, rec) = native(&dir, "id.txt");
    let out = dir.join("bundle.txt");
    let missing = dir.join("missing.txt");
    let session = Session::new(Cancel::new(Arc::new(AtomicBool::new(true))));
    for mode in [
        create(&[path], &[&rec], &out),
        add(&missing, &[&rec]),
        replace(&missing, std::slice::from_ref(&missing)),
    ] {
        let error = session
            .bind(&BindOptions { mode: mode.clone() }, &mut Vec::new())
            .expect_err("canceled");
        assert!(matches!(error, Error::Canceled), "{mode:?}: {error:?}");
        assert!(!out.exists(), "{mode:?}");
    }
}

/// The seams that set the token immediately before the commit, as the Go
/// lateCancelCtx does after the entry check.
fn cancel_before_commit(flag: &Arc<AtomicBool>) -> Session {
    let setter = Arc::clone(flag);
    Session::with_deps(
        Cancel::new(Arc::clone(flag)),
        Deps {
            before_bundle_commit: Some(Box::new(move |_| setter.store(true, Ordering::SeqCst))),
            ..Deps::default()
        },
    )
}

// TestBindCanceledBeforePublishWritesNothing: a token that is set after the
// entry check and before the commit gives the cancel in each mode. create
// makes no -out, and the update modes keep the bundle byte for byte and
// leave no .tmp: the rename reads the token of the session.
#[test]
fn test_bind_canceled_before_the_commit_writes_nothing() {
    let dir = TempDir::new();
    let (a, rec_a) = native(&dir, "a.txt");
    let (b, rec_b) = native(&dir, "b.txt");
    let bundle = dir.join("bundle.txt");
    bind_create(std::slice::from_ref(&a), &[&rec_a], &bundle);
    let before = fs::read(&bundle).expect("read");
    let out = dir.join("new.txt");
    for mode in [
        create(std::slice::from_ref(&a), &[&rec_a], &out),
        add(&bundle, &[&rec_b]),
        replace(&bundle, std::slice::from_ref(&b)),
    ] {
        let flag = Arc::new(AtomicBool::new(false));
        let error = cancel_before_commit(&flag)
            .bind(&BindOptions { mode: mode.clone() }, &mut Vec::new())
            .expect_err("canceled");
        assert!(matches!(error, Error::Canceled), "{mode:?}: {error:?}");
        assert_eq!(error.to_string(), "context canceled", "{mode:?}");
        assert!(!out.exists(), "{mode:?}: -out was made");
        assert_eq!(fs::read(&bundle).expect("read"), before, "{mode:?}");
        assert!(
            !dir.join("bundle.txt.tmp").exists(),
            "{mode:?}: a .tmp is left"
        );
    }
}
