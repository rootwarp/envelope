//! The ported cases of `internal/pipeline/verify_test.go` for one directory,
//! with the Go-written shard sets of `fixtures/`.

use std::cell::{Cell, RefCell};
use std::fs;
use std::io::{self, Cursor, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use super::*;
use crate::deps::Deps;
use crate::tests::kit::{Copied, TempDir, sha256_hex};
use crate::{Cancel, RestoreOptions, Session};

/// The ten geometry fixtures.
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

/// The payload length of each geometry fixture.
const GEOMETRY_PAYLOAD: u64 = 1237;

fn plain() -> Session {
    Session::new(Cancel::default())
}

fn options(set: &Copied) -> VerifyOptions {
    VerifyOptions {
        identity_paths: vec![set.identity()],
        in_dirs: vec![set.shards()],
    }
}

/// Runs verify of `set` and gives the result and the status lines.
fn run(session: &Session, set: &Copied) -> (Result<VerifyOutcome, Error>, String) {
    let mut status = Vec::new();
    let result = session.verify(&options(set), &mut status);
    (result, String::from_utf8(status).expect("UTF-8 status"))
}

/// The states of a `(k, n)` report with the states `states` at their
/// indices and `ok` at each other index.
fn states(n: usize, changed: &[(usize, ShardState)]) -> Vec<ShardState> {
    let mut all = vec![ShardState::Ok; n];
    for &(index, state) in changed {
        all[index] = state;
    }
    all
}

/// Asserts the report of `outcome` against the expected values.
fn assert_report(
    outcome: &VerifyOutcome,
    (k, n): (usize, usize),
    usable: usize,
    shard_states: &[ShardState],
    payload: PayloadCheck,
    result: VerifyResult,
) {
    let report = &outcome.report;
    assert_eq!((report.k, report.n), (k, n));
    assert_eq!(report.usable, usable, "usable");
    assert_eq!(report.payload, payload, "payload");
    assert_eq!(report.result, result, "result");
    assert_eq!(report.shards.len(), n, "one status for each slot");
    for (index, (status, want)) in report.shards.iter().zip(shard_states).enumerate() {
        assert_eq!(status.name, format!("shard-{index:02}"), "name {index}");
        assert_eq!(status.state, *want, "state {index}");
    }
}

#[test]
fn test_shard_state_and_result_texts_are_the_go_texts() {
    for (state, want) in [
        (ShardState::Ok, "ok"),
        (ShardState::Missing, "missing"),
        (ShardState::Corrupt, "corrupt"),
    ] {
        assert_eq!(state.to_string(), want);
    }
    for (result, want) in [
        (VerifyResult::Healthy, "healthy"),
        (VerifyResult::Degraded, "degraded"),
        (VerifyResult::Damaged, "damaged"),
        (VerifyResult::Unrestorable, "unrestorable"),
    ] {
        assert_eq!(result.to_string(), want);
    }
}

// TestVerifyResultClasses: healthy, degraded, damaged and unrestorable.
#[test]
fn test_verify_result_classes() {
    use ShardState::{Corrupt, Missing};
    let ok = PayloadCheck::Ok {
        plaintext_len: GEOMETRY_PAYLOAD,
    };

    let set = Copied::new("geometry/3-5");
    let (outcome, status) = run(&plain(), &set);
    let outcome = outcome.expect("a report");
    assert_report(
        &outcome,
        (3, 5),
        5,
        &states(5, &[]),
        ok,
        VerifyResult::Healthy,
    );
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    assert!(status.is_empty(), "{status}");

    // Two deleted.
    let set = Copied::new("geometry/3-5");
    set.remove(3);
    set.remove(4);
    let outcome = run(&plain(), &set).0.expect("a report");
    assert_report(
        &outcome,
        (3, 5),
        3,
        &states(5, &[(3, Missing), (4, Missing)]),
        ok,
        VerifyResult::Degraded,
    );
    assert!(outcome.error.is_none(), "{:?}", outcome.error);

    // Three deleted.
    let set = Copied::new("geometry/3-5");
    (0..3).for_each(|i| set.remove(i));
    let outcome = run(&plain(), &set).0.expect("a report");
    assert_report(
        &outcome,
        (3, 5),
        2,
        &states(5, &[(0, Missing), (1, Missing), (2, Missing)]),
        PayloadCheck::Skipped,
        VerifyResult::Unrestorable,
    );
    assert_too_few(outcome.error, 3, 2);

    // One corrupted.
    let set = Copied::new("geometry/3-5");
    set.corrupt(2);
    let (outcome, status) = run(&plain(), &set);
    let outcome = outcome.expect("a report");
    assert_report(
        &outcome,
        (3, 5),
        4,
        &states(5, &[(2, Corrupt)]),
        ok,
        VerifyResult::Damaged,
    );
    assert!(
        matches!(outcome.error, Some(Error::Damaged)),
        "{:?}",
        outcome.error
    );
    assert_eq!(status, "failed digest at index 2\n");

    // Three corrupted.
    let set = Copied::new("geometry/3-5");
    (0..3).for_each(|i| set.corrupt(i));
    let outcome = run(&plain(), &set).0.expect("a report");
    assert_report(
        &outcome,
        (3, 5),
        2,
        &states(5, &[(0, Corrupt), (1, Corrupt), (2, Corrupt)]),
        PayloadCheck::Skipped,
        VerifyResult::Unrestorable,
    );
    assert_too_few(outcome.error, 3, 2);
}

fn assert_too_few(error: Option<Error>, need: usize, have: usize) {
    match error {
        Some(Error::Erasure(envelope_erasure::Error::TooFewShards { need: n, have: h })) => {
            assert_eq!((n, h), (need, have));
        }
        other => panic!("not too few shards: {other:?}"),
    }
}

// A missing slot and a short shard: the short shard is corrupt, and the
// set is unrestorable with fewer than k usable shards. The stderr lines come
// in two phases: each unusable line, then each failed digest line.
#[test]
fn test_verify_status_lines_of_missing_and_unusable_shards() {
    let set = Copied::new("geometry/4-5");
    set.remove(1);
    let short = fs::read(set.shard(3)).expect("read");
    fs::write(set.shard(3), &short[1..]).expect("write");
    let (outcome, status) = run(&plain(), &set);
    let outcome = outcome.expect("a report");
    assert_report(
        &outcome,
        (4, 5),
        3,
        &states(5, &[(1, ShardState::Missing), (3, ShardState::Corrupt)]),
        PayloadCheck::Skipped,
        VerifyResult::Unrestorable,
    );
    assert_too_few(outcome.error, 4, 3);
    assert_eq!(status, "unusable shard at index 3\n");

    let set = Copied::new("geometry/3-5");
    set.remove(1);
    set.corrupt(4);
    let short = fs::read(set.shard(2)).expect("read");
    fs::write(set.shard(2), &short[1..]).expect("write");
    let (outcome, status) = run(&plain(), &set);
    let outcome = outcome.expect("a report");
    assert_eq!(outcome.report.result, VerifyResult::Unrestorable);
    assert_eq!(
        status,
        "unusable shard at index 2\nfailed digest at index 4\n"
    );
}

// Each geometry fixture verifies healthy. With its last shard deleted (a
// parity shard), it is degraded. With one corrupt shard, it is damaged.
// With n - k + 1 shards deleted, it is unrestorable and the payload is
// skipped.
#[test]
fn test_verify_each_geometry_in_four_states() {
    let ok = PayloadCheck::Ok {
        plaintext_len: GEOMETRY_PAYLOAD,
    };
    for (k, n) in GEOMETRIES {
        let name = format!("geometry/{k}-{n}");
        let set = Copied::new(&name);
        let outcome = run(&plain(), &set).0.expect("a report");
        assert_report(
            &outcome,
            (k, n),
            n,
            &states(n, &[]),
            ok,
            VerifyResult::Healthy,
        );

        set.remove(n - 1);
        let outcome = run(&plain(), &set).0.expect("a report");
        assert_report(
            &outcome,
            (k, n),
            n - 1,
            &states(n, &[(n - 1, ShardState::Missing)]),
            ok,
            VerifyResult::Degraded,
        );
        assert!(outcome.error.is_none(), "{name}");

        let set = Copied::new(&name);
        set.corrupt(0);
        let (outcome, status) = run(&plain(), &set);
        let outcome = outcome.expect("a report");
        assert_report(
            &outcome,
            (k, n),
            n - 1,
            &states(n, &[(0, ShardState::Corrupt)]),
            ok,
            VerifyResult::Damaged,
        );
        assert!(matches!(outcome.error, Some(Error::Damaged)), "{name}");
        assert_eq!(status, "failed digest at index 0\n", "{name}");

        let set = Copied::new(&name);
        let lost: Vec<usize> = (0..=n - k).collect();
        lost.iter().for_each(|&i| set.remove(i));
        let outcome = run(&plain(), &set).0.expect("a report");
        let missing: Vec<(usize, ShardState)> =
            lost.iter().map(|&i| (i, ShardState::Missing)).collect();
        assert_report(
            &outcome,
            (k, n),
            k - 1,
            &states(n, &missing),
            PayloadCheck::Skipped,
            VerifyResult::Unrestorable,
        );
        if k == 1 {
            // No slot has a usable copy: the stale manifest diagnosis.
            assert!(
                matches!(outcome.error, Some(Error::StaleManifest { .. })),
                "{name}: {:?}",
                outcome.error
            );
        } else {
            assert_too_few(outcome.error, k, k - 1);
        }
    }
}

/// Flips the first byte after the age header of the ciphertext: the first
/// byte of the payload nonce. Go `atJoin` of `TestVerifyPayloadTamper`.
struct FlipAfterHeader;

impl FlipAfterHeader {
    fn wrap<'a>(mut inner: Box<dyn Read + 'a>) -> Box<dyn Read + 'a> {
        let mut ciphertext = Vec::new();
        inner
            .read_to_end(&mut ciphertext)
            .expect("read the ciphertext");
        assert!(
            ciphertext.starts_with(b"age-encryption.org/v1\n"),
            "the ciphertext is not an age v1 file"
        );
        let mac = ciphertext
            .windows(5)
            .position(|w| w == b"\n--- ")
            .expect("the header MAC line");
        let end = ciphertext[mac + 1..]
            .iter()
            .position(|&b| b == b'\n')
            .expect("the MAC line ends");
        let at = mac + 1 + end + 1;
        assert!(at < ciphertext.len(), "no payload after the header");
        ciphertext[at] ^= 0x01;
        Box::new(Cursor::new(ciphertext))
    }
}

// TestVerifyPayloadTamper: the payload fails after the reconstruction. The
// report has the payload line "payload failed", and the error has the Go
// prefix "payload:".
#[test]
fn test_verify_payload_tamper() {
    let set = Copied::new("geometry/3-5");
    let deps = Deps {
        wrap_ciphertext: Some(Box::new(FlipAfterHeader::wrap)),
        ..Deps::default()
    };
    let session = Session::with_deps(Cancel::default(), deps);
    let (outcome, status) = run(&session, &set);
    let outcome = outcome.expect("a report");
    assert_report(
        &outcome,
        (3, 5),
        5,
        &states(5, &[]),
        PayloadCheck::Failed,
        VerifyResult::Unrestorable,
    );
    let error = outcome.error.expect("an error");
    assert!(matches!(error, Error::Payload(_)), "{error:?}");
    assert!(error.to_string().starts_with("payload: "), "{error}");
    assert!(status.is_empty(), "{status}");
}

// The payload fails also with a damaged set: the result is unrestorable,
// not damaged.
#[test]
fn test_verify_payload_failure_wins_over_damage() {
    let set = Copied::new("geometry/3-5");
    set.corrupt(4);
    let deps = Deps {
        wrap_ciphertext: Some(Box::new(FlipAfterHeader::wrap)),
        ..Deps::default()
    };
    let session = Session::with_deps(Cancel::default(), deps);
    let outcome = run(&session, &set).0.expect("a report");
    assert_eq!(outcome.report.payload, PayloadCheck::Failed);
    assert_eq!(outcome.report.result, VerifyResult::Unrestorable);
    assert!(matches!(outcome.error, Some(Error::Payload(_))));
}

/// One entry of a tree snapshot: the path, the size, the mode, the time of
/// the last change, the inode and the SHA-256 of a file. The snapshot holds
/// no byte of a file, so a failed assertion cannot print an identity line.
#[derive(Debug, PartialEq, Eq)]
struct Entry {
    path: PathBuf,
    size: u64,
    mode: u32,
    mtime: (i64, i64),
    ino: u64,
    sha256: Option<String>,
}

/// Each entry under `root`, in path order. A file has its bytes.
fn snapshot(root: &Path) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        let meta = fs::symlink_metadata(&path).expect("stat");
        let sha256 = meta
            .is_file()
            .then(|| sha256_hex(&fs::read(&path).expect("read")));
        if meta.is_dir() {
            for entry in fs::read_dir(&path).expect("read the directory") {
                stack.push(entry.expect("an entry").path());
            }
        }
        out.push(Entry {
            path,
            size: if meta.is_file() { meta.len() } else { 0 },
            mode: meta.mode(),
            mtime: (meta.mtime(), meta.mtime_nsec()),
            ino: meta.ino(),
            sha256,
        });
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

// TestVerifyWritesNothing: no file in the set and next to it changes, and
// no entry is added, for each result.
#[test]
fn test_verify_writes_nothing() {
    let healthy = Copied::new("geometry/3-5");
    let damaged = Copied::new("geometry/3-5");
    damaged.corrupt(2);
    let unrestorable = Copied::new("geometry/3-5");
    (0..3).for_each(|i| unrestorable.remove(i));
    let tampered = Copied::new("geometry/3-5");
    for (name, set, session) in [
        ("healthy", &healthy, plain()),
        ("damaged", &damaged, plain()),
        ("unrestorable", &unrestorable, plain()),
        (
            "payload failed",
            &tampered,
            Session::with_deps(
                Cancel::default(),
                Deps {
                    wrap_ciphertext: Some(Box::new(FlipAfterHeader::wrap)),
                    ..Deps::default()
                },
            ),
        ),
    ] {
        let before = snapshot(set.dir.path());
        let outcome = run(&session, set).0.expect("a report");
        assert_eq!(snapshot(set.dir.path()), before, "{name}: the tree changed");
        assert!(!set.out().exists(), "{name}");
        let _ = outcome;
    }
}

// The read-only case of TestVerifyWritesNothing: a read-only -in verifies
// healthy and does not change.
#[test]
fn test_verify_of_a_read_only_directory() {
    let set = Copied::new("geometry/3-5");
    let shards = set.shards();
    let entries: Vec<PathBuf> = fs::read_dir(&shards)
        .expect("read")
        .map(|e| e.expect("an entry").path())
        .collect();
    for path in &entries {
        fs::set_permissions(path, fs::Permissions::from_mode(0o444)).expect("chmod");
    }
    fs::set_permissions(&shards, fs::Permissions::from_mode(0o555)).expect("chmod");
    let before = snapshot(set.dir.path());
    let outcome = run(&plain(), &set).0.expect("a report");
    let after = snapshot(set.dir.path());
    fs::set_permissions(&shards, fs::Permissions::from_mode(0o700)).expect("chmod");
    assert_eq!(outcome.report.result, VerifyResult::Healthy);
    assert!(outcome.error.is_none());
    assert_eq!(after, before, "the tree changed");
}

// TestVerifyStaleManifest: no shard matches the manifest. Each shard is
// corrupt, the payload is skipped, and the error is the error of restore.
#[test]
fn test_verify_stale_manifest() {
    let set = Copied::new("geometry/3-5");
    (0..5).for_each(|i| set.corrupt(i));
    let outcome = run(&plain(), &set).0.expect("a report");
    assert_report(
        &outcome,
        (3, 5),
        0,
        &[ShardState::Corrupt; 5],
        PayloadCheck::Skipped,
        VerifyResult::Unrestorable,
    );
    let verify = outcome.error.expect("an error");
    assert!(
        matches!(verify, Error::StaleManifest { n: 5, need: 3 }),
        "{verify:?}"
    );
    let restore = restore_error(&set);
    assert_eq!(verify.to_string(), restore.to_string());
}

/// The error of a restore of `set`.
fn restore_error(set: &Copied) -> Error {
    let options = RestoreOptions {
        identity_paths: vec![set.identity()],
        in_dirs: vec![set.shards()],
        out_path: set.out(),
    };
    plain()
        .restore(&options, &mut Vec::new())
        .expect_err("the restore fails")
}

/// Asserts that verify of `options` gives no report and the error text of
/// restore of the same set.
fn assert_verify_matches_restore(set: &Copied, options: VerifyOptions) {
    let restore = RestoreOptions {
        identity_paths: options.identity_paths.clone(),
        in_dirs: options.in_dirs.clone(),
        out_path: set.out(),
    };
    let restore = plain()
        .restore(&restore, &mut Vec::new())
        .expect_err("the restore fails");
    let verify = plain()
        .verify(&options, &mut Vec::new())
        .expect_err("no report");
    assert_eq!(verify.to_string(), restore.to_string());
}

// TestVerifyMatchesRestoreDiagnostics: a failure before the selection gives
// no report and the error of restore.
#[test]
fn test_verify_matches_restore_diagnostics() {
    let set = Copied::new("geometry/3-5");
    fs::remove_file(set.shards().join("manifest.age")).expect("remove");
    assert_verify_matches_restore(&set, options(&set));

    let set = Copied::new("geometry/3-5");
    let other = Copied::new("geometry/2-3");
    let mut wrong = options(&set);
    wrong.identity_paths = vec![other.identity()];
    assert_verify_matches_restore(&set, wrong);

    let set = Copied::new("malformed/manifest-mac-flipped");
    assert_verify_matches_restore(&set, options(&set));
}

// The case "unreadable shard-00" of TestVerifyMatchesRestoreDiagnostics: an
// open error that is not "absent" makes the shard unusable, so verify
// reports damaged and restore succeeds.
#[test]
fn test_verify_of_an_unreadable_shard() {
    let set = Copied::new("geometry/3-5");
    let path = set.shard(0);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).expect("chmod");
    if fs::File::open(&path).is_ok() {
        // Root reads a file of mode 0000.
        return;
    }
    let (outcome, status) = run(&plain(), &set);
    let outcome = outcome.expect("a report");
    assert_eq!(outcome.report.shards[0].state, ShardState::Corrupt);
    assert_eq!(outcome.report.result, VerifyResult::Damaged);
    assert!(matches!(outcome.error, Some(Error::Damaged)));
    assert_eq!(status, "unusable shard at index 0\n");
}

// No -in directory gives the Go text.
#[test]
fn test_verify_with_no_directory_gives_the_go_text() {
    let dir = TempDir::new();
    let options = VerifyOptions {
        identity_paths: vec![dir.join("id.txt")],
        in_dirs: Vec::new(),
    };
    let error = plain()
        .verify(&options, &mut Vec::new())
        .expect_err("no directory");
    assert!(matches!(error, Error::NoInDirectory), "{error:?}");
}

// The Go-written hybrid set of fixtures/v2-hybrid: its bundle verifies it
// healthy. The hybrid identity unwraps the pin, and opens the manifest and
// the payload. With two parity shards removed, the set is degraded.
#[test]
fn test_verify_the_go_v2_hybrid_set_with_its_bundle() {
    use ShardState::Missing;
    let dir = TempDir::new();
    let shards = dir.join("shards");
    fs::create_dir(&shards).expect("create the shard directory");
    let fixture = crate::tests::kit::fixture("v2-hybrid");
    for name in [
        "manifest.age",
        "shard-00",
        "shard-01",
        "shard-02",
        "shard-03",
        "shard-04",
    ] {
        fs::copy(fixture.join(name), shards.join(name)).expect("copy");
    }
    let options = VerifyOptions {
        identity_paths: vec![fixture.join("bundle.txt")],
        in_dirs: vec![shards.clone()],
    };
    let ok = PayloadCheck::Ok {
        plaintext_len: 3000,
    };
    let outcome = plain().verify(&options, &mut Vec::new()).expect("a report");
    assert_report(
        &outcome,
        (3, 5),
        5,
        &states(5, &[]),
        ok,
        VerifyResult::Healthy,
    );
    assert!(outcome.error.is_none(), "{:?}", outcome.error);

    for name in ["shard-03", "shard-04"] {
        fs::remove_file(shards.join(name)).expect("remove");
    }
    let outcome = plain().verify(&options, &mut Vec::new()).expect("a report");
    let degraded = states(5, &[(3, Missing), (4, Missing)]);
    assert_report(&outcome, (3, 5), 3, &degraded, ok, VerifyResult::Degraded);
}

// TestVerifyCancelled: a token set before the run gives no report, and no
// file changes.
#[test]
fn test_verify_cancelled() {
    let set = Copied::new("geometry/3-5");
    let before = snapshot(set.dir.path());
    let session = Session::new(Cancel::new(Arc::new(AtomicBool::new(true))));
    let error = run(&session, &set).0.expect_err("no report");
    assert!(error.to_string().contains("context canceled"), "{error}");
    assert_eq!(snapshot(set.dir.path()), before);
}

// A cancel before a shard read stops the selection: no report.
#[test]
fn test_cancel_before_a_shard_read_gives_no_report() {
    let set = Copied::new("geometry/3-5");
    let flag = Arc::new(AtomicBool::new(false));
    let setter = Arc::clone(&flag);
    let deps = Deps {
        at_load_shard: Some(Box::new(move |_| setter.store(true, Ordering::SeqCst))),
        ..Deps::default()
    };
    let session = Session::with_deps(Cancel::new(flag), deps);
    let error = run(&session, &set).0.expect_err("no report");
    assert!(matches!(error, Error::Canceled), "{error:?}");
}

/// A writer that sets the token after its first write and counts the
/// writes.
struct CancelAfterFirstWrite<'a> {
    inner: &'a mut dyn Write,
    flag: Arc<AtomicBool>,
    writes: Rc<Cell<usize>>,
}

impl Write for CancelAfterFirstWrite<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.writes.set(self.writes.get() + 1);
        self.flag.store(true, Ordering::SeqCst);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// A reader that sets the token after its first read.
struct CancelAfterFirstRead<'a> {
    inner: Box<dyn Read + 'a>,
    flag: Arc<AtomicBool>,
}

impl Read for CancelAfterFirstRead<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.flag.store(true, Ordering::SeqCst);
        Ok(n)
    }
}

// A cancel in the decrypt gives no report and the Go text "payload: context
// canceled". Go returns a nil report for a canceled context. The token is
// set after the first read of the ciphertext, so the chained reader refuses
// the next read.
#[test]
fn test_cancel_in_the_decrypt_gives_no_report() {
    let set = Copied::new("geometry/3-5");
    let flag = Arc::new(AtomicBool::new(false));
    let to_reader = Arc::clone(&flag);
    let deps = Deps {
        wrap_ciphertext: Some(Box::new(move |inner| {
            Box::new(CancelAfterFirstRead {
                inner,
                flag: Arc::clone(&to_reader),
            })
        })),
        ..Deps::default()
    };
    let session = Session::with_deps(Cancel::new(flag), deps);
    let (result, status) = run(&session, &set);
    let error = result.expect_err("no report");
    assert!(matches!(error, Error::Payload(_)), "{error:?}");
    assert!(
        error.to_string().starts_with("payload: ")
            && error.to_string().ends_with("context canceled"),
        "{error}"
    );
    assert!(status.is_empty(), "{status}");
}

// A cancel after the last read of the payload does not hide the report, as
// in Go: the payload is checked, and Go reads the context only for a failed
// decrypt. The payload of the fixture is one chunk, so the decrypt reads
// nothing after its first plaintext write.
#[test]
fn test_cancel_after_the_payload_check_keeps_the_report() {
    let set = Copied::new("v1-shardset");
    let flag = Arc::new(AtomicBool::new(false));
    let writes = Rc::new(Cell::new(0));
    let (to_writer, seen) = (Arc::clone(&flag), Rc::clone(&writes));
    let deps = Deps {
        wrap_dst: Some(Box::new(move |sink, _| {
            Box::new(CancelAfterFirstWrite {
                inner: sink,
                flag: Arc::clone(&to_writer),
                writes: Rc::clone(&seen),
            })
        })),
        ..Deps::default()
    };
    let session = Session::with_deps(Cancel::new(flag), deps);
    let outcome = run(&session, &set).0.expect("a report");
    assert_eq!(writes.get(), 1);
    assert_eq!(
        outcome.report.payload,
        PayloadCheck::Ok {
            plaintext_len: 4096
        }
    );
    assert_eq!(outcome.report.result, VerifyResult::Healthy);
}

/// A session that records the indices of the kept slots before the
/// reconstruction.
fn observed() -> (Session, Rc<RefCell<Vec<usize>>>) {
    let kept = Rc::new(RefCell::new(Vec::new()));
    let seen = Rc::clone(&kept);
    let deps = Deps {
        at_reconstruct: Some(Box::new(move |slots| {
            *seen.borrow_mut() = slots
                .iter()
                .enumerate()
                .filter_map(|(i, slot)| slot.as_ref().map(|_| i))
                .collect();
        })),
        ..Deps::default()
    };
    (Session::with_deps(Cancel::default(), deps), kept)
}

// I-12: the full scan of verify reads each shard and keeps only the k shards
// that the reconstruction needs.
#[test]
fn test_verify_keeps_only_the_shards_that_the_reconstruction_needs() {
    type Case<'a> = (&'a str, &'a [usize], &'a [usize], &'a [usize]);
    let cases: [Case<'_>; 4] = [
        ("geometry/3-5", &[], &[], &[0, 1, 2]),
        ("geometry/3-5", &[0, 1], &[], &[2, 3, 4]),
        ("geometry/3-5", &[1], &[3], &[0, 2, 4]),
        (
            "geometry/10-14",
            &[0, 5, 9],
            &[10],
            &[1, 2, 3, 4, 6, 7, 8, 11, 12, 13],
        ),
    ];
    for (name, absent, corrupt, want) in cases {
        let set = Copied::new(name);
        absent.iter().for_each(|&i| set.remove(i));
        corrupt.iter().for_each(|&i| set.corrupt(i));
        let (session, kept) = observed();
        let outcome = run(&session, &set).0.expect("a report");
        assert!(
            matches!(
                outcome.report.payload,
                PayloadCheck::Ok {
                    plaintext_len: GEOMETRY_PAYLOAD
                }
            ),
            "{name}"
        );
        assert_eq!(*kept.borrow(), want, "{name} absent {absent:?}");
    }
}

// The counting sink counts each byte and keeps none.
#[test]
fn test_counting_sink_counts_each_byte() {
    let mut sink = CountingSink::default();
    sink.write_all(b"abc").expect("write");
    sink.write_all(&[0u8; 70_000]).expect("write");
    sink.flush().expect("flush");
    assert_eq!(sink.written(), 70_003);
    assert_eq!(sink.write(&[]).expect("write"), 0);
    assert_eq!(sink.written(), 70_003);
}
