//! The ported cases of `internal/pipeline/restore_test.go` for one
//! directory, with the Go-written shard sets of `fixtures/`.

use std::cell::{Cell, RefCell};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use super::*;
use crate::deps::Deps;
use crate::inset::{ShardSet, open_shard_set};
use crate::tests::kit::{Copied, TempDir, sha256_hex};

/// The fixtures with `n <= 8`: each erasure pattern runs through the
/// pipeline (architecture section 16).
const SMALL_GEOMETRIES: [(usize, usize); 4] = [(1, 2), (2, 3), (3, 5), (4, 5)];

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

fn run(session: &Session, set: &Copied) -> (Result<(), Error>, String) {
    let mut status = Vec::new();
    let result = session.restore(&set.options(), &mut status);
    (result, String::from_utf8(status).expect("UTF-8 status"))
}

fn plain() -> Session {
    Session::new(Cancel::default())
}

/// Asserts the payload of the fixture at `-out`, mode 0600, the status line
/// after `lines`, and no `.partial`.
fn assert_restored(set: &Copied, result: Result<(), Error>, status: &str, lines: &str) {
    let name = set.fixture.display();
    result.unwrap_or_else(|error| panic!("{name}: {error}"));
    let (len, digest) = set.payload();
    let bytes = fs::read(set.out()).expect("read -out");
    assert_eq!(bytes.len(), len, "{name}");
    assert_eq!(sha256_hex(&bytes), digest, "{name}");
    let mode = fs::metadata(set.out()).expect("stat").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "{name}");
    assert!(!set.partial().exists(), "{name}: a .partial is left");
    assert_eq!(
        status,
        format!("{lines}restored {len} bytes to {}\n", set.out().display()),
        "{name}"
    );
}

/// Asserts a failure that left no `-out` and no `.partial`. Gives the text.
fn assert_failed(set: &Copied, result: Result<(), Error>) -> Error {
    let error = result.expect_err("the restore fails");
    assert!(!set.out().exists(), "-out was written");
    assert!(!set.partial().exists(), "a .partial is left");
    error
}

// TestAcceptance_RoundTrip1MiB and TestRestoreV1Golden: the golden v1 set
// restores byte for byte.
#[test]
fn test_restore_the_golden_v1_set() {
    let set = Copied::new("v1-shardset");
    let (result, status) = run(&plain(), &set);
    assert_restored(&set, result, &status, "");
}

#[test]
fn test_restore_each_geometry() {
    for (k, n) in GEOMETRIES {
        let set = Copied::new(&format!("geometry/{k}-{n}"));
        for index in 0..k.min(n - k) {
            set.remove(index);
        }
        let (result, status) = run(&plain(), &set);
        assert_restored(&set, result, &status, "");
    }
}

/// The state of one slot in a pattern of [`test_each_damage_pattern`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    Present,
    Absent,
    /// A changed byte at an even index, a short file at an odd index. Thus
    /// a pattern mixes the two reasons of the stderr lines.
    Damaged,
}

/// Gives the slot states of pattern number `number` in base 3.
fn slots_of(mut number: usize, n: usize) -> Vec<Slot> {
    (0..n)
        .map(|_| {
            let slot = [Slot::Present, Slot::Absent, Slot::Damaged][number % 3];
            number /= 3;
            slot
        })
        .collect()
}

/// Writes the shard directory `dir` of `pattern` from the fixture files.
fn write_pattern(dir: &Path, manifest: &[u8], shards: &[Vec<u8>], pattern: &[Slot]) {
    let _ = fs::remove_dir_all(dir);
    fs::create_dir(dir).expect("mkdir");
    fs::write(dir.join("manifest.age"), manifest).expect("write");
    for (index, (shard, slot)) in shards.iter().zip(pattern).enumerate() {
        let path = dir.join(format!("shard-{index:02}"));
        match slot {
            Slot::Present => fs::write(&path, shard),
            Slot::Absent => Ok(()),
            Slot::Damaged if index % 2 == 0 => {
                let mut bytes = shard.clone();
                bytes[0] ^= 1;
                fs::write(&path, bytes)
            }
            Slot::Damaged => fs::write(&path, &shard[1..]),
        }
        .expect("write a shard");
    }
}

/// Selects the shards of `dir` and gives the set and the status lines.
fn select(session: &Session, set: &Copied, dir: &Path) -> (ShardSet, String) {
    let mut status = Vec::new();
    let (shards, _) = open_shard_set(
        session,
        &[set.identity()],
        &[dir.to_path_buf()],
        false,
        Feature::RestoreBundle,
        &mut status,
    )
    .expect("the manifest opens");
    (shards, String::from_utf8(status).expect("UTF-8"))
}

// Layer 4 of the coder tests through the pipeline: each pattern of absent,
// corrupt and short shards for each fixture with n <= 8. The selection keeps
// at most k shards. Its counts, its lists and its stderr equal those of a
// pass that keeps every shard. A pattern with k usable shards restores the
// payload.
#[test]
fn test_each_damage_pattern() {
    let every = Session::with_deps(
        Cancel::default(),
        Deps {
            keep_every_shard: true,
            ..Deps::default()
        },
    );
    for (k, n) in SMALL_GEOMETRIES {
        let set = Copied::new(&format!("geometry/{k}-{n}"));
        let manifest = fs::read(set.shards().join("manifest.age")).expect("read");
        let shards: Vec<Vec<u8>> = (0..n)
            .map(|i| fs::read(set.shard(i)).expect("read"))
            .collect();
        let (len, digest) = set.payload();
        let dir = set.dir.join("pattern");
        for number in 0..3usize.pow(n as u32) {
            let pattern = slots_of(number, n);
            write_pattern(&dir, &manifest, &shards, &pattern);
            let name = format!("{k}-{n} pattern {number}");
            let (all, all_status) = select(&every, &set, &dir);
            let (kept, status) = select(&plain(), &set, &dir);
            assert_eq!(kept.have, all.have, "{name}: have");
            assert_eq!(kept.failed, all.failed, "{name}: failed");
            assert_eq!(kept.missing, all.missing, "{name}: missing");
            assert_eq!(status, all_status, "{name}: stderr");
            let usable = pattern.iter().filter(|s| **s == Slot::Present).count();
            assert_eq!(kept.have, usable, "{name}: have");
            let indices = |want: Slot, odd: Option<bool>| -> Vec<usize> {
                (0..n)
                    .filter(|&i| pattern[i] == want && odd.is_none_or(|odd| (i % 2 == 1) == odd))
                    .collect()
            };
            let (short, corrupt) = (
                indices(Slot::Damaged, Some(true)),
                indices(Slot::Damaged, Some(false)),
            );
            assert_eq!(kept.missing, indices(Slot::Absent, None), "{name}: missing");
            assert_eq!(
                kept.failed,
                [short.clone(), corrupt.clone()].concat(),
                "{name}: failed"
            );
            let lines: String = short
                .iter()
                .map(|i| format!("unusable shard at index {i}\n"))
                .chain(
                    corrupt
                        .iter()
                        .map(|i| format!("failed digest at index {i}\n")),
                )
                .collect();
            assert_eq!(status, lines, "{name}: stderr");
            let held = kept.slots.iter().filter(|s| s.is_some()).count();
            assert!(held <= k, "{name}: {held} shards held");
            if kept.have < k {
                continue;
            }
            assert_eq!(held, k, "{name}: {held} shards held");
            let mut options = set.options();
            options.in_dirs = vec![dir.clone()];
            let _ = fs::remove_file(set.out());
            plain()
                .restore(&options, &mut Vec::new())
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            let bytes = fs::read(set.out()).expect("read -out");
            assert_eq!(
                (bytes.len(), sha256_hex(&bytes)),
                (len, digest.clone()),
                "{name}"
            );
        }
    }
}

/// A session that records the slots that the reconstruction gets: the
/// indices of the kept shards.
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

// I-12: the selection keeps each usable data shard and only the first d
// usable parity shards, so the reconstruction gets exactly k shards.
#[test]
fn test_selection_keeps_only_the_shards_that_the_reconstruction_needs() {
    // (fixture, absent, corrupt, the kept indices)
    type Case<'a> = (&'a str, &'a [usize], &'a [usize], &'a [usize]);
    let cases: [Case<'_>; 5] = [
        ("geometry/3-5", &[], &[], &[0, 1, 2]),
        ("geometry/3-5", &[0], &[], &[1, 2, 3]),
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
        let (result, _) = run(&session, &set);
        result.unwrap_or_else(|error| panic!("{name} {absent:?}: {error}"));
        assert_eq!(*kept.borrow(), want, "{name} absent {absent:?}");
    }
}

// A parity shard that the reconstruction does not need is still read and
// checked: its digest failure and its bad size are reported.
#[test]
fn test_released_parity_shards_are_checked() {
    let set = Copied::new("geometry/3-5");
    set.corrupt(4);
    let (result, status) = run(&plain(), &set);
    assert_restored(&set, result, &status, "failed digest at index 4\n");

    for (name, change) in [("short", -1i64), ("long", 1)] {
        let set = Copied::new("geometry/3-5");
        let mut bytes = fs::read(set.shard(3)).expect("read");
        if change < 0 {
            bytes.pop();
        } else {
            bytes.push(0);
        }
        fs::write(set.shard(3), bytes).expect("write");
        let (result, status) = run(&plain(), &set);
        assert!(result.is_ok(), "{name}");
        assert!(
            status.starts_with("unusable shard at index 3\n"),
            "{name}: {status}"
        );
    }
}

// The stderr lines come in two phases: each "unusable" line, then each
// "failed digest" line.
#[test]
fn test_status_lines_are_in_two_phases() {
    let set = Copied::new("geometry/4-5");
    set.corrupt(0);
    fs::write(set.shard(3), b"short").expect("write");
    let (result, status) = run(&plain(), &set);
    let error = assert_failed(&set, result);
    assert_eq!(
        status,
        "unusable shard at index 3\nfailed digest at index 0\n"
    );
    assert_eq!(error.to_string(), "need at least 4 usable shards, have 3");
}

// A directory at a shard path is unusable.
#[test]
fn test_directory_at_a_shard_path_is_unusable() {
    let set = Copied::new("geometry/3-5");
    set.remove(2);
    fs::create_dir(set.shard(2)).expect("mkdir");
    let (result, status) = run(&plain(), &set);
    assert_restored(&set, result, &status, "unusable shard at index 2\n");
}

#[test]
fn test_too_few_shards_gives_the_two_counts() {
    let set = Copied::new("geometry/3-5");
    for index in 0..3 {
        set.remove(index);
    }
    let (result, status) = run(&plain(), &set);
    let error = assert_failed(&set, result);
    assert!(
        matches!(
            error,
            Error::Erasure(envelope_erasure::Error::TooFewShards { need: 3, have: 2 })
        ),
        "{error:?}"
    );
    assert_eq!(status, "");
}

// TestStaleManifest: no shard matches the manifest.
#[test]
fn test_no_matching_shard_gives_the_stale_manifest_diagnosis() {
    let set = Copied::new("geometry/3-5");
    (0..5).for_each(|i| set.corrupt(i));
    let (result, status) = run(&plain(), &set);
    let error = assert_failed(&set, result);
    assert_eq!(
        error.to_string(),
        "0 of 5 shards matched the manifest \u{2014} the manifest may not belong to this shard \
         set.: need at least 3 usable shards, have 0: no shard matched the manifest"
    );
    assert_eq!(status.lines().count(), 5);

    // With all shards absent, the diagnosis is the same.
    let set = Copied::new("geometry/2-3");
    (0..3).for_each(|i| set.remove(i));
    let error = assert_failed(&set, run(&plain(), &set).0);
    assert!(matches!(error, Error::StaleManifest { n: 3, need: 2 }));
}

// TestAcceptance_LeftoverPartial: a leftover .partial is refused before the
// shards are read, and it does not change.
#[test]
fn test_leftover_partial_is_refused() {
    let set = Copied::new("geometry/3-5");
    fs::write(set.partial(), b"leftover").expect("write");
    let loads = Rc::new(Cell::new(0));
    let counter = Rc::clone(&loads);
    let deps = Deps {
        at_load_shard: Some(Box::new(move |_| counter.set(counter.get() + 1))),
        ..Deps::default()
    };
    let mut status = Vec::new();
    let error = Session::with_deps(Cancel::default(), deps)
        .restore(&set.options(), &mut status)
        .expect_err("leftover");
    assert!(matches!(error, Error::PartialExists(_)), "{error:?}");
    assert_eq!(
        error.to_string(),
        format!(
            "a .partial file from a previous run is present: {}",
            set.partial().display()
        )
    );
    assert_eq!(fs::read(set.partial()).expect("read"), b"leftover");
    assert!(!set.out().exists());
    assert_eq!(loads.get(), 0, "a shard was read");
    assert!(status.is_empty());
}

// TestAcceptance_RestoreDestMode0600: an existing -out with mode 0644 is
// replaced by a file with mode 0600.
#[test]
fn test_existing_out_is_replaced_with_mode_0600() {
    let set = Copied::new("geometry/2-3");
    fs::write(set.out(), b"older").expect("write");
    fs::set_permissions(set.out(), Permissions::from_mode(0o644)).expect("chmod");
    let (result, status) = run(&plain(), &set);
    assert_restored(&set, result, &status, "");
}

/// A session with the transaction seams `make`.
fn with_txn(make: impl Fn() -> envelope_filetxn::Options + 'static) -> Session {
    let deps = Deps {
        txn: Some(Box::new(make)),
        ..Deps::default()
    };
    Session::with_deps(Cancel::default(), deps)
}

fn injected(op: &'static str) -> envelope_filetxn::Error {
    envelope_filetxn::Error::Os(OsError::new(op, "seam", io::Error::from_raw_os_error(5)))
}

// A rename failure removes the .partial and leaves -out as it was.
#[test]
fn test_rename_failure_removes_the_partial() {
    let set = Copied::new("geometry/2-3");
    fs::write(set.out(), b"older").expect("write");
    let session = with_txn(|| envelope_filetxn::Options {
        rename: Some(Box::new(|_, _| Err(injected("rename")))),
        ..envelope_filetxn::Options::default()
    });
    let error = run(&session, &set).0.expect_err("rename fails");
    assert!(matches!(error, Error::Rename { .. }), "{error:?}");
    assert_eq!(
        error.to_string(),
        format!(
            "rename onto {}: rename seam: input/output error",
            set.out().display()
        )
    );
    assert!(!set.partial().exists(), "a .partial is left");
    assert_eq!(fs::read(set.out()).expect("read"), b"older");
}

// A failure of the removal is joined to the error, one line for each.
#[test]
fn test_abort_failure_is_joined() {
    let set = Copied::new("geometry/2-3");
    let session = with_txn(|| envelope_filetxn::Options {
        rename: Some(Box::new(|_, _| Err(injected("rename")))),
        remove: Some(Box::new(|_| Err(injected("remove")))),
        ..envelope_filetxn::Options::default()
    });
    let error = run(&session, &set).0.expect_err("rename fails");
    assert_eq!(
        error.to_string(),
        format!(
            "rename onto {}: rename seam: input/output error\ncould not remove {}: remove seam: \
             input/output error",
            set.out().display(),
            set.partial().display()
        )
    );
}

// The directory sync comes after the rename: -out is written, and the error
// names the output.
#[test]
fn test_dir_sync_failure_after_the_rename() {
    let set = Copied::new("geometry/2-3");
    let session = with_txn(|| envelope_filetxn::Options {
        sync_dir: Some(Box::new(|_| Err(injected("sync")))),
        ..envelope_filetxn::Options::default()
    });
    let error = run(&session, &set).0.expect_err("sync fails");
    assert!(matches!(error, Error::DirSync { .. }), "{error:?}");
    assert_eq!(
        error.to_string(),
        format!(
            "output written but directory could not be synced: {}: sync seam: input/output error",
            set.out().display()
        )
    );
    assert!(set.out().exists());
    assert!(!set.partial().exists());
}

/// A writer that fails each write with one errno.
struct Fails(i32);

impl Write for Fails {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::from_raw_os_error(self.0))
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::from_raw_os_error(self.0))
    }
}

// A write error of the .partial has the Go text of *os.PathError: the op
// write, the path and the Go errno text.
#[test]
fn test_partial_writer_gives_the_go_write_error() {
    let path = Path::new(OsStr::from_bytes(b"d/out\xff.bin.partial"));
    for (errno, text) in [(27, "file too large"), (28, "no space left on device")] {
        let mut writer = PartialWriter::new(Fails(errno), path);
        let error = writer.write_all(b"plaintext").expect_err("the write fails");
        assert_eq!(
            error.raw_os_error(),
            None,
            "the errno is inside the path error"
        );
        assert_eq!(error.kind(), io::Error::from_raw_os_error(errno).kind());
        let payload = payload_error(envelope_key::Error::Io(error));
        assert_eq!(
            payload.render(),
            [
                b"payload: write d/out\xff.bin.partial: ".as_slice(),
                text.as_bytes()
            ]
            .concat()
        );
        assert!(writer.flush().is_err());
    }
    // An error of the decrypt keeps its text.
    let error = payload_error(envelope_key::Error::Io(io::Error::other("chunk")));
    assert_eq!(error.to_string(), "payload: chunk");
}

// The sync of the .partial comes before the commit: a sync failure renames
// nothing, removes the .partial, and leaves -out as it was.
#[test]
fn test_sync_failure_removes_the_partial() {
    let set = Copied::new("geometry/2-3");
    fs::write(set.out(), b"older").expect("write");
    let renames = Rc::new(Cell::new(0));
    let to_rename = Rc::clone(&renames);
    let deps = Deps {
        sync_partial: Some(Box::new(|_| Err(io::Error::from_raw_os_error(5)))),
        txn: Some(Box::new(move || {
            let renames = Rc::clone(&to_rename);
            envelope_filetxn::Options {
                rename: Some(Box::new(move |from, to| {
                    renames.set(renames.get() + 1);
                    envelope_filetxn::rename(from, to).map_err(Into::into)
                })),
                ..envelope_filetxn::Options::default()
            }
        })),
        ..Deps::default()
    };
    let session = Session::with_deps(Cancel::default(), deps);
    let error = run(&session, &set).0.expect_err("the sync fails");
    assert!(matches!(error, Error::SyncPartial(_)), "{error:?}");
    assert_eq!(
        error.to_string(),
        format!(
            "sync {0}: sync {0}: input/output error",
            set.partial().display()
        )
    );
    assert_eq!(renames.get(), 0, "a rename after a failed sync");
    assert!(!set.partial().exists(), "a .partial is left");
    assert_eq!(fs::read(set.out()).expect("read"), b"older");
}

/// A writer that sets the token after its first write and counts the
/// writes. On drop it sets `dropped`.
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

// TestContextCancelMidCopy: a cancel in the copy fails the restore with
// "context canceled", and the transaction removes the .partial. The token
// is checked immediately before the rename, so the commit does not happen.
#[test]
fn test_cancel_in_the_copy_removes_the_partial() {
    let set = Copied::new("v1-shardset");
    let flag = Arc::new(AtomicBool::new(false));
    let writes = Rc::new(Cell::new(0));
    let renames = Rc::new(Cell::new(0));
    let (to_writer, seen_writes, to_rename) =
        (Arc::clone(&flag), Rc::clone(&writes), Rc::clone(&renames));
    let deps = Deps {
        wrap_dst: Some(Box::new(move |file, _| {
            Box::new(CancelAfterFirstWrite {
                inner: file,
                flag: Arc::clone(&to_writer),
                writes: Rc::clone(&seen_writes),
            })
        })),
        txn: Some(Box::new(move || {
            let renames = Rc::clone(&to_rename);
            envelope_filetxn::Options {
                rename: Some(Box::new(move |from, to| {
                    renames.set(renames.get() + 1);
                    envelope_filetxn::rename(from, to).map_err(Into::into)
                })),
                ..envelope_filetxn::Options::default()
            }
        })),
        ..Deps::default()
    };
    let session = Session::with_deps(Cancel::new(flag), deps);
    let (result, status) = run(&session, &set);
    let error = assert_failed(&set, result);
    assert!(
        matches!(&error, Error::Payload(inner) if matches!(**inner, Error::Canceled)),
        "{error:?}"
    );
    assert_eq!(error.to_string(), "payload: context canceled");
    assert_eq!(writes.get(), 1);
    assert_eq!(renames.get(), 0, "the commit renamed after a cancel");
    assert!(status.is_empty(), "{status}");
}

// A cancel before the shards are read stops the selection pass.
#[test]
fn test_cancel_before_a_shard_read() {
    let set = Copied::new("geometry/3-5");
    let flag = Arc::new(AtomicBool::new(false));
    let setter = Arc::clone(&flag);
    let deps = Deps {
        at_load_shard: Some(Box::new(move |_| setter.store(true, Ordering::SeqCst))),
        ..Deps::default()
    };
    let session = Session::with_deps(Cancel::new(flag), deps);
    let error = assert_failed(&set, run(&session, &set).0);
    assert!(matches!(error, Error::Canceled), "{error:?}");
    assert_eq!(error.to_string(), "context canceled");
}

// The status line keeps the bytes of a path that is not UTF-8, as the Go
// binary does. APFS refuses such a name, so the test checks the line.
#[test]
fn test_status_line_keeps_the_bytes_of_the_path() {
    let out = Path::new(OsStr::from_bytes(b"dir/out\xff.bin"));
    assert_eq!(
        status_line(1237, out),
        b"restored 1237 bytes to dir/out\xff.bin\n"
    );
}

#[test]
fn test_partial_path_appends_the_suffix() {
    assert_eq!(
        partial_path(Path::new("dir/out.bin")),
        Path::new("dir/out.bin.partial")
    );
    assert_eq!(
        partial_path(Path::new("dir/")).as_os_str().as_bytes(),
        b"dir/.partial"
    );
}

/// The data shards of `ciphertext` for `k`, padded with zeros.
fn data_shards(ciphertext: &[u8], k: usize) -> DataShards {
    let stripe = ciphertext.len().div_ceil(k).max(1);
    let shards = (0..k)
        .map(|i| {
            let mut shard = vec![0u8; stripe];
            let start = (i * stripe).min(ciphertext.len());
            let end = ((i + 1) * stripe).min(ciphertext.len());
            shard[..end - start].copy_from_slice(&ciphertext[start..end]);
            shard
        })
        .collect();
    DataShards {
        shards,
        ciphertext_len: ciphertext.len() as u64,
    }
}

// The chained reader gives the ciphertext and never the padding, for each
// length near a stripe edge and for each read size.
#[test]
fn test_ciphertext_reader_stops_at_the_ciphertext_length() {
    for k in 1..=4 {
        for len in [1usize, 2, 7, 8, 9, 63, 64, 65, 100] {
            let ciphertext: Vec<u8> = (0..len).map(|i| (i % 251 + 1) as u8).collect();
            let data = data_shards(&ciphertext, k);
            for chunk in [1usize, 3, 64, 1024] {
                let mut reader = CiphertextReader::new(&data, Cancel::default());
                let mut got = Vec::new();
                let mut buf = vec![0u8; chunk];
                loop {
                    let n = reader.read(&mut buf).expect("read");
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                }
                assert_eq!(got, ciphertext, "k {k} len {len} chunk {chunk}");
                assert_eq!(reader.read(&mut buf).expect("read"), 0, "after the end");
            }
        }
    }
}

#[test]
fn test_ciphertext_reader_checks_the_token_on_each_read() {
    let data = data_shards(&[1, 2, 3, 4, 5, 6], 2);
    let flag = Arc::new(AtomicBool::new(false));
    let mut reader = CiphertextReader::new(&data, Cancel::new(Arc::clone(&flag)));
    let mut buf = [0u8; 2];
    assert_eq!(reader.read(&mut buf).expect("read"), 2);
    flag.store(true, Ordering::SeqCst);
    let error = reader.read(&mut buf).expect_err("canceled");
    assert!(Canceled::is(&error), "{error:?}");
    assert_eq!(error.to_string(), "context canceled");
}

#[test]
fn test_ciphertext_reader_with_an_empty_buffer_reads_nothing() {
    let data = data_shards(&[1, 2, 3], 1);
    let mut reader = CiphertextReader::new(&data, Cancel::default());
    assert_eq!(reader.read(&mut []).expect("read"), 0);
    let mut all = Vec::new();
    reader.read_to_end(&mut all).expect("read");
    assert_eq!(all, [1, 2, 3]);
}

// The temporary directory of the kit is removed on drop.
#[test]
fn test_temp_dir_is_removed() {
    let path = {
        let dir = TempDir::new();
        dir.path().to_path_buf()
    };
    assert!(!path.exists());
}
