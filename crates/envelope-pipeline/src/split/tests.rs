//! The `(k, n)` rules of `ValidateKN` (Go `erasure.Validate`, with the
//! cases of `TestValidate` and of the split rows of
//! `cmd/envelope/matrix_test.go`), and the ported v1 cases of
//! `internal/pipeline/split_test.go` and `split_capture_test.go`.

use std::cell::{Cell, RefCell};
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use envelope_key::Set;

use super::*;
use crate::deps::Deps;
use crate::keys::Bridge;
use crate::tests::kit::{TempDir, fixture, plugin_stub, sha256_hex, write_identity};
use crate::{Cancel, RestoreOptions, Session};

/// Gives the erasure error of `validate_kn(k, n)`.
fn refusal(k: i64, n: i64) -> envelope_erasure::Error {
    match validate_kn(k, n) {
        Err(Error::Erasure(error)) => error,
        other => panic!("({k}, {n}): {other:?}"),
    }
}

#[test]
fn test_validate_kn_accepts_each_valid_geometry() {
    for (k, n) in [
        (1, 2),
        (3, 5),
        (4, 6),
        (2, 4),
        (1, 256),
        (128, 256),
        (255, 256),
    ] {
        let got = validate_kn(k, n).unwrap_or_else(|error| panic!("({k}, {n}): {error}"));
        assert_eq!(
            got,
            (
                usize::try_from(k).expect("k fits"),
                usize::try_from(n).expect("n fits")
            ),
            "({k}, {n})"
        );
    }
}

// The rules apply in the Go order: k first, then n against k, then the
// upper limit of n. The Go binary of this tree gave each text.
#[test]
fn test_validate_kn_refuses_in_the_go_order() {
    use envelope_erasure::Error::{InvalidK, InvalidN, TooManyShards};
    let cases = [
        (0, 5, InvalidK),
        (-1, 5, InvalidK),
        (0, 0, InvalidK),
        (0, 300, InvalidK),
        (i64::MIN, 5, InvalidK),
        (5, 3, InvalidN),
        (3, 3, InvalidN),
        (3, 2, InvalidN),
        (300, 257, InvalidN),
        (i64::MAX, 5, InvalidN),
        (3, i64::MIN, InvalidN),
        (3, -5, InvalidN),
        (3, 257, TooManyShards),
        (10, 300, TooManyShards),
        (1, i64::MAX, TooManyShards),
    ];
    for (k, n, want) in cases {
        assert_eq!(refusal(k, n), want, "({k}, {n})");
    }
}

#[test]
fn test_validate_kn_texts_are_the_go_texts() {
    for (k, n, want) in [
        (0, 5, "k must be at least 1"),
        (5, 3, "n must be greater than k"),
        (3, 257, "n must not exceed 256"),
    ] {
        let error = validate_kn(k, n).expect_err("an invalid geometry");
        assert_eq!(error.to_string(), want, "({k}, {n})");
        assert_eq!(error.render(), want.as_bytes(), "({k}, {n})");
    }
}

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

/// A scratch directory with a new identity `identity.txt` and the input
/// `in.bin` of one byte, as Go `validOpts`.
struct Scratch {
    dir: TempDir,
    flag: Arc<AtomicBool>,
}

impl Scratch {
    fn new() -> Scratch {
        let dir = TempDir::new();
        Session::new(Cancel::default())
            .keygen(&dir.join("identity.txt"))
            .expect("keygen");
        fs::write(dir.join("in.bin"), [0u8]).expect("write the input");
        Scratch {
            dir,
            flag: Arc::default(),
        }
    }

    /// The options of a split of `in.bin` into `out` with `(3, 5)`.
    fn options(&self, out: &str) -> SplitOptions {
        SplitOptions {
            identity_path: self.dir.join("identity.txt"),
            in_path: self.dir.join("in.bin"),
            out_dir: self.dir.join(out),
            recipients: Vec::new(),
            k: 3,
            n: 5,
        }
    }

    /// The recipient string of the identity of the scratch directory.
    fn recipient(&self) -> String {
        Session::new(Cancel::default())
            .recipient(&self.dir.join("identity.txt"))
            .expect("recipient")
            .remove(0)
    }

    fn input(&self, bytes: &[u8]) {
        fs::write(self.dir.join("in.bin"), bytes).expect("write the input");
    }

    fn session(&self, deps: Deps) -> Session {
        Session::with_deps(Cancel::new(Arc::clone(&self.flag)), deps)
    }

    /// Splits with `deps`. Gives the result and the status text.
    fn split(&self, options: &SplitOptions, deps: Deps) -> (Result<SplitReport, Error>, String) {
        let mut status = Vec::new();
        let result = self.session(deps).split(options, &mut status);
        (result, String::from_utf8(status).expect("UTF-8 status"))
    }

    /// The fields of the manifest of `out`, opened with the identity.
    fn fields(&self, out: &Path) -> String {
        open_fields(&self.dir.join("identity.txt"), out)
    }
}

/// Opens `out/manifest.age` with the identity of `identity` and gives the
/// Debug text of its fields.
fn open_fields(identity: &Path, out: &Path) -> String {
    let set = Set::load(&[identity.to_path_buf()], Arc::default()).expect("load the identity");
    let keys = set.manifest_keys();
    let blob = fs::read(out.join("manifest.age")).expect("read manifest.age");
    let manifest =
        envelope_manifest::open(&blob, &Bridge(&keys), &Bridge(&keys)).expect("open the manifest");
    format!("{:?}", manifest.fields())
}

/// The names of the entries of `dir`, sorted.
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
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

/// The names of a complete set of `n` shards.
fn set_names(n: usize) -> Vec<String> {
    let mut want: Vec<String> = (0..n).map(|i| format!("shard-{i:02}")).collect();
    want.insert(0, "manifest.age".to_owned());
    want.sort();
    want
}

/// The bytes of the file at `path`. The files of a test are small.
fn read_file(path: impl AsRef<Path>) -> Vec<u8> {
    fs::read(path).expect("read the file")
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).expect("stat").permissions().mode() & 0o777
}

/// The seams with `before_shard_write` that sets the token at shard `at`.
fn cancel_at(flag: &Arc<AtomicBool>, at: usize) -> Deps {
    let flag = Arc::clone(flag);
    Deps {
        before_shard_write: Some(Box::new(move |index, _| {
            if index == at {
                flag.store(true, Ordering::SeqCst);
            }
        })),
        ..Deps::default()
    }
}

// TestSplitEndToEndRefusals, the missing and the empty -out: the set has
// n shards and the manifest, -out has mode 0700 and each file has mode
// 0644. The two status lines have the ciphertext length and -out as given.
#[test]
fn test_split_writes_a_v1_set() {
    let scratch = Scratch::new();
    fs::create_dir(scratch.dir.join("empty")).expect("mkdir");
    for out in ["missing", "empty", "a/b/c"] {
        let options = scratch.options(out);
        let (result, status) = scratch.split(&options, Deps::default());
        let report = result.unwrap_or_else(|error| panic!("{out}: {error}"));
        assert_eq!(names(&options.out_dir), set_names(5), "{out}");
        assert_eq!(mode(&options.out_dir), 0o700, "{out}");
        for name in set_names(5) {
            assert_eq!(mode(&options.out_dir.join(&name)), 0o644, "{out}: {name}");
        }
        assert_eq!(
            status,
            format!(
                "encrypted 201 bytes\nwrote 5 shards to {}\n",
                options.out_dir.display()
            ),
            "{out}"
        );
        assert_eq!(
            report,
            SplitReport {
                out_dir: options.out_dir.clone(),
                k: 3,
                n: 5,
                ciphertext_len: 201,
                stripe_len: 67,
            }
        );
    }
}

// TestSplitRefusesNonEmptyOutDir: each occupant gives the Go text with the
// directory, and no file of -out changes.
#[test]
fn test_split_refuses_an_out_that_is_not_empty() {
    for occupant in ["notes.txt", "manifest.age", "shard-07", ".hidden"] {
        let scratch = Scratch::new();
        let options = scratch.options("out");
        fs::create_dir(&options.out_dir).expect("mkdir");
        fs::write(options.out_dir.join(occupant), b"keep").expect("write");
        let (result, status) = scratch.split(&options, Deps::default());
        let error = result.expect_err("an occupied -out");
        assert!(matches!(error, Error::OutDirNotEmpty(_)), "{error:?}");
        assert_eq!(
            error.to_string(),
            format!(
                "output directory is not empty: {}",
                options.out_dir.display()
            )
        );
        assert!(status.is_empty(), "{occupant}");
        assert_eq!(names(&options.out_dir), [occupant]);
        assert_eq!(
            fs::read(options.out_dir.join(occupant)).expect("read"),
            b"keep"
        );
    }
}

// TestSplitHonorsCanceledContext: a token that is set before the split
// gives the Go text, and no file is made.
#[test]
fn test_split_with_a_set_token_makes_no_file() {
    let scratch = Scratch::new();
    scratch.flag.store(true, Ordering::SeqCst);
    let options = scratch.options("out");
    let (result, status) = scratch.split(&options, Deps::default());
    let error = result.expect_err("canceled");
    assert!(matches!(error, Error::Canceled), "{error:?}");
    assert_eq!(error.to_string(), "context canceled");
    assert!(status.is_empty());
    assert!(!options.out_dir.exists(), "split made -out");
}

// TestSplitCancelDuringShardWriteRemovesOutput, for each shard: a cancel
// before the write of shard i stops the split there. Shard i is never made,
// the abort removes shards 0..i in reverse order, and the empty -out stays
// with mode 0700. With i = 3 the first parity shard is next.
#[test]
fn test_split_cancel_before_a_shard_write_leaves_an_empty_directory() {
    for at in 0..5 {
        let scratch = Scratch::new();
        let options = scratch.options("out");
        let removed = Rc::new(RefCell::new(Vec::new()));
        let mut deps = cancel_at(&scratch.flag, at);
        deps.txn = Some(Box::new({
            let removed = Rc::clone(&removed);
            move || envelope_filetxn::Options {
                remove: Some(Box::new({
                    let removed = Rc::clone(&removed);
                    move |path| {
                        removed.borrow_mut().push(path.to_path_buf());
                        fs::remove_file(path)
                            .map_err(|e| envelope_filetxn::OsError::new("remove", path, e).into())
                    }
                })),
                ..envelope_filetxn::Options::default()
            }
        }));
        let (result, status) = scratch.split(&options, deps);
        let error = result.expect_err("canceled");
        assert!(matches!(error, Error::Canceled), "{at}: {error:?}");
        assert!(status.is_empty(), "{at}");
        let want: Vec<PathBuf> = (0..at)
            .rev()
            .map(|i| options.out_dir.join(format!("shard-{i:02}")))
            .collect();
        assert_eq!(*removed.borrow(), want, "{at}: the removed shards");
        assert!(
            names(&options.out_dir).is_empty(),
            "{at}: {:?}",
            names(&options.out_dir)
        );
        assert_eq!(mode(&options.out_dir), 0o700, "{at}");
    }
}

// The seam runs immediately before each write, in index order, and each
// earlier shard is complete at that point.
#[test]
fn test_split_writes_the_shards_in_index_order() {
    let scratch = Scratch::new();
    let options = scratch.options("out");
    let seen = Rc::new(RefCell::new(Vec::new()));
    let deps = Deps {
        before_shard_write: Some(Box::new({
            let (seen, out) = (Rc::clone(&seen), options.out_dir.clone());
            move |index, _| seen.borrow_mut().push((index, names(&out).len()))
        })),
        ..Deps::default()
    };
    let (result, _) = scratch.split(&options, deps);
    result.expect("split");
    assert_eq!(*seen.borrow(), [(0, 0), (1, 1), (2, 2), (3, 3), (4, 4)]);
}

// TestSplitCancelBeforeManifestRenameRemovesOnlyItsOwnFiles: a cancel
// after the shards and before the rename removes the shards and the
// manifest.age.tmp, and keeps a file that the split did not make (I-15).
#[test]
fn test_split_cancel_before_the_rename_removes_only_its_own_files() {
    let scratch = Scratch::new();
    let options = scratch.options("out");
    let deps = Deps {
        fail_manifest_write: Some(Box::new({
            let (flag, out) = (Arc::clone(&scratch.flag), options.out_dir.clone());
            move || {
                fs::write(out.join("keep.txt"), b"keep").expect("write");
                flag.store(true, Ordering::SeqCst);
                Ok(())
            }
        })),
        ..Deps::default()
    };
    let (result, status) = scratch.split(&options, deps);
    let error = result.expect_err("canceled");
    assert!(matches!(error, Error::Canceled), "{error:?}");
    assert!(status.is_empty());
    assert_eq!(names(&options.out_dir), ["keep.txt"]);
    assert_eq!(
        fs::read(options.out_dir.join("keep.txt")).expect("read"),
        b"keep"
    );
}

// TestSplitManifestWrittenLast: a failure between the shards and the
// manifest gives the error, keeps the n shards and writes no manifest.
#[test]
fn test_split_failure_before_the_manifest_keeps_the_shards() {
    let scratch = Scratch::new();
    let options = scratch.options("out");
    let deps = Deps {
        fail_manifest_write: Some(Box::new(|| Err(Error::Canceled))),
        ..Deps::default()
    };
    let (result, status) = scratch.split(&options, deps);
    assert!(matches!(result, Err(Error::Canceled)), "{result:?}");
    assert!(status.is_empty());
    let mut want = set_names(5);
    want.retain(|name| name != "manifest.age");
    assert_eq!(names(&options.out_dir), want);
}

// I-8: manifest.age appears by rename from manifest.age.tmp, after each
// shard, and it is the last file of the set.
#[test]
fn test_split_manifest_appears_last_by_rename() {
    let scratch = Scratch::new();
    let options = scratch.options("out");
    let renames = Rc::new(RefCell::new(Vec::new()));
    let deps = Deps {
        txn: Some(Box::new({
            let (renames, out) = (Rc::clone(&renames), options.out_dir.clone());
            move || envelope_filetxn::Options {
                rename: Some(Box::new({
                    let (renames, out) = (Rc::clone(&renames), out.clone());
                    move |from, to| {
                        renames.borrow_mut().push((
                            from.to_path_buf(),
                            to.to_path_buf(),
                            names(&out),
                        ));
                        Ok(envelope_filetxn::rename(from, to)?)
                    }
                })),
                ..envelope_filetxn::Options::default()
            }
        })),
        ..Deps::default()
    };
    let (result, _) = scratch.split(&options, deps);
    result.expect("split");
    let mut before = set_names(5);
    before.retain(|name| name != "manifest.age");
    before.push("manifest.age.tmp".to_owned());
    before.sort();
    assert_eq!(
        *renames.borrow(),
        [(
            options.out_dir.join("manifest.age.tmp"),
            options.out_dir.join("manifest.age"),
            before
        )]
    );
    assert_eq!(names(&options.out_dir), set_names(5));
}

// A failed rename gives the Go text of the rename and keeps the shards and
// manifest.age.tmp: the split does not abort, as in Go.
#[test]
fn test_split_rename_failure_keeps_the_files() {
    let scratch = Scratch::new();
    let options = scratch.options("out");
    let deps = Deps {
        txn: Some(Box::new(|| envelope_filetxn::Options {
            rename: Some(Box::new(|from, to| {
                Err(envelope_filetxn::OsError::link(
                    "rename",
                    from,
                    to,
                    std::io::Error::from(std::io::ErrorKind::PermissionDenied),
                )
                .into())
            })),
            ..envelope_filetxn::Options::default()
        })),
        ..Deps::default()
    };
    let (result, status) = scratch.split(&options, deps);
    let error = result.expect_err("the rename fails");
    assert!(matches!(error, Error::Txn(_)), "{error:?}");
    assert!(
        error.to_string().starts_with(&format!(
            "rename {} {}: ",
            options.out_dir.join("manifest.age.tmp").display(),
            options.out_dir.join("manifest.age").display()
        )),
        "{error}"
    );
    assert!(status.is_empty());
    let mut want = set_names(5);
    want.retain(|name| name != "manifest.age");
    want.push("manifest.age.tmp".to_owned());
    want.sort();
    assert_eq!(names(&options.out_dir), want);
}

/// The seams with a directory sync of `-out` that fails at its call
/// `fail_at` (from 1) and counts each call.
fn failing_sync(out: &Path, fail_at: usize, calls: &Rc<Cell<usize>>) -> Deps {
    let (out, calls) = (out.to_path_buf(), Rc::clone(calls));
    Deps {
        txn: Some(Box::new(move || {
            let (out, calls) = (out.clone(), Rc::clone(&calls));
            envelope_filetxn::Options {
                sync_dir: Some(Box::new(move |dir| {
                    if dir == out {
                        calls.set(calls.get() + 1);
                        if calls.get() == fail_at {
                            return Err(envelope_filetxn::OsError::new(
                                "sync",
                                dir,
                                std::io::Error::from(std::io::ErrorKind::PermissionDenied),
                            )
                            .into());
                        }
                    }
                    Ok(())
                })),
                ..envelope_filetxn::Options::default()
            }
        })),
        ..Deps::default()
    }
}

// ErrDirSync before the manifest: the shards stay and no manifest exists.
// After the rename: the manifest exists, and the text is the same. -out
// exists, so the split syncs only -out: before the manifest and after the
// rename.
#[test]
fn test_split_dir_sync_failure_gives_err_dir_sync() {
    for (fail_at, manifest) in [(1, false), (2, true)] {
        let scratch = Scratch::new();
        let options = scratch.options("out");
        fs::create_dir(&options.out_dir).expect("mkdir");
        let calls = Rc::new(Cell::new(0));
        let deps = failing_sync(&options.out_dir, fail_at, &calls);
        let (result, status) = scratch.split(&options, deps);
        let error = result.expect_err("the sync fails");
        assert!(matches!(error, Error::DirSync { .. }), "{error:?}");
        let out = options.out_dir.display();
        assert!(
            error.to_string().starts_with(&format!(
                "output written but directory could not be synced: {out}: sync {out}: "
            )),
            "{error}"
        );
        assert!(status.is_empty());
        assert_eq!(calls.get(), fail_at);
        let mut want = set_names(5);
        if !manifest {
            want.retain(|name| name != "manifest.age");
        }
        assert_eq!(names(&options.out_dir), want, "{fail_at}");
    }
}

// mkdirAllDurable syncs the parent of each directory that it makes.
#[test]
fn test_split_syncs_the_parent_of_each_new_directory() {
    let scratch = Scratch::new();
    let options = scratch.options("a/b");
    let synced = Rc::new(RefCell::new(Vec::new()));
    let deps = Deps {
        txn: Some(Box::new({
            let synced = Rc::clone(&synced);
            move || envelope_filetxn::Options {
                sync_dir: Some(Box::new({
                    let synced = Rc::clone(&synced);
                    move |dir| {
                        synced.borrow_mut().push(dir.to_path_buf());
                        Ok(())
                    }
                })),
                ..envelope_filetxn::Options::default()
            }
        })),
        ..Deps::default()
    };
    let (result, _) = scratch.split(&options, deps);
    result.expect("split");
    let out = scratch.dir.join("a/b");
    assert_eq!(
        *synced.borrow(),
        [
            scratch.dir.path().to_path_buf(),
            scratch.dir.join("a"),
            out.clone(),
            out
        ]
    );
}

// An -out that is a file gives the Go text of mkdirAllDurable, with the
// cleaned path. An -out under a file gives the stat error.
#[test]
fn test_split_out_that_is_not_a_directory() {
    let scratch = Scratch::new();
    fs::write(scratch.dir.join("file"), b"x").expect("write");
    let mut options = scratch.options("file");
    options.out_dir = PathBuf::from(format!("{}/./", options.out_dir.display()));
    let (result, _) = scratch.split(&options, Deps::default());
    assert_eq!(
        result.expect_err("a file").to_string(),
        format!(
            "mkdir {}: not a directory",
            scratch.dir.join("file").display()
        )
    );
    let options = scratch.options("file/sub");
    let (result, _) = scratch.split(&options, Deps::default());
    assert_eq!(
        result.expect_err("under a file").to_string(),
        format!(
            "stat {}: not a directory",
            scratch.dir.join("file/sub").display()
        )
    );
    assert_eq!(fs::read(scratch.dir.join("file")).expect("read"), b"x");
}

// TestSplitInvalidKNLeavesNothing.
#[test]
fn test_split_invalid_kn_leaves_nothing() {
    use envelope_erasure::Error::{InvalidK, InvalidN, TooManyShards};
    for (k, n, want) in [
        (0, 5, InvalidK),
        (3, 2, InvalidN),
        (3, 3, InvalidN),
        (3, 257, TooManyShards),
    ] {
        let scratch = Scratch::new();
        let mut options = scratch.options("out");
        (options.k, options.n) = (k, n);
        let (result, _) = scratch.split(&options, Deps::default());
        assert!(
            matches!(&result, Err(Error::Erasure(error)) if *error == want),
            "({k}, {n}): {result:?}"
        );
        assert!(!options.out_dir.exists(), "({k}, {n}): -out was made");
    }
}

// TestSplitMissingIdentityIsOpen.
#[test]
fn test_split_missing_identity_is_the_open_error() {
    let scratch = Scratch::new();
    let mut options = scratch.options("out");
    options.identity_path = scratch.dir.join("missing.txt");
    let (result, _) = scratch.split(&options, Deps::default());
    assert_eq!(
        result.expect_err("missing").to_string(),
        format!(
            "open {}: no such file or directory",
            options.identity_path.display()
        )
    );
    assert!(!options.out_dir.exists());
}

// TestSplitRejectsBadIdentity: each gives its text before -out is touched.
// The texts hold no identity line. A plugin line with no bundle is not one
// X25519 identity, so it gives the error of Go Single. A hybrid identity
// with no bundle and no -recipient gives the error of Go Single too. A file
// with a hybrid line that Go does not load gives the error of the Go load.
// A bundle with no pin gives the Go parse error.
#[test]
fn test_split_refuses_a_bad_identity_before_out() {
    let scratch = Scratch::new();
    let line = fs::read_to_string(scratch.dir.join("identity.txt")).expect("read");
    let line = line.trim_end();
    let hybrid = fs::read_to_string(fixture("v2-hybrid/pq.identity.txt")).expect("read");
    let corrupt = fs::read_to_string(fixture("malformed/identity-hybrid-corrupt/pq.identity.txt"))
        .expect("read");
    let cases = [
        (
            format!("{line}\n{line}\n"),
            "identity file must contain exactly one identity",
        ),
        (
            "# comment only\n\n".to_owned(),
            "identity file must contain exactly one identity",
        ),
        ("garbage\n".to_owned(), "identity file is invalid"),
        (hybrid.clone(), "identity is not an X25519 identity"),
        (
            format!("{line}\n{hybrid}"),
            "identity file must contain exactly one identity",
        ),
        (corrupt, "identity file is invalid"),
        (format!("{hybrid}garbage\n"), "identity file is invalid"),
        (
            "AGE-PLUGIN-X-1QQQQ\n".to_owned(),
            "identity file is invalid",
        ),
        (format!("{}\n", plugin_stub()), "identity file is invalid"),
        (
            format!("# envelope-bundle: v1\n{line}\n"),
            "identity bundle has an unknown or malformed field",
        ),
    ];
    for (content, want) in cases {
        let path = scratch.dir.join("bad.txt");
        fs::write(&path, content).expect("write");
        let mut options = scratch.options("out");
        options.identity_path = path;
        let (result, status) = scratch.split(&options, Deps::default());
        let error = result.expect_err("refused");
        assert_eq!(error.to_string(), want);
        assert!(status.is_empty(), "{want}");
        assert!(!options.out_dir.exists(), "{want}: -out was made");
    }
}

// The input is read after -out is made, as in Go: a missing input and a
// directory give the Go texts and leave the empty -out.
#[test]
fn test_split_input_errors_give_the_go_texts() {
    let scratch = Scratch::new();
    for (input, want) in [
        ("missing.bin", "open {}: no such file or directory"),
        ("dir", "read {}: is a directory"),
    ] {
        fs::create_dir_all(scratch.dir.join("dir")).expect("mkdir");
        let mut options = scratch.options(&format!("out-{input}"));
        options.in_path = scratch.dir.join(input);
        let (result, status) = scratch.split(&options, Deps::default());
        assert_eq!(
            result.expect_err("refused").to_string(),
            want.replace("{}", &options.in_path.display().to_string())
        );
        assert!(status.is_empty());
        assert!(names(&options.out_dir).is_empty());
        assert_eq!(mode(&options.out_dir), 0o700);
    }
}

// TestSplitCiphertextShorterThanK: the ciphertext of an empty input is 200
// bytes. The text names the two numbers, and -out stays empty with mode
// 0700, as in Go.
#[test]
fn test_split_ciphertext_shorter_than_k() {
    let scratch = Scratch::new();
    scratch.input(b"");
    let mut options = scratch.options("out");
    (options.k, options.n) = (201, 202);
    let (result, status) = scratch.split(&options, Deps::default());
    let error = result.expect_err("short");
    assert_eq!(
        error.to_string(),
        "ciphertext is 200 bytes, shorter than k=201"
    );
    assert!(status.is_empty());
    assert!(names(&options.out_dir).is_empty());
    assert_eq!(mode(&options.out_dir), 0o700);
    // 200 bytes at k = 200 is a set of stripes of one byte.
    (options.k, options.n) = (200, 202);
    let (result, _) = scratch.split(&options, Deps::default());
    assert_eq!(result.expect("k = 200").stripe_len, 1);
}

// TestSplitShardExclusive: O_EXCL never truncates a file at the path of a
// shard. The text is the Go text of the open.
#[test]
fn test_split_shard_write_is_exclusive() {
    let dir = TempDir::new();
    let path = dir.join("shard-00");
    fs::write(&path, b"keep").expect("write");
    let mut txn = envelope_filetxn::begin(dir.path(), envelope_filetxn::Options::default());
    let error = write_shard(&mut txn, dir.path(), 0, b"payload").expect_err("exists");
    assert_eq!(
        error.to_string(),
        format!("open {}: file exists", path.display())
    );
    assert!(!txn.owns(&path));
    assert_eq!(fs::read(&path).expect("read"), b"keep");
}

// TestSplitDigestsMatchShards, TestSplitStripeLen and
// TestSplitRecordedLengthMatchesDisk: each shard has stripe_len bytes and
// the digest of the manifest, the data shards hold the ciphertext and
// zeros, and the set restores the input, for each length near a chunk edge.
#[test]
fn test_split_lengths_digests_and_round_trip() {
    for len in [0, 1, 65535, 65536, 65537, 1 << 20] {
        let scratch = Scratch::new();
        let input = crate::tests::kit::opaque(len);
        scratch.input(&input);
        let options = scratch.options("out");
        let (result, _) = scratch.split(&options, Deps::default());
        let report = result.expect("split");
        let stripe = report.stripe_len;
        assert_eq!(stripe, report.ciphertext_len.div_ceil(3), "{len}");
        let shards: Vec<Vec<u8>> = (0..5)
            .map(|i| fs::read(options.out_dir.join(format!("shard-{i:02}"))).expect("read"))
            .collect();
        let digests: Vec<Vec<u8>> = shards
            .iter()
            .map(|shard| envelope_erasure::digest(shard).to_vec())
            .collect();
        let fields = scratch.fields(&options.out_dir);
        assert!(
            fields.contains(&format!("digests: {digests:?}")),
            "{len}: {fields}"
        );
        assert!(
            fields.contains(&format!(
                "ciphertext_len: {}, stripe_len: {stripe}",
                report.ciphertext_len
            )),
            "{len}: {fields}"
        );
        for shard in &shards {
            assert_eq!(shard.len() as u64, stripe, "{len}");
        }
        let data = shards[..3].concat();
        let ciphertext = usize::try_from(report.ciphertext_len).expect("fits");
        assert!(data[ciphertext..].iter().all(|&b| b == 0), "{len}: padding");

        let restore = RestoreOptions {
            identity_paths: vec![scratch.dir.join("identity.txt")],
            in_dirs: vec![options.out_dir.clone()],
            out_path: scratch.dir.join("restored.bin"),
        };
        scratch
            .session(Deps::default())
            .restore(&restore, &mut Vec::new())
            .expect("restore");
        let restored = fs::read(&restore.out_path).expect("read");
        assert!(restored == input, "{len}: the restored file differs");
    }
}

// Architecture section 11: the ciphertext buffer of a regular input is
// sized one time to k · stripe from the header length and the file size.
// The padding does not reallocate it.
#[test]
fn test_split_sizes_the_buffer_one_time() {
    for len in [0, 1, 65536, 200_003] {
        let scratch = Scratch::new();
        scratch.input(&crate::tests::kit::opaque(len));
        let options = scratch.options("out");
        let seen = Rc::new(Cell::new((0, 0)));
        let deps = Deps {
            at_ciphertext: Some(Box::new({
                let seen = Rc::clone(&seen);
                move |buffer: &Vec<u8>| seen.set((buffer.len(), buffer.capacity()))
            })),
            ..Deps::default()
        };
        let (result, _) = scratch.split(&options, deps);
        let report = result.expect("split");
        let padded = usize::try_from(3 * report.stripe_len).expect("fits");
        assert_eq!(seen.get(), (padded, padded), "{len}");
    }
}

// TestMarkerAbsentFromEveryShard and TestMarkerAbsentFromManifest: a
// marker of the plaintext is in no shard, in no status line and not in the
// manifest.
#[test]
fn test_split_marker_is_in_no_output() {
    let scratch = Scratch::new();
    let marker = b"MARKER-0123456789abcdef-MARKER!!";
    let mut input = crate::tests::kit::opaque(4096);
    input[1024..1024 + marker.len()].copy_from_slice(marker);
    scratch.input(&input);
    let options = scratch.options("out");
    let (result, status) = scratch.split(&options, Deps::default());
    result.expect("split");
    let contains = |bytes: &[u8]| bytes.windows(marker.len()).any(|w| w == marker);
    for name in set_names(5) {
        let bytes = fs::read(options.out_dir.join(&name)).expect("read");
        assert!(!contains(&bytes), "the marker is in {name}");
    }
    assert!(!contains(status.as_bytes()));
}

/// The ciphertext of the Go-written set `dir`: the data shards, joined, to
/// the ciphertext length of its manifest.
fn go_ciphertext(dir: &Path, identity: &Path, k: usize) -> Vec<u8> {
    let fields = open_fields(identity, dir);
    let len: usize = fields
        .split("ciphertext_len: ")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .and_then(|value| value.parse().ok())
        .expect("the ciphertext length");
    let mut ciphertext: Vec<u8> = (0..k)
        .flat_map(|i| fs::read(dir.join(format!("shard-{i:02}"))).expect("read a shard"))
        .collect();
    ciphertext.truncate(len);
    ciphertext
}

// With the ciphertext of a Go fixture injected, the Rust split writes the
// shards of the fixture byte for byte, and a manifest with the fields of
// the fixture manifest, for each of the 10 geometries.
#[test]
fn test_split_of_a_go_ciphertext_equals_the_go_fixture() {
    for (k, n) in GEOMETRIES {
        let set = fixture(&format!("geometry/{k}-{n}"));
        let scratch = Scratch::new();
        let identity = scratch.dir.join("go-id.txt");
        write_identity(&set, &identity);
        let ciphertext = go_ciphertext(&set, &identity, k);
        let mut options = scratch.options("out");
        (options.identity_path, options.k, options.n) = (identity.clone(), k, n);
        let deps = Deps {
            inject_ciphertext: Some(Box::new(move || ciphertext.clone())),
            ..Deps::default()
        };
        let (result, _) = scratch.split(&options, deps);
        result.unwrap_or_else(|error| panic!("({k}, {n}): {error}"));
        assert_eq!(names(&options.out_dir), set_names(n), "({k}, {n})");
        for i in 0..n {
            let name = format!("shard-{i:02}");
            let (got, want) = (
                fs::read(options.out_dir.join(&name)).expect("read"),
                fs::read(set.join(&name)).expect("read"),
            );
            assert!(
                got == want,
                "({k}, {n}) {name}: {} and {}",
                sha256_hex(&got),
                sha256_hex(&want)
            );
        }
        assert_eq!(
            open_fields(&identity, &options.out_dir),
            open_fields(&identity, &set),
            "({k}, {n})"
        );
    }
}

// TestSplitCaptureFrozen: 100003 fixed bytes in place of the ciphertext, on
// the golden v1 identity at (3, 5), give the frozen manifest body and the
// five frozen shard digests.
#[test]
fn test_split_capture_frozen() {
    let scratch = Scratch::new();
    let identity = scratch.dir.join("golden-id.txt");
    write_identity(&fixture("v1-shardset"), &identity);
    let mut options = scratch.options("out");
    options.identity_path = identity.clone();
    let deps = Deps {
        // The cast keeps the low byte, as Go byte(i) does.
        #[expect(clippy::cast_possible_truncation, reason = "Go byte(i)")]
        inject_ciphertext: Some(Box::new(|| (0..100_003u32).map(|i| i as u8).collect())),
        ..Deps::default()
    };
    let (result, status) = scratch.split(&options, deps);
    result.expect("split");
    assert_eq!(
        status,
        format!(
            "encrypted 100003 bytes\nwrote 5 shards to {}\n",
            options.out_dir.display()
        )
    );
    let set = Set::load(&[identity], Arc::default()).expect("load");
    let blob = fs::read(options.out_dir.join("manifest.age")).expect("read");
    let (body, _) = set.decrypt_bytes(&blob).expect("decrypt");
    let want = fs::read(fixture("seal-plaintext/split-manifest.json")).expect("read");
    assert!(*body.expose() == want, "the manifest body differs");
    let digests: String = (0..5)
        .map(|i| {
            let shard = fs::read(options.out_dir.join(format!("shard-{i:02}"))).expect("read");
            format!("{}\n", sha256_hex(&shard))
        })
        .collect();
    let want = fs::read_to_string(fixture("seal-plaintext/split-digests.hex")).expect("read");
    assert_eq!(digests, want);
}

/// The txn seams that record each removal of the abort, and remove.
fn recording_remove(removed: &Rc<RefCell<Vec<PathBuf>>>) -> crate::deps::TxnOptions {
    let removed = Rc::clone(removed);
    Box::new(move || envelope_filetxn::Options {
        remove: Some(Box::new({
            let removed = Rc::clone(&removed);
            move |path| {
                removed.borrow_mut().push(path.to_path_buf());
                fs::remove_file(path)
                    .map_err(|e| envelope_filetxn::OsError::new("remove", path, e).into())
            }
        })),
        ..envelope_filetxn::Options::default()
    })
}

// The check after the encrypt comes before the length check: a cancel in
// the encrypt gives the cancel, not the text of a ciphertext shorter than k.
#[test]
fn test_split_checks_the_token_immediately_after_the_encrypt() {
    let scratch = Scratch::new();
    let options = scratch.options("out");
    let deps = Deps {
        inject_ciphertext: Some(Box::new({
            let flag = Arc::clone(&scratch.flag);
            move || {
                flag.store(true, Ordering::SeqCst);
                vec![7, 7]
            }
        })),
        ..Deps::default()
    };
    let (result, status) = scratch.split(&options, deps);
    let error = result.expect_err("canceled");
    assert!(matches!(error, Error::Canceled), "{error:?}");
    assert!(status.is_empty());
    assert!(names(&options.out_dir).is_empty());
}

// The rename checks the token after manifest.age.tmp is synced: a cancel
// there gives the cancel, and the abort removes manifest.age.tmp and each
// shard, in the reverse order of creation. No manifest.age appears.
#[test]
fn test_split_checks_the_token_immediately_before_the_rename() {
    let scratch = Scratch::new();
    let options = scratch.options("out");
    let removed = Rc::new(RefCell::new(Vec::new()));
    let deps = Deps {
        after_manifest_tmp: Some(Box::new({
            let (flag, tmp) = (
                Arc::clone(&scratch.flag),
                options.out_dir.join("manifest.age.tmp"),
            );
            move || {
                assert!(tmp.is_file(), "manifest.age.tmp is not written");
                flag.store(true, Ordering::SeqCst);
            }
        })),
        txn: Some(recording_remove(&removed)),
        ..Deps::default()
    };
    let (result, status) = scratch.split(&options, deps);
    let error = result.expect_err("canceled");
    assert!(matches!(error, Error::Canceled), "{error:?}");
    assert!(status.is_empty());
    let mut want = vec![options.out_dir.join("manifest.age.tmp")];
    want.extend(
        (0..5)
            .rev()
            .map(|i| options.out_dir.join(format!("shard-{i:02}"))),
    );
    assert_eq!(*removed.borrow(), want);
    assert!(names(&options.out_dir).is_empty());
}

// I-12: one parity row buffer serves each parity shard, for each geometry.
#[test]
fn test_split_allocates_one_parity_row() {
    for (k, n) in [(1, 2), (3, 5), (10, 14), (1, 256)] {
        let scratch = Scratch::new();
        scratch.input(&crate::tests::kit::opaque(5000));
        let mut options = scratch.options("out");
        (options.k, options.n) = (k, n);
        let session = scratch.session(Deps::default());
        session
            .split(&options, &mut Vec::new())
            .unwrap_or_else(|error| panic!("({k}, {n}): {error}"));
        assert_eq!(session.deps().parity_rows.get(), 1, "({k}, {n})");
    }
}

// A capacity that the system cannot reserve does not stop the split: the
// buffer grows as the ciphertext comes, with no panic, and the set restores
// the input.
#[test]
fn test_split_grows_the_buffer_if_the_reserve_fails() {
    let scratch = Scratch::new();
    let input = crate::tests::kit::opaque(200_000);
    scratch.input(&input);
    let options = scratch.options("out");
    let seen = Rc::new(Cell::new(0));
    let deps = Deps {
        reserve_capacity: Some(usize::MAX),
        at_ciphertext: Some(Box::new({
            let seen = Rc::clone(&seen);
            move |buffer: &Vec<u8>| seen.set(buffer.len())
        })),
        ..Deps::default()
    };
    let session = scratch.session(deps);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        session.split(&options, &mut Vec::new())
    }));
    let report = result
        .expect("the split panicked: the failed reserve is not handled")
        .expect("split");
    assert_eq!(seen.get() as u64, 3 * report.stripe_len);
    let restore = RestoreOptions {
        identity_paths: vec![scratch.dir.join("identity.txt")],
        in_dirs: vec![options.out_dir.clone()],
        out_path: scratch.dir.join("restored.bin"),
    };
    scratch
        .session(Deps::default())
        .restore(&restore, &mut Vec::new())
        .expect("restore");
    assert!(fs::read(&restore.out_path).expect("read") == input);
}

// Go ReadIdentityFile: a split reads the identity file one time, for a
// success and for a refusal of the file.
#[test]
fn test_split_reads_the_identity_file_one_time() {
    let scratch = Scratch::new();
    let line = fs::read_to_string(scratch.dir.join("identity.txt")).expect("read");
    fs::write(scratch.dir.join("two.txt"), format!("{line}{line}")).expect("write");
    for (identity, out, ok) in [("identity.txt", "out", true), ("two.txt", "two", false)] {
        let mut options = scratch.options(out);
        options.identity_path = scratch.dir.join(identity);
        let session = scratch.session(Deps::default());
        let result = session.split(&options, &mut Vec::new());
        assert_eq!(result.is_ok(), ok, "{identity}: {result:?}");
        assert_eq!(session.deps().identity_reads.get(), 1, "{identity}");
    }
}

/// A MAC key source that gives the key of the seal. The test of the sealer
/// opens a manifest with each identity of the set, so the MAC key cannot
/// come from the identity that opens the manifest.
struct SealKey([u8; 32]);

impl envelope_manifest::MacKeySource for SealKey {
    fn key_id_for(&self, _: u32, _: u32) -> Result<Vec<u8>, envelope_manifest::Error> {
        Ok(Vec::new())
    }

    fn key_for(
        &self,
        _: u32,
        _: u32,
    ) -> Result<envelope_manifest::MacKey, envelope_manifest::Error> {
        Ok(envelope_manifest::MacKey::new(&self.0))
    }
}

// The sealer of the split is the adapter of envelope-key to the Sealer of
// envelope-manifest (D5, D8). A manifest that a set of two recipients seals
// opens with each identity, and not with a third identity.
#[test]
fn test_manifest_that_a_set_of_two_seals_opens_with_each_identity() {
    let dir = TempDir::new();
    let paths: Vec<PathBuf> = ["a.txt", "b.txt", "c.txt"]
        .iter()
        .map(|name| dir.join(name))
        .collect();
    let mut recipients = Vec::new();
    for path in &paths {
        Session::new(Cancel::default())
            .keygen(path)
            .expect("keygen");
        let identities = Set::load(std::slice::from_ref(path), Arc::default()).expect("load");
        recipients.push(
            identities.identities()[0]
                .recipient_string()
                .expect("recipient"),
        );
    }
    let none: Arc<dyn crate::plugin::Transport> = Arc::new(crate::plugin::NoTransport);
    let set = envelope_key::parse_recipients(&recipients[..2], &none).expect("two recipients");
    assert_eq!(set.len(), 2);
    let fields = Fields {
        version: VERSION,
        mac_source: MAC_SOURCE_SCALAR,
        mac_key_id: Vec::new(),
        k: 1,
        n: 2,
        ciphertext_len: 3,
        stripe_len: 3,
        digests: vec![vec![1; 32], vec![2; 32]],
    };
    let mac_key = [7u8; 32];
    let blob = envelope_manifest::seal(
        &fields,
        &envelope_manifest::MacKey::new(&mac_key),
        &SetSealer(&set),
    )
    .expect("seal");
    for path in &paths[..2] {
        let identities = Set::load(std::slice::from_ref(path), Arc::default()).expect("load");
        let keys = identities.manifest_keys();
        let opened = envelope_manifest::open(&blob, &SealKey(mac_key), &Bridge(&keys))
            .map(|manifest| format!("{:?}", manifest.fields()));
        assert_eq!(
            opened.ok(),
            Some(format!("{fields:?}")),
            "{}",
            path.display()
        );
    }
    let third = Set::load(&paths[2..], Arc::default()).expect("load");
    let keys = third.manifest_keys();
    let error = envelope_manifest::open(&blob, &SealKey(mac_key), &Bridge(&keys))
        .expect_err("a third identity");
    assert!(crate::keys::is_wrong_identity(&error), "{error}");
}

/// The options of a split with the recipient strings `recipients`.
fn with_recipients(options: SplitOptions, recipients: &[&str]) -> SplitOptions {
    SplitOptions {
        recipients: recipients.iter().map(OsString::from).collect(),
        ..options
    }
}

// TestSplitNonRecipientUsage and TestSplitPassphraseRecipientUsage: a
// -recipient string that is not a recipient gives ErrBadRecipient with the
// Go text, before -out is touched. The binary makes the usage error from it.
#[test]
fn test_split_bad_recipient_is_err_bad_recipient_before_out() {
    let scratch = Scratch::new();
    let valid = scratch.recipient();
    for (recipients, want) in [
        (
            vec!["not-a-recipient"],
            r#"not an age recipient: "not-a-recipient""#.to_owned(),
        ),
        (
            vec!["correct horse battery staple"],
            r#"not an age recipient: "correct horse battery staple""#.to_owned(),
        ),
        (
            vec![valid.as_str(), "bogus"],
            r#"not an age recipient: "bogus""#.to_owned(),
        ),
        (
            vec!["age1envfixture1qy94xp7l", "bogus"],
            r#"not an age recipient: "bogus""#.to_owned(),
        ),
    ] {
        let options = with_recipients(scratch.options("out"), &recipients);
        let (result, status) = scratch.split(&options, Deps::default());
        let error = result.expect_err("a bad recipient");
        assert!(error.is_bad_recipient(), "{recipients:?}: {error:?}");
        assert_eq!(error.to_string(), want, "{recipients:?}");
        assert!(status.is_empty(), "{recipients:?}: {status}");
        assert!(!options.out_dir.exists(), "{recipients:?}: -out was made");
    }
}

/// The text of the label error of age v1.3.1 for a mixed recipient set.
const MIXED: &str = "incompatible recipients: can't mix post-quantum and classic recipients, \
                     or the file would be vulnerable to quantum computers";

/// The recipient string of `fixtures/v2-hybrid`.
fn hybrid_recipient() -> String {
    fs::read_to_string(fixture("v2-hybrid/pq.recipient.txt"))
        .expect("read the hybrid recipient")
        .trim_end()
        .to_owned()
}

// A -recipient set of a hybrid and an X25519 recipient, in each order, gives
// the Go text of the label error with each identity: a file identity, a
// bare hybrid identity, and the Go-written hybrid bundle. Go refuses the set
// at the encrypt, after -out is made. The port refuses it before -out is
// touched. It is not a usage error, as in Go.
#[test]
fn test_split_mixed_recipient_set_is_refused_before_out() {
    let scratch = Scratch::new();
    let x25519 = scratch.recipient();
    let hybrid = hybrid_recipient();
    for identity in [
        scratch.dir.join("identity.txt"),
        fixture("v2-hybrid/pq.identity.txt"),
        fixture("v2-hybrid/bundle.txt"),
    ] {
        for strs in [[&x25519, &hybrid], [&hybrid, &x25519]] {
            let mut options = with_recipients(scratch.options("out"), &strs.map(String::as_str));
            options.identity_path.clone_from(&identity);
            let encrypted = Rc::new(Cell::new(false));
            let seen = Rc::clone(&encrypted);
            let deps = Deps {
                at_ciphertext: Some(Box::new(move |_| seen.set(true))),
                ..Deps::default()
            };
            let (result, status) = scratch.split(&options, deps);
            let error = result.expect_err("a mixed set");
            let name = identity.display();
            assert!(
                matches!(
                    error,
                    Error::Key(envelope_key::Error::IncompatibleRecipients)
                ),
                "{name}: {error:?}"
            );
            assert_eq!(error.to_string(), MIXED, "{name}");
            assert!(!error.is_bad_recipient(), "{name}");
            assert!(!encrypted.get(), "{name}: the payload was encrypted");
            assert!(status.is_empty(), "{name}: {status}");
            assert!(!options.out_dir.exists(), "{name}: -out was made");
        }
    }
}

/// The three identities of the tests of a mixed set: a file identity, a
/// bare hybrid identity and the Go-written hybrid bundle.
fn mixed_identities(scratch: &Scratch) -> [PathBuf; 3] {
    [
        scratch.dir.join("identity.txt"),
        fixture("v2-hybrid/pq.identity.txt"),
        fixture("v2-hybrid/bundle.txt"),
    ]
}

// Go refuses a mixed set at the encrypt, after the check of -out, the
// mkdir of -out and the open of -in. The port gives the error of each of
// these steps first, with the Go text, and makes no file: a -out with an
// entry, a -out that is a file or under a file, and a missing -in. The
// mkdir error comes before the open error, as in Go. The Go binary gives
// each text.
#[test]
fn test_split_refused_set_gives_the_errors_of_go_before_the_encrypt() {
    let scratch = Scratch::new();
    let strs = [scratch.recipient(), hybrid_recipient()];
    let full = scratch.dir.join("full");
    fs::create_dir(&full).expect("mkdir");
    fs::write(full.join("entry"), b"x").expect("write");
    let file = scratch.dir.join("file.out");
    fs::write(&file, b"x").expect("write");
    let missing = scratch.dir.join("missing.bin");
    let rows: [(&str, PathBuf, Option<&Path>, String); 5] = [
        (
            "full",
            full.clone(),
            None,
            format!("output directory is not empty: {}", full.display()),
        ),
        (
            "file",
            file.clone(),
            None,
            format!("mkdir {}: not a directory", file.display()),
        ),
        (
            "under a file",
            file.join("sub"),
            None,
            format!("stat {}: not a directory", file.join("sub").display()),
        ),
        (
            "missing -in",
            scratch.dir.join("new"),
            Some(&missing),
            format!("open {}: no such file or directory", missing.display()),
        ),
        (
            "file and missing -in",
            file.clone(),
            Some(&missing),
            format!("mkdir {}: not a directory", file.display()),
        ),
    ];
    for identity in mixed_identities(&scratch) {
        for (name, out, input, want) in &rows {
            let mut options =
                with_recipients(scratch.options("out"), &strs.each_ref().map(String::as_str));
            options.identity_path.clone_from(&identity);
            options.out_dir.clone_from(out);
            if let Some(input) = input {
                options.in_path = input.to_path_buf();
            }
            let (result, _) = scratch.split(&options, Deps::default());
            let error = result.expect_err("refused");
            assert_eq!(&error.to_string(), want, "{name}: {}", identity.display());
            assert!(!scratch.dir.join("new").exists(), "{name}: -out was made");
            assert_eq!(names(&full), ["entry"], "{name}");
        }
    }
}

// A file with a hybrid line that Go does not load gives the error of the Go
// load, also with a mixed set: the mixed text needs a file that Go loads.
#[test]
fn test_split_mixed_set_with_an_identity_that_go_does_not_load() {
    let scratch = Scratch::new();
    let hybrid = fs::read_to_string(fixture("v2-hybrid/pq.identity.txt")).expect("read");
    let garbage = scratch.dir.join("garbage.txt");
    fs::write(&garbage, format!("{hybrid}garbage\n")).expect("write");
    let strs = [scratch.recipient(), hybrid_recipient()];
    for (name, identity) in [
        (
            "corrupt",
            fixture("malformed/identity-hybrid-corrupt/pq.identity.txt"),
        ),
        ("garbage", garbage),
    ] {
        let mut options =
            with_recipients(scratch.options("out"), &strs.each_ref().map(String::as_str));
        options.identity_path = identity;
        let (result, _) = scratch.split(&options, Deps::default());
        assert_eq!(
            result.expect_err("invalid").to_string(),
            "identity file is invalid",
            "{name}"
        );
        assert!(!options.out_dir.exists(), "{name}: -out was made");
    }
}

// The Go-written hybrid bundle loads in Go, so Go writes the disjoint
// warning before it refuses a mixed set, and refuses a bad string with the
// usage error. With a set of hybrid recipients, Go writes the warning and
// splits, and so does the port.
#[test]
fn test_split_hybrid_bundle_with_recipients() {
    let scratch = Scratch::new();
    let other = public_key_comment(&fixture("age/keys/pq.identity.txt"));
    let mut options = with_recipients(scratch.options("out"), &[&scratch.recipient(), &other]);
    options.identity_path = fixture("v2-hybrid/bundle.txt");
    let (result, status) = scratch.split(&options, Deps::default());
    assert_eq!(result.expect_err("mixed").to_string(), MIXED);
    assert_eq!(status.as_bytes(), DISJOINT_WARNING);
    assert!(!options.out_dir.exists(), "-out was made");

    options.recipients = vec![OsString::from("bogus"), OsString::from(&other)];
    let (result, status) = scratch.split(&options, Deps::default());
    assert!(result.expect_err("bogus").is_bad_recipient());
    assert!(status.is_empty(), "{status}");

    options.recipients = vec![OsString::from(&other)];
    let (result, status) = scratch.split(&options, Deps::default());
    assert!(result.is_ok(), "{result:?}");
    assert!(
        status.starts_with(std::str::from_utf8(DISJOINT_WARNING).expect("UTF-8")),
        "{status}"
    );
    assert_eq!(
        names(&options.out_dir).len(),
        6,
        "five shards and the manifest"
    );
}

/// The recipient string in the `# public key:` comment of a hybrid identity
/// file that age-keygen wrote.
fn public_key_comment(path: &Path) -> String {
    fs::read_to_string(path)
        .expect("read the hybrid identity")
        .lines()
        .find_map(|line| line.strip_prefix("# public key: "))
        .expect("the public key comment")
        .to_owned()
}

// A refused string wins over the mixed set, as the parse of Go comes before
// the encrypt: the usage error of ErrBadRecipient.
#[test]
fn test_split_bad_recipient_wins_over_the_mixed_set() {
    let scratch = Scratch::new();
    let x25519 = scratch.recipient();
    let hybrid = hybrid_recipient();
    let options = with_recipients(scratch.options("out"), &[&x25519, &hybrid, "bogus"]);
    let (result, _) = scratch.split(&options, Deps::default());
    let error = result.expect_err("a bad string");
    assert!(error.is_bad_recipient(), "{error:?}");
    assert!(!options.out_dir.exists(), "-out was made");
}

// A bundle records a disjoint set: Go writes the warning, then refuses the
// mixed set at the encrypt. The port writes the same status.
#[test]
fn test_split_mixed_set_with_a_bundle_writes_the_disjoint_warning() {
    let scratch = Scratch::new();
    let x25519 = scratch.recipient();
    let bundle = scratch.dir.join("bundle.txt");
    crate::tests::kit::bind_create(&[scratch.dir.join("identity.txt")], &[&x25519], &bundle);
    let (_, other) = crate::tests::kit::native(&scratch.dir, "other.txt");
    let mut options = with_recipients(scratch.options("out"), &[&other, &hybrid_recipient()]);
    options.identity_path = bundle;
    let (result, status) = scratch.split(&options, Deps::default());
    assert_eq!(result.expect_err("a mixed set").to_string(), MIXED);
    assert_eq!(status.as_bytes(), DISJOINT_WARNING);
    assert!(!options.out_dir.exists(), "-out was made");
}

// A bare file identity with a -recipient set is the v2 path, as in Go: the
// payload is encrypted, -out is made, and the pin is needed. The file has
// no pin, so the split gives the Go ErrNoPin text, and -out stays empty
// with mode 0700. The identity is an X25519 identity, a bare hybrid
// identity, or a file of an X25519 line and a hybrid line, and the set is
// an X25519 or a hybrid recipient. A bad string gives the usage error.
#[test]
fn test_split_bare_file_identity_with_recipients_needs_a_pin() {
    let scratch = Scratch::new();
    let x25519 = scratch.recipient();
    let hybrid = hybrid_recipient();
    let line = fs::read_to_string(scratch.dir.join("identity.txt")).expect("read");
    let hybrid_line = fs::read_to_string(fixture("v2-hybrid/pq.identity.txt")).expect("read");
    let both = scratch.dir.join("both.txt");
    fs::write(&both, format!("{line}{hybrid_line}")).expect("write");
    let identities = [
        scratch.dir.join("identity.txt"),
        fixture("v2-hybrid/pq.identity.txt"),
        both,
    ];
    let mut n = 0;
    for identity in &identities {
        for recipient in [&x25519, &hybrid] {
            n += 1;
            let mut options = with_recipients(scratch.options(&format!("out-{n}")), &[recipient]);
            options.identity_path.clone_from(identity);
            let encrypted = Rc::new(Cell::new(false));
            let seen = Rc::clone(&encrypted);
            let deps = Deps {
                at_ciphertext: Some(Box::new(move |_| seen.set(true))),
                ..Deps::default()
            };
            let (result, status) = scratch.split(&options, deps);
            let error = result.expect_err("no pin");
            assert!(
                matches!(error, Error::Key(envelope_key::Error::NoPin)),
                "{n}: {error:?}"
            );
            assert!(
                encrypted.get(),
                "{n}: the pin was needed before the encrypt"
            );
            assert!(status.is_empty(), "{n}: {status}");
            assert!(names(&options.out_dir).is_empty(), "{n}: a file was made");
            assert_eq!(mode(&options.out_dir), 0o700, "{n}");
        }
    }

    let mut options = with_recipients(scratch.options("bogus"), &["bogus"]);
    options.identity_path = fixture("v2-hybrid/pq.identity.txt");
    let (result, _) = scratch.split(&options, Deps::default());
    assert!(result.expect_err("bogus").is_bad_recipient());
    assert!(!options.out_dir.exists(), "-out was made");
}

/// Restores `out` with `identities` and gives the plaintext.
fn restored(scratch: &Scratch, identities: &[PathBuf], out: &Path) -> Vec<u8> {
    let restore = RestoreOptions {
        identity_paths: identities.to_vec(),
        in_dirs: vec![out.to_path_buf()],
        out_path: out.with_extension("bin"),
    };
    scratch
        .session(Deps::default())
        .restore(&restore, &mut Vec::new())
        .expect("restore");
    fs::read(&restore.out_path).expect("read")
}

// The Go-written hybrid bundle splits as in Go. With no -recipient, the set
// is encrypted to the recorded hybrid recipient, and the bundle restores it.
// With an X25519 -recipient, the warning of a disjoint set comes first, and
// the X25519 identity restores the set with the pin of the bundle.
#[test]
fn test_split_with_the_go_hybrid_bundle() {
    let scratch = Scratch::new();
    scratch.input(&[7; 5000]);
    let bundle = fixture("v2-hybrid/bundle.txt");
    let mut options = scratch.options("recorded");
    options.identity_path.clone_from(&bundle);
    let (result, status) = scratch.split(&options, Deps::default());
    result.expect("split to the recorded set");
    assert!(status.starts_with("encrypted "), "{status}");
    assert!(open_fields(&bundle, &options.out_dir).contains("version: 2"));
    assert_eq!(
        restored(&scratch, std::slice::from_ref(&bundle), &options.out_dir),
        [7; 5000]
    );

    let mut options = with_recipients(scratch.options("x25519"), &[&scratch.recipient()]);
    options.identity_path.clone_from(&bundle);
    let (result, status) = scratch.split(&options, Deps::default());
    result.expect("split to the -recipient set");
    assert!(status.starts_with(std::str::from_utf8(DISJOINT_WARNING).expect("UTF-8")));
    let identities = [scratch.dir.join("identity.txt"), bundle];
    assert_eq!(restored(&scratch, &identities, &options.out_dir), [7; 5000]);
}

// TestSplitFRYK05 with a file identity: a valid -recipient set is the v2
// path (I-9). The payload is encrypted, and the pin is needed at step 7. A
// file identity has no pin, so the split gives the Go ErrNoPin text, and
// -out stays empty with mode 0700, as in Go.
#[test]
fn test_split_file_identity_with_recipients_gives_err_no_pin() {
    let scratch = Scratch::new();
    let valid = scratch.recipient();
    let options = with_recipients(scratch.options("out"), &[&valid, &format!(" {valid}\n")]);
    let encrypted = Rc::new(Cell::new(false));
    let seen = Rc::clone(&encrypted);
    let deps = Deps {
        at_ciphertext: Some(Box::new(move |_| seen.set(true))),
        ..Deps::default()
    };
    let (result, status) = scratch.split(&options, deps);
    let error = result.expect_err("no pin");
    assert!(
        matches!(error, Error::Key(envelope_key::Error::NoPin)),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        "no identity bundle in this run; create one with envelope bind"
    );
    assert!(!error.is_bad_recipient());
    assert!(encrypted.get(), "the pin was needed before the encrypt");
    assert!(status.is_empty(), "{status}");
    assert!(names(&options.out_dir).is_empty(), "a file was made");
    assert_eq!(mode(&options.out_dir), 0o700);
}

// The identity file is read and parsed before the recipient strings, as in
// Go: an absent identity, an empty file, an invalid line and a bundle with
// no pin give their own texts.
#[test]
fn test_split_reads_the_identity_before_the_recipients() {
    let scratch = Scratch::new();
    let mut options = with_recipients(scratch.options("out"), &["bogus"]);
    options.identity_path = scratch.dir.join("missing.txt");
    let (result, _) = scratch.split(&options, Deps::default());
    assert_eq!(
        result.expect_err("missing").to_string(),
        format!(
            "open {}: no such file or directory",
            options.identity_path.display()
        )
    );
    for (content, want) in [
        ("", "identity file must contain exactly one identity"),
        ("garbage\n", "identity file is invalid"),
    ] {
        let path = scratch.dir.join("bad.txt");
        fs::write(&path, content).expect("write");
        options.identity_path = path;
        let (result, _) = scratch.split(&options, Deps::default());
        let error = result.expect_err("a bad identity file");
        assert!(!error.is_bad_recipient(), "{content:?}: {error:?}");
        assert_eq!(error.to_string(), want, "{content:?}");
    }
    let line = fs::read_to_string(scratch.dir.join("identity.txt")).expect("read");
    let bundle = scratch.dir.join("bundle.txt");
    fs::write(&bundle, format!("# envelope-bundle: v1\n{line}")).expect("write");
    options.identity_path = bundle;
    let (result, _) = scratch.split(&options, Deps::default());
    assert_eq!(
        result.expect_err("a bundle").to_string(),
        "identity bundle has an unknown or malformed field"
    );
    assert!(!options.out_dir.exists(), "-out was made");
}

mod plugin;
mod v2;
