//! The ported cases of `internal/filetxn/filetxn_test.go`.

use std::cell::{Cell, RefCell};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::rc::Rc;
use std::sync::atomic::AtomicUsize;

use super::*;

/// A new empty directory under the temporary directory. Drop removes it.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> TempDir {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "envelope-filetxn-{}-{}",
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

fn os(op: &'static str, path: &Path, errno: i32) -> Error {
    Error::Os(OsError::new(
        op,
        path,
        std::io::Error::from_raw_os_error(errno),
    ))
}

/// An injected error that is not an OS error: an `Os` error with a custom
/// source has no errno.
fn injected(text: &str) -> Error {
    Error::Os(OsError::new(
        "injected",
        "",
        std::io::Error::other(text.to_owned()),
    ))
}

fn is_injected(error: &Error, text: &str) -> bool {
    matches!(error, Error::Os(e) if e.op() == "injected" && e.to_string() == format!("injected : {text}"))
}

fn write_owned(txn: &mut Txn, path: &Path, body: &str) {
    let mut file = txn.create(path, 0o600).expect("create");
    file.write_all(body.as_bytes()).expect("write");
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).expect("read")
}

fn not_set() -> AtomicBool {
    AtomicBool::new(false)
}

/// A seam that records each call in `log`.
fn log() -> Rc<RefCell<Vec<String>>> {
    Rc::default()
}

#[test]
fn test_create_existing_owns_nothing() {
    let dir = TempDir::new();
    let path = dir.join("exists");
    fs::write(&path, "keep").expect("write");
    let mut txn = begin(
        &dir.0,
        Options {
            remove: Some(Box::new(|_| panic!("Abort removed a path"))),
            ..Options::default()
        },
    );
    let err = txn.create(&path, 0o600).expect_err("O_EXCL refuses");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists, "{err}");
    assert_eq!(err.op(), "open");
    assert!(!txn.owns(&path), "EEXIST owns the path");
    txn.abort().expect("abort");
    assert_eq!(read(&path), "keep");
}

#[test]
fn test_create_uses_the_mode() {
    let dir = TempDir::new();
    let path = dir.join("new");
    let mut txn = begin(&dir.0, Options::default());
    drop(txn.create(&path, 0o600).expect("create"));
    let mode = fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
    assert_eq!(mode & !0o600, 0, "mode {mode:o} has more than 0600");
    assert!(txn.owns(&path));
}

#[test]
fn test_commit_cancel_renames_nothing() {
    let dir = TempDir::new();
    let (from, to) = (dir.join("from"), dir.join("to"));
    let calls = log();
    let (c1, c2, c3) = (calls.clone(), calls.clone(), calls.clone());
    let mut txn = begin(
        &dir.0,
        Options {
            rename: Some(Box::new(move |_, _| {
                c1.borrow_mut().push("rename".into());
                Err(injected("renamed"))
            })),
            remove: Some(Box::new(move |_| {
                c2.borrow_mut().push("remove".into());
                Err(injected("removed"))
            })),
            sync_dir: Some(Box::new(move |_| {
                c3.borrow_mut().push("sync".into());
                Err(injected("synced"))
            })),
        },
    );
    write_owned(&mut txn, &from, "x");
    assert!(txn.owns(&from), "Create did not own the path");
    let err = txn
        .commit(&AtomicBool::new(true), &from, &to)
        .expect_err("canceled");
    assert!(matches!(err, Error::Canceled), "{err:?}");
    assert_eq!(err.to_string(), "context canceled");
    assert!(calls.borrow().is_empty(), "{:?}", calls.borrow());
    assert!(!to.exists(), "destination created");
    assert_eq!(read(&from), "x");
}

#[test]
fn test_commit_sync_dir_failure_stays_committed() {
    let dir = TempDir::new();
    let (from, to) = (dir.join("from"), dir.join("to"));
    let removed = log();
    let seen = log();
    let (r, s) = (removed.clone(), seen.clone());
    let want_dir = dir.0.clone();
    let mut txn = begin(
        &dir.0,
        Options {
            sync_dir: Some(Box::new(move |got| {
                assert_eq!(got, want_dir, "SyncDir dir");
                s.borrow_mut().push("sync".into());
                Err(injected("dir sync"))
            })),
            remove: Some(Box::new(move |name| {
                r.borrow_mut().push(name.display().to_string());
                fs::remove_file(name).map_err(|e| Error::Os(OsError::new("remove", name, e)))
            })),
            ..Options::default()
        },
    );
    write_owned(&mut txn, &from, "body");
    let err = txn.commit(&not_set(), &from, &to).expect_err("dir sync");
    assert!(is_injected(&err, "dir sync"), "{err:?}");
    assert_eq!(seen.borrow().len(), 1);
    txn.abort().expect("abort");
    assert!(removed.borrow().is_empty(), "{:?}", removed.borrow());
    assert_eq!(read(&to), "body");
    assert!(!from.exists(), "source still present");
}

#[test]
fn test_commit_foreign_from() {
    let dir = TempDir::new();
    let (foreign, dest, owned) = (dir.join("foreign"), dir.join("dest"), dir.join("owned"));
    fs::write(&foreign, "keep").expect("write");
    let renamed = log();
    let r = renamed.clone();
    let mut txn = begin(
        &dir.0,
        Options {
            rename: Some(Box::new(move |_, _| {
                r.borrow_mut().push("rename".into());
                Ok(())
            })),
            ..Options::default()
        },
    );
    write_owned(&mut txn, &owned, "owned");
    let err = txn
        .commit(&not_set(), &foreign, &dest)
        .expect_err("foreign");
    assert!(matches!(err, Error::NotOwned), "{err:?}");
    assert_eq!(
        err.to_string(),
        "commit source was not created by this transaction"
    );
    assert!(renamed.borrow().is_empty(), "Commit renamed a foreign path");
    assert!(!dest.exists(), "destination created");
    assert_eq!(read(&foreign), "keep");
    assert!(owned.exists());
}

#[test]
fn test_commit_rename_failure_does_not_abort() {
    let dir = TempDir::new();
    let (from, to) = (dir.join("from"), dir.join("to"));
    let removed = log();
    let r = removed.clone();
    let mut txn = begin(
        &dir.0,
        Options {
            rename: Some(Box::new(|_, _| Err(injected("rename")))),
            remove: Some(Box::new(move |_| {
                r.borrow_mut().push("remove".into());
                Ok(())
            })),
            ..Options::default()
        },
    );
    write_owned(&mut txn, &from, "body");
    let err = txn.commit(&not_set(), &from, &to).expect_err("rename");
    assert!(is_injected(&err, "rename"), "{err:?}");
    assert!(
        removed.borrow().is_empty(),
        "Commit aborted after a rename failure"
    );
    assert_eq!(read(&from), "body");
    assert!(!to.exists(), "destination created");
    // The rename failed, so the transaction did not commit.
    txn.abort().expect("abort");
    assert_eq!(removed.borrow().len(), 1, "abort after a rename failure");
}

#[test]
fn test_commit_production_rename_error_is_the_go_link_error() {
    let dir = TempDir::new();
    let from = dir.join("from");
    let to = dir.join("missing").join("to");
    let mut txn = begin(&dir.0, Options::default());
    write_owned(&mut txn, &from, "body");
    let err = txn
        .commit(&not_set(), &from, &to)
        .expect_err("no directory");
    assert_eq!(
        err.to_string(),
        format!(
            "rename {} {}: no such file or directory",
            from.display(),
            to.display()
        )
    );
    assert_eq!(read(&from), "body");
}

#[test]
fn test_abort_removes_owned_in_reverse_order() {
    let dir = TempDir::new();
    let foreign = dir.join("foreign");
    fs::write(&foreign, "keep").expect("write");
    let paths = [dir.join("a"), dir.join("b"), dir.join("c")];
    let got = log();
    let g = got.clone();
    let mut txn = begin(
        &dir.0,
        Options {
            remove: Some(Box::new(move |name| {
                g.borrow_mut().push(name.display().to_string());
                fs::remove_file(name).map_err(|e| Error::Os(OsError::new("remove", name, e)))
            })),
            ..Options::default()
        },
    );
    for path in &paths {
        write_owned(&mut txn, path, "x");
    }
    let err = txn.create(&foreign, 0o600).expect_err("exists");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    txn.abort().expect("abort");
    let want: Vec<String> = paths
        .iter()
        .rev()
        .map(|p| p.display().to_string())
        .collect();
    assert_eq!(*got.borrow(), want);
    for path in &paths {
        assert!(!path.exists(), "{} still present", path.display());
    }
    assert_eq!(read(&foreign), "keep");
}

#[test]
fn test_abort_production_removes_owned_paths() {
    let dir = TempDir::new();
    let (a, b) = (dir.join("a"), dir.join("b"));
    let mut txn = begin(&dir.0, Options::default());
    write_owned(&mut txn, &a, "x");
    write_owned(&mut txn, &b, "x");
    fs::remove_file(&a).expect("remove a first");
    txn.abort().expect("a missing path is not a failure");
    assert!(!b.exists());
}

#[test]
fn test_abort_joins_removal_errors() {
    let dir = TempDir::new();
    let (first, second, third) = (dir.join("first"), dir.join("second"), dir.join("third"));
    let (f, s, t) = (first.clone(), second.clone(), third.clone());
    let mut txn = begin(
        &dir.0,
        Options {
            remove: Some(Box::new(move |name| {
                if name == f {
                    Err(injected("denied-first"))
                } else if name == s {
                    Err(injected("denied-second"))
                } else if name == t {
                    Err(os("remove", name, ENOENT))
                } else {
                    panic!("removed unowned {}", name.display())
                }
            })),
            ..Options::default()
        },
    );
    for path in [&first, &second, &third] {
        write_owned(&mut txn, path, "x");
    }
    let err = txn.abort().expect_err("two failures");
    let want = format!(
        "could not remove {}: injected : denied-second\ncould not remove {}: injected : denied-first",
        second.display(),
        first.display()
    );
    assert_eq!(err.to_string(), want);
    let Error::Remove(failures) = &err else {
        panic!("not a removal error: {err:?}");
    };
    assert_eq!(failures.len(), 2, "ErrNotExist was joined");
    assert_eq!(failures[0].path, second);
    assert!(is_injected(&failures[0].error, "denied-second"));
    assert_eq!(failures[1].path, first);
    assert!(is_injected(&failures[1].error, "denied-first"));
}

#[test]
fn test_abort_production_removal_error_text() {
    let dir = TempDir::new();
    let sub = dir.join("sub");
    fs::create_dir(&sub).expect("mkdir");
    let path = sub.join("file");
    let mut txn = begin(&sub, Options::default());
    write_owned(&mut txn, &path, "x");
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o500)).expect("chmod");
    let result = txn.abort();
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).expect("chmod");
    let err = result.expect_err("a read-only directory refuses the removal");
    let path = path.display();
    assert_eq!(
        err.to_string(),
        format!("could not remove {path}: remove {path}: permission denied")
    );
}

#[test]
fn test_sync_dir_tolerates_unsupported() {
    let dir = TempDir::new();
    for errno in [EINVAL, ENOTSUP] {
        let txn = begin(
            &dir.0,
            Options {
                sync_dir: Some(Box::new(move |d| Err(os("sync", d, errno)))),
                ..Options::default()
            },
        );
        txn.sync_dir()
            .unwrap_or_else(|e| panic!("SyncDir({errno}) = {e}"));
    }
    let txn = begin(
        &dir.0,
        Options {
            sync_dir: Some(Box::new(|d| Err(os("sync", d, 5)))),
            ..Options::default()
        },
    );
    let err = txn.sync_dir().expect_err("EIO");
    assert_eq!(err.raw_os_error(), Some(5), "{err:?}");
    begin(&dir.0, Options::default())
        .sync_dir()
        .expect("production sync");
}

#[test]
fn test_sync_dir_open_error_is_not_tolerated() {
    let dir = TempDir::new();
    let missing = dir.join("missing");
    let err = begin(&missing, Options::default())
        .sync_dir()
        .expect_err("no directory");
    assert_eq!(
        err.to_string(),
        format!("open {}: no such file or directory", missing.display())
    );
}

#[test]
fn test_abort_after_commit_is_noop() {
    let dir = TempDir::new();
    let (from, to) = (dir.join("from"), dir.join("to"));
    let mut txn = begin(
        &dir.0,
        Options {
            remove: Some(Box::new(|_| Err(injected("removed")))),
            ..Options::default()
        },
    );
    write_owned(&mut txn, &from, "body");
    txn.commit(&not_set(), &from, &to).expect("commit");
    txn.abort().expect("Abort after Commit");
    assert_eq!(read(&to), "body");
}

#[test]
fn test_done_makes_abort_a_noop() {
    let dir = TempDir::new();
    let path = dir.join("direct");
    let mut txn = begin(
        &dir.0,
        Options {
            remove: Some(Box::new(|_| Err(injected("removed")))),
            ..Options::default()
        },
    );
    write_owned(&mut txn, &path, "body");
    txn.done();
    txn.abort().expect("abort");
    assert_eq!(read(&path), "body");
}

#[test]
fn test_options_debug_shows_only_the_seams() {
    let options = Options {
        remove: Some(Box::new(|_| Ok(()))),
        ..Options::default()
    };
    assert_eq!(
        format!("{options:?}"),
        "Options { rename: false, remove: true, sync_dir: false }"
    );
}

fn os_io(errno: i32) -> std::io::Error {
    std::io::Error::from_raw_os_error(errno)
}

// The fallback of Go poll.FD.Fsync on darwin: after ENOTSUP from
// F_FULLFSYNC, a plain fsync. The decision runs on each OS through closures.
#[test]
fn test_sync_with_fallback_calls_fsync_after_enotsup() {
    let plain = Cell::new(0);
    let result = sync_with_fallback(
        || Err(os_io(ENOTSUP)),
        || {
            plain.set(plain.get() + 1);
            Ok(())
        },
    );
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(plain.get(), 1, "one plain fsync after ENOTSUP");

    let result = sync_with_fallback(|| Err(os_io(ENOTSUP)), || Err(os_io(5)));
    assert_eq!(result.expect_err("EIO").raw_os_error(), Some(5));
}

#[test]
fn test_sync_with_fallback_keeps_each_other_result() {
    let plain = Cell::new(0);
    let count = || {
        plain.set(plain.get() + 1);
        Ok(())
    };
    assert!(sync_with_fallback(|| Ok(()), count).is_ok());
    let result = sync_with_fallback(|| Err(os_io(EINVAL)), count);
    assert_eq!(result.expect_err("EINVAL").raw_os_error(), Some(EINVAL));
    let result = sync_with_fallback(|| Err(os_io(5)), count);
    assert_eq!(result.expect_err("EIO").raw_os_error(), Some(5));
    assert_eq!(
        plain.get(),
        0,
        "a plain fsync after an error that is not ENOTSUP"
    );
}

#[test]
fn test_sync_file_syncs_a_file() {
    let dir = TempDir::new();
    let path = dir.join("file");
    let mut file = File::create(&path).expect("create");
    file.write_all(b"x").expect("write");
    sync_file(&file).expect("sync");
}

// Go os.Rename on Unix (src/os/file_unix.go of go1.26.6): a directory as the
// new name gives EEXIST before rename(2), on each target. rename(2) gives
// EISDIR on Linux and EEXIST or ENOTEMPTY on darwin for the same case.
#[test]
fn test_rename_onto_a_directory_gives_eexist() {
    let dir = TempDir::new();
    let from = dir.join("from");
    fs::write(&from, "body").expect("write");
    for (name, keep) in [("empty", false), ("full", true)] {
        let to = dir.join(name);
        fs::create_dir(&to).expect("mkdir");
        if keep {
            fs::write(to.join("keep"), "keep").expect("write");
        }
        let error = rename(&from, &to).expect_err("a directory");
        assert_eq!(
            error.to_string(),
            format!("rename {} {}: file exists", from.display(), to.display()),
            "{name}"
        );
        assert_eq!(error.raw_os_error(), Some(EEXIST), "{name}");
        assert_eq!(read(&from), "body", "{name}");
        assert!(to.is_dir(), "{name}");
    }
    assert_eq!(read(&dir.join("full").join("keep")), "keep");
}

// With a directory as the new name, Go gives the error of the old name
// first, with the errno of its Lstat.
#[test]
fn test_rename_missing_old_onto_a_directory_gives_the_old_error() {
    let dir = TempDir::new();
    let from = dir.join("missing");
    let to = dir.join("to");
    fs::create_dir(&to).expect("mkdir");
    let error = rename(&from, &to).expect_err("no old name");
    assert_eq!(
        error.to_string(),
        format!(
            "rename {} {}: no such file or directory",
            from.display(),
            to.display()
        )
    );
}

// The same directory as the old and the new name gives EEXIST, as in Go.
#[test]
fn test_rename_a_directory_onto_itself_gives_eexist() {
    let dir = TempDir::new();
    let path = dir.join("d");
    fs::create_dir(&path).expect("mkdir");
    let error = rename(&path, &path).expect_err("the same name");
    assert_eq!(error.raw_os_error(), Some(EEXIST));
    assert!(path.is_dir());
}

#[test]
fn test_rename_replaces_a_file_and_a_symbolic_link() {
    let dir = TempDir::new();
    let from = dir.join("from");
    let to = dir.join("to");
    fs::write(&from, "new").expect("write");
    fs::write(&to, "old").expect("write");
    rename(&from, &to).expect("rename onto a file");
    assert_eq!(read(&to), "new");
    assert!(!from.exists());

    // Lstat does not follow the link, so a link to a directory is replaced.
    let target = dir.join("target");
    fs::create_dir(&target).expect("mkdir");
    let link = dir.join("link");
    std::os::unix::fs::symlink(&target, &link).expect("symlink");
    rename(&to, &link).expect("rename onto a link");
    assert_eq!(read(&link), "new");
    assert!(target.is_dir());
}

#[test]
fn test_commit_onto_a_directory_gives_the_go_text() {
    let dir = TempDir::new();
    let from = dir.join("from");
    let to = dir.join("to");
    fs::create_dir(&to).expect("mkdir");
    let mut txn = begin(&dir.0, Options::default());
    write_owned(&mut txn, &from, "body");
    let error = txn.commit(&not_set(), &from, &to).expect_err("a directory");
    assert_eq!(
        error.to_string(),
        format!("rename {} {}: file exists", from.display(), to.display())
    );
    txn.abort().expect("abort");
    assert!(!from.exists(), "the commit failed, so abort removes from");
    assert!(to.is_dir());
}
