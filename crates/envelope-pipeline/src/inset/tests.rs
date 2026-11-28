//! The manifest read and the selection pass of one directory, and the
//! module `multi` with the cases of many directories.

use std::cell::Cell;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::rc::Rc;

use super::*;
use crate::tests::kit::{Copied, TempDir};

fn restore(options: &crate::RestoreOptions) -> (Result<(), Error>, String) {
    let mut status = Vec::new();
    let result = Session::new(Cancel::default()).restore(options, &mut status);
    (result, String::from_utf8(status).expect("UTF-8"))
}

#[test]
fn test_read_manifest_blob_errors() {
    let dir = TempDir::new();
    let missing = dir.join("manifest.age");
    assert!(matches!(
        read_manifest_blob(&missing),
        Err(Error::NoManifest(path)) if path == missing
    ));

    fs::create_dir(&missing).expect("mkdir");
    let error = read_manifest_blob(&missing).expect_err("a directory");
    assert_eq!(
        error.to_string(),
        format!("manifest.age is not a regular file: {}", missing.display())
    );
    fs::remove_dir(&missing).expect("rmdir");

    let file = fs::File::create(&missing).expect("create");
    file.set_len(envelope_crypt::MAX_BYTES as u64 + 1)
        .expect("truncate");
    let error = read_manifest_blob(&missing).expect_err("too large");
    assert_eq!(
        error.to_string(),
        format!("manifest.age exceeds size limit: {}", missing.display())
    );
    file.set_len(envelope_crypt::MAX_BYTES as u64)
        .expect("truncate");
    assert_eq!(
        read_manifest_blob(&missing).expect("at the cap").len(),
        envelope_crypt::MAX_BYTES
    );

    let below = dir.join("file").join("manifest.age");
    fs::write(dir.join("file"), b"x").expect("write");
    let error = read_manifest_blob(&below).expect_err("not a directory");
    assert_eq!(
        error.to_string(),
        format!("open {}: not a directory", below.display())
    );
}

#[test]
fn test_read_manifest_blob_without_permission() {
    let dir = TempDir::new();
    let path = dir.join("manifest.age");
    fs::write(&path, b"blob").expect("write");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).expect("chmod");
    // The superuser can read each file. Then the open succeeds.
    if let Err(error) = read_manifest_blob(&path) {
        assert_eq!(
            error.to_string(),
            format!("open {}: permission denied", path.display())
        );
    }
}

// The manifest path is Go filepath.Join of the -in value: a trailing slash
// and a "./" prefix are removed.
#[test]
fn test_manifest_path_is_the_go_join() {
    let set = Copied::new("geometry/2-3");
    fs::remove_file(set.shards().join("manifest.age")).expect("remove");
    let mut options = set.options();
    let mut given = set.shards().into_os_string();
    given.push("/./");
    options.in_dirs = vec![PathBuf::from(given)];
    let (result, _) = restore(&options);
    let error = result.expect_err("no manifest");
    assert_eq!(
        error.to_string(),
        format!(
            "no manifest.age in the shard directory: {}",
            set.shards().join("manifest.age").display()
        )
    );
}

// The manifest is read before the identity file: a missing manifest wins
// over a missing identity, and a bad identity wins over the shards.
#[test]
fn test_manifest_errors_come_before_identity_errors() {
    let set = Copied::new("geometry/2-3");
    fs::remove_file(set.identity()).expect("remove");
    let (result, _) = restore(&set.options());
    assert_eq!(
        result.expect_err("no identity").to_string(),
        format!(
            "open {}: no such file or directory",
            set.identity().display()
        )
    );
    fs::remove_file(set.shards().join("manifest.age")).expect("remove");
    let (result, _) = restore(&set.options());
    assert!(matches!(result, Err(Error::NoManifest(_))));
}

// A wrong identity names the identity path. Each other manifest error names
// the manifest path.
#[test]
fn test_manifest_error_paths() {
    let set = Copied::new("geometry/3-5");
    let other = set.dir.join("other.txt");
    crate::tests::kit::write_identity(&crate::tests::kit::fixture("geometry/2-3"), &other);
    let mut options = set.options();
    options.identity_paths = vec![other.clone()];
    let error = restore(&options).0.expect_err("wrong identity");
    assert!(matches!(error, Error::Manifest { .. }), "{error:?}");
    assert_eq!(
        error.to_string(),
        format!("no identity matched the file: {}", other.display())
    );

    // Two wrong identities: one line for each, then the path of the first.
    options.identity_paths = vec![other.clone(), other.clone()];
    let error = restore(&options).0.expect_err("wrong identities");
    assert_eq!(
        error.to_string(),
        format!(
            "no identity matched the file\nno identity matched the file: {}",
            other.display()
        )
    );

    let case = Copied::new("malformed/manifest-mac-flipped");
    let error = restore(&case.options()).0.expect_err("MAC");
    assert_eq!(
        error.to_string(),
        format!(
            "manifest MAC mismatch: {}",
            case.shards().join("manifest.age").display()
        )
    );
}

#[test]
fn test_hash_and_read_helpers_refuse_other_lengths() {
    let bytes = [7u8; 10];
    assert_eq!(read_exact_len(&mut &bytes[..], 10), Some(bytes.to_vec()));
    assert_eq!(read_exact_len(&mut &bytes[..], 9), None, "a longer reader");
    assert_eq!(
        read_exact_len(&mut &bytes[..], 11),
        None,
        "a shorter reader"
    );
    assert_eq!(hash_exact_len(&mut &bytes[..], 10), Some(digest(&bytes)));
    assert_eq!(hash_exact_len(&mut &bytes[..], 11), None);
    assert_eq!(hash_exact_len(&mut &bytes[..], 9), None);
    let big = vec![3u8; HASH_BLOCK * 2 + 5];
    assert_eq!(
        hash_exact_len(&mut &big[..], big.len() as u64),
        Some(digest(&big))
    );

    struct Fails;
    impl Read for Fails {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("disk"))
        }
    }
    assert_eq!(read_exact_len(&mut Fails, 1), None);
    assert_eq!(hash_exact_len(&mut Fails, 1), None);
    assert!(!at_end(&mut Fails));
}

#[test]
fn test_shard_name_has_two_digits() {
    assert_eq!(shard_name(0), "shard-00");
    assert_eq!(shard_name(9), "shard-09");
    assert_eq!(shard_name(255), "shard-255");
}

/// A reader of `len` bytes of `byte` that fails each read into a buffer
/// larger than `max`.
struct Blocks {
    left: usize,
    byte: u8,
    max: usize,
    largest: usize,
}

impl Read for Blocks {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.largest = self.largest.max(buf.len());
        if buf.len() > self.max {
            return Err(io::Error::other("a read larger than one block"));
        }
        let n = buf.len().min(self.left);
        buf[..n].fill(self.byte);
        self.left -= n;
        Ok(n)
    }
}

// I-12: a copy that the reconstruction does not need is read in blocks of
// 64 KiB, hashed and released. Its bytes are never held in one buffer.
#[test]
fn test_released_copy_is_read_in_blocks() {
    let len = HASH_BLOCK * 3 + 17;
    let want = digest(&vec![9u8; len]);
    let mut reader = Blocks {
        left: len,
        byte: 9,
        max: HASH_BLOCK,
        largest: 0,
    };
    let copy = check_copy(&mut reader, len as u64, &want, false);
    assert_eq!(copy, Copy::Usable(None));
    assert!(reader.largest <= HASH_BLOCK, "{}", reader.largest);

    let mut reader = Blocks {
        left: len,
        byte: 8,
        max: HASH_BLOCK,
        largest: 0,
    };
    assert_eq!(
        check_copy(&mut reader, len as u64, &want, false),
        Copy::FailedDigest
    );

    // A kept copy is read into one buffer of the stripe length.
    let mut reader = Blocks {
        left: len,
        byte: 9,
        max: usize::MAX,
        largest: 0,
    };
    assert_eq!(
        check_copy(&mut reader, len as u64, &want, true),
        Copy::Usable(Some(vec![9u8; len]))
    );
}

/// The ported cases of `internal/pipeline/inset_test.go`,
/// `inset_group_test.go`, `inset_interleave_test.go`, `inset_select_test.go`
/// and `inset_select_unix_test.go` that need no plugin and no bundle, and
/// the cases of the selection across directories.
///
/// The tests copy the Go-written set `fixtures/v1-shardset`, a `(3, 5)` set
/// with a payload of 4096 bytes, into more than one directory.
mod multi {
    use std::cell::{Cell, RefCell};
    use std::fs;
    use std::io;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::rc::Rc;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use envelope_key::RecipientSet;
    use envelope_manifest::{Fields, Manifest, Sealer};

    use crate::deps::Deps;
    use crate::error::{Error, Feature};
    use crate::inset::{
        Candidate, ManifestGroup, Member, ShardSet, choose_manifest, gather_manifests,
        group_candidates, open_manifest, open_shard_set, resolve_in_dirs,
    };
    use crate::keys::identity_source;
    use crate::tests::kit::{Copied, TempDir, sha256_hex};
    use crate::{
        Cancel, RestoreOptions, Session, ShardState, SplitOptions, VerifyOptions, VerifyOutcome,
        VerifyResult,
    };

    /// The Go-written set of these tests.
    const SET: &str = "v1-shardset";
    /// The number of shards of [`SET`].
    const N: usize = 5;

    fn plain() -> Session {
        Session::new(Cancel::default())
    }

    /// The name of the shard file of index `index`.
    fn shard(index: usize) -> String {
        format!("shard-{index:02}")
    }

    fn copy_file(src: &Path, dst: &Path) {
        fs::copy(src, dst).unwrap_or_else(|error| panic!("copy {}: {error}", src.display()));
    }

    /// Copies shard 0 to shard `n - 1` of `src` into `dst`.
    fn copy_shards(src: &Path, dst: &Path, n: usize) {
        for index in 0..n {
            copy_file(&src.join(shard(index)), &dst.join(shard(index)));
        }
    }

    /// Makes the empty directory `name` in the root of `set`.
    fn empty_dir(set: &Copied, name: &str) -> PathBuf {
        let dir = set.dir.join(name);
        fs::create_dir_all(&dir).expect("create a directory");
        dir
    }

    /// Makes the directory `name` with `manifest.age` and each shard of `set`.
    /// Go `cloneSplitDir`.
    fn clone_dir(set: &Copied, name: &str) -> PathBuf {
        let dir = empty_dir(set, name);
        copy_file(
            &set.shards().join("manifest.age"),
            &dir.join("manifest.age"),
        );
        copy_shards(&set.shards(), &dir, N);
        dir
    }

    /// Copies shard `i` of `set` into directory `i % d` and `manifest.age` into
    /// each. Go `scatter`.
    fn scatter(set: &Copied, d: usize) -> Vec<PathBuf> {
        let dirs: Vec<PathBuf> = (0..d)
            .map(|i| {
                let dir = empty_dir(set, &format!("scatter-{d}-{i}"));
                copy_file(
                    &set.shards().join("manifest.age"),
                    &dir.join("manifest.age"),
                );
                dir
            })
            .collect();
        for index in 0..N {
            copy_file(&set.shard(index), &dirs[index % d].join(shard(index)));
        }
        dirs
    }

    /// Changes the first byte of the file at `path`. Go `flipFileByte`.
    fn flip(path: &Path) {
        let mut bytes = fs::read(path).expect("read a file");
        bytes[0] ^= 1;
        fs::write(path, bytes).expect("write a file");
    }

    /// Replaces shard `index` of `dir` with a file that is not a regular
    /// file and that the open refuses: a Unix socket. Go `replaceWithFIFO` makes
    /// a FIFO. No workspace crate starts a process (I-13), so the test cannot run
    /// mkfifo, and the standard library has no FIFO call. The output is the same:
    /// the copy is unusable.
    fn not_regular(dir: &Path, index: usize) -> UnixListener {
        let path = dir.join(shard(index));
        fs::remove_file(&path).expect("remove a shard");
        UnixListener::bind(&path).expect("bind a socket")
    }

    /// The options of a restore of `dirs` to `<root>/<out>`.
    fn restore_options(set: &Copied, dirs: &[PathBuf], out: &str) -> RestoreOptions {
        RestoreOptions {
            identity_paths: vec![set.identity()],
            in_dirs: dirs.to_vec(),
            out_path: set.dir.join(out),
        }
    }

    /// Restores `dirs` to `<root>/<out>` and gives the result and stderr.
    fn restore(set: &Copied, dirs: &[PathBuf], out: &str) -> (Result<(), Error>, String) {
        let mut status = Vec::new();
        let result = plain().restore(&restore_options(set, dirs, out), &mut status);
        (result, String::from_utf8(status).expect("UTF-8"))
    }

    /// Verifies `dirs` and gives the result and stderr.
    fn verify(set: &Copied, dirs: &[PathBuf]) -> (Result<VerifyOutcome, Error>, String) {
        let mut status = Vec::new();
        let options = VerifyOptions {
            identity_paths: vec![set.identity()],
            in_dirs: dirs.to_vec(),
        };
        let result = plain().verify(&options, &mut status);
        (result, String::from_utf8(status).expect("UTF-8"))
    }

    /// Opens the shard set of `dirs` and gives it with stderr.
    fn select(
        session: &Session,
        set: &Copied,
        dirs: &[PathBuf],
        scan_all: bool,
    ) -> (ShardSet, String) {
        let mut status = Vec::new();
        let (shards, _) = open_shard_set(
            session,
            &[set.identity()],
            dirs,
            scan_all,
            Feature::RestoreBundle,
            &mut status,
        )
        .unwrap_or_else(|error| panic!("the shard set opens: {error}"));
        (shards, String::from_utf8(status).expect("UTF-8"))
    }

    /// Asserts that `<root>/<out>` holds the payload of the set. Go
    /// `assertSameBytes`.
    fn assert_payload(set: &Copied, out: &str) {
        let bytes = fs::read(set.dir.join(out)).expect("read -out");
        let (len, digest) = set.payload();
        assert_eq!((bytes.len(), sha256_hex(&bytes)), (len, digest), "{out}");
    }

    /// Asserts that neither `<root>/<out>` nor its `.partial` exists.
    fn assert_no_out(set: &Copied, out: &str) {
        assert!(!set.dir.join(out).exists(), "-out was written");
        assert!(
            !set.dir.join(&format!("{out}.partial")).exists(),
            "a .partial is left"
        );
    }

    /// The `verify` states of a shard set: the slot classes of Go
    /// `assertVerifySlotClasses`.
    fn states_of(shards: &ShardSet) -> Vec<ShardState> {
        let mut states = vec![ShardState::Ok; shards.n];
        for &index in &shards.missing {
            states[index] = ShardState::Missing;
        }
        for &index in &shards.failed {
            states[index] = ShardState::Corrupt;
        }
        states
    }

    /// Asserts that the report of `verify` has the counts and the slot classes
    /// of the restore selection `restored`. Go `assertVerifySlotClasses`.
    fn assert_verify_slot_classes(restored: &ShardSet, outcome: &VerifyOutcome) {
        let report = &outcome.report;
        assert_eq!(report.usable, restored.have, "usable");
        assert_eq!(report.n, restored.n, "n");
        let mut seen = vec![false; restored.n];
        for &index in &restored.failed {
            assert!(
                !seen[index],
                "failed repeats {index}: {:?}",
                restored.failed
            );
            seen[index] = true;
        }
        let states: Vec<ShardState> = report.shards.iter().map(|s| s.state).collect();
        assert_eq!(states, states_of(restored), "slot classes");
    }

    /// The bytes of `path`.
    fn read(path: &Path) -> Vec<u8> {
        fs::read(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
    }

    /// Loads the identity set of `identity`.
    fn load(identity: &Path) -> envelope_key::Set {
        crate::keys::load_set(
            &[identity.to_path_buf()],
            &Cancel::default(),
            Feature::RestoreBundle,
        )
        .expect("load the identity")
    }

    /// The sealer of the tests: the recipient of one identity.
    struct IdentitySealer(RecipientSet);

    impl Sealer for IdentitySealer {
        fn encrypt_bytes(&self, plain: &[u8]) -> Result<Vec<u8>, envelope_manifest::Error> {
            self.0
                .encrypt_bytes(plain)
                .map_err(envelope_manifest::Error::other)
        }
    }

    /// A copy of the fields of `manifest`.
    fn fields_of(manifest: &Manifest) -> Fields {
        let fields = manifest.fields();
        Fields {
            version: fields.version,
            mac_source: fields.mac_source,
            mac_key_id: fields.mac_key_id.clone(),
            k: fields.k,
            n: fields.n,
            ciphertext_len: fields.ciphertext_len,
            stripe_len: fields.stripe_len,
            digests: fields.digests.clone(),
        }
    }

    /// Seals `fields` to the identity at `identity`, with its MAC key.
    fn seal(identity: &Path, fields: &Fields) -> Vec<u8> {
        let id = envelope_key::load(identity).expect("load the identity");
        let key = id.manifest_mac_key().expect("the MAC key");
        let sealer = IdentitySealer(envelope_key::new_recipient_set(&id).expect("the recipient"));
        envelope_manifest::seal(
            fields,
            &envelope_manifest::MacKey::new(key.as_bytes()),
            &sealer,
        )
        .expect("seal the manifest")
    }

    /// Opens the manifest at `path` with the identity at `identity`.
    fn open(identity: &Path, path: &Path) -> Manifest {
        open_manifest(&load(identity), &read(path), &Deps::default()).expect("open the manifest")
    }

    /// Decrypts a manifest and seals the same fields again to the same
    /// identity. age is randomized, so the blob is different and the MAC is
    /// equal. Go `reseal`.
    fn reseal(identity: &Path, src: &Path, dst: &Path) {
        let blob = read(src);
        let out = seal(identity, &fields_of(&open(identity, src)));
        assert_ne!(out, blob, "the reseal gave the same blob");
        fs::write(dst, out).expect("write the manifest");
    }

    /// Writes to `dst` the manifest `src` with one changed character of the
    /// MAC, encrypted again to `identity`. The manifest then fails its MAC.
    fn flip_mac(identity: &Path, src: &Path, dst: &Path) {
        let set = load(identity);
        let body = set
            .manifest_keys()
            .decrypt_bytes(&read(src))
            .expect("decrypt the manifest");
        let mut body = body.to_vec();
        let at = body
            .windows(7)
            .position(|w| w == b"\"mac\":\"")
            .expect("the MAC key")
            + 7;
        body[at] = if body[at] == b'A' { b'B' } else { b'A' };
        let id = envelope_key::load(identity).expect("load the identity");
        let blob = envelope_key::new_recipient_set(&id)
            .expect("the recipient")
            .encrypt_bytes(&body)
            .expect("encrypt the body");
        fs::write(dst, blob).expect("write the manifest");
    }

    /// Makes a new identity at `path` and a split of `payload` to it in `out`.
    fn split_to(identity: &Path, payload: &[u8], root: &Path, out: &str) -> PathBuf {
        let input = root.join(format!("{out}.in"));
        fs::write(&input, payload).expect("write the input");
        let out = root.join(out);
        plain()
            .split(
                &SplitOptions {
                    identity_path: identity.to_path_buf(),
                    in_path: input,
                    out_dir: out.clone(),
                    recipients: Vec::new(),
                    k: 3,
                    n: 5,
                },
                &mut Vec::new(),
            )
            .expect("split");
        out
    }

    /// A session that counts the shard opens.
    fn counting_loads() -> (Session, Rc<Cell<usize>>) {
        let count = Rc::new(Cell::new(0));
        let seen = Rc::clone(&count);
        let deps = Deps {
            at_load_shard: Some(Box::new(move |_| seen.set(seen.get() + 1))),
            ..Deps::default()
        };
        (Session::with_deps(Cancel::default(), deps), count)
    }

    /// The number of manifest decrypts of the run of `session`.
    fn decrypts(session: &Session) -> usize {
        session.deps().manifest_opens.borrow().len()
    }

    // inset_test.go: TestResolveInDirsDedup. The identity is the device and the
    // inode, and the first spelling is kept.
    #[test]
    fn test_resolve_in_dirs_dedup() {
        let dir = TempDir::new();
        let x = dir.join("X");
        fs::create_dir(&x).expect("mkdir");
        let mut slash = x.clone().into_os_string();
        slash.push("/");
        let link = dir.join("link-to-X");
        symlink(&x, &link).expect("symlink");
        let cases: [(&str, Vec<PathBuf>); 4] = [
            ("twice", vec![x.clone(), x.clone()]),
            ("trailing slash", vec![x.clone(), PathBuf::from(&slash)]),
            ("dot slash", vec![x.clone(), dir.path().join(".").join("X")]),
            ("symlink", vec![x.clone(), link]),
        ];
        for (name, given) in cases {
            let dirs = resolve_in_dirs(&given).unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(dirs, std::slice::from_ref(&x), "{name}");
        }
        // A file system that folds the case gives one directory for X and x.
        let lower = dir.join("x");
        if fs::metadata(&lower).is_ok() {
            assert_eq!(
                resolve_in_dirs(&[x.clone(), lower]).expect("case fold"),
                [x]
            );
        }
    }

    // TestResolveInDirsSameBasenameNotDeduped.
    #[test]
    fn test_resolve_in_dirs_same_basename_not_deduped() {
        let root = TempDir::new();
        let a = root.join("a").join("shards");
        let b = root.join("b").join("shards");
        fs::create_dir_all(&a).expect("mkdir");
        fs::create_dir_all(&b).expect("mkdir");
        assert_eq!(
            resolve_in_dirs(&[a.clone(), b.clone()]).expect("two directories"),
            [a, b]
        );
    }

    // TestResolveInDirsExistence: with two or more directories, each one is
    // checked before any manifest or shard read.
    #[test]
    fn test_resolve_in_dirs_existence() {
        let good = TempDir::new();
        let root = TempDir::new();

        let missing = root.join("missing");
        let error = resolve_in_dirs(&[good.path().to_path_buf(), missing.clone()])
            .expect_err("nonexistent");
        assert!(matches!(error, Error::InDir(_)), "{error:?}");
        let m = missing.display();
        assert_eq!(
            error.to_string(),
            format!("-in {m}: stat {m}: no such file or directory")
        );
        assert!(std::error::Error::source(&error).is_some());

        let file = root.join("file");
        fs::write(&file, b"").expect("write");
        let error =
            resolve_in_dirs(&[good.path().to_path_buf(), file.clone()]).expect_err("a file");
        assert_eq!(
            error.to_string(),
            format!("-in {}: not a directory", file.display())
        );

        let locked = root.join("locked");
        fs::create_dir(&locked).expect("mkdir");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("chmod");
        // The superuser opens a directory of mode 0000.
        if fs::File::open(&locked).is_err() {
            let error = resolve_in_dirs(&[good.path().to_path_buf(), locked.clone()])
                .expect_err("mode 0000");
            let l = locked.display();
            assert_eq!(
                error.to_string(),
                format!("-in {l}: open {l}: permission denied")
            );
        }
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).expect("chmod");
    }

    // TestSingleInDirIsNeverStatted: one -in is not checked, so the absent
    // manifest stays the diagnosis.
    #[test]
    fn test_single_in_dir_is_never_statted() {
        let given = PathBuf::from("/nonexistent");
        assert_eq!(
            resolve_in_dirs(std::slice::from_ref(&given)).expect("one directory"),
            [given]
        );
    }

    // The checks of the directories come before any read: a missing second
    // directory stops the run before the manifest of the first one is read,
    // and before an identity is loaded.
    #[test]
    fn test_directory_checks_come_first() {
        let set = Copied::new(SET);
        let missing = set.dir.join("missing");
        fs::remove_file(set.identity()).expect("remove the identity");
        let (session, loads) = counting_loads();
        let mut status = Vec::new();
        let error = session
            .restore(
                &restore_options(&set, &[set.shards(), missing.clone()], "out.bin"),
                &mut status,
            )
            .expect_err("missing directory");
        let m = missing.display();
        assert_eq!(
            error.to_string(),
            format!("-in {m}: stat {m}: no such file or directory")
        );
        assert_eq!(decrypts(&session), 0);
        assert_eq!(loads.get(), 0);
        assert!(status.is_empty());
        assert_no_out(&set, "out.bin");
    }

    // TestResealedManifestIsNotAConflict: a byte-different manifest with the
    // same fields is no conflict.
    #[test]
    fn test_resealed_manifest_is_not_a_conflict() {
        let set = Copied::new(SET);
        let b = empty_dir(&set, "b");
        reseal(
            &set.identity(),
            &set.shards().join("manifest.age"),
            &b.join("manifest.age"),
        );
        let (result, status) = restore(&set, &[set.shards(), b], "out.bin");
        result.expect("restore");
        assert_payload(&set, "out.bin");
        assert!(!status.contains("conflict"), "{status}");
    }

    // TestConflictingManifests: a conflict stops the run before a shard is
    // opened, and the text names the two manifest paths in -in order.
    #[test]
    fn test_conflicting_manifests() {
        let set = Copied::new(SET);
        let a = set.shards();
        let b = empty_dir(&set, "b");
        let a_man = a.join("manifest.age");
        let b_man = b.join("manifest.age");
        reseal(&set.identity(), &a_man, &a_man);
        let mut fields = fields_of(&open(&set.identity(), &a_man));
        fields.digests[0][0] ^= 1;
        fs::write(&b_man, seal(&set.identity(), &fields)).expect("write the manifest");

        for (dirs, first, second) in [
            ([a.clone(), b.clone()], &a_man, &b_man),
            ([b.clone(), a.clone()], &b_man, &a_man),
        ] {
            let (session, loads) = counting_loads();
            let mut status = Vec::new();
            let error = session
                .restore(&restore_options(&set, &dirs, "out.bin"), &mut status)
                .expect_err("conflict");
            assert!(
                matches!(&error, Error::ConflictingManifests { mixed: false, .. }),
                "{error:?}"
            );
            assert_eq!(
                error.to_string(),
                format!(
                    "conflicting manifests: {} and {} describe different shard sets",
                    first.display(),
                    second.display()
                )
            );
            assert_eq!(loads.get(), 0, "a shard was opened");
            assert!(status.is_empty());
            assert_no_out(&set, "out.bin");

            let options = VerifyOptions {
                identity_paths: vec![set.identity()],
                in_dirs: dirs.to_vec(),
            };
            let error = session.verify(&options, &mut status).expect_err("conflict");
            assert!(matches!(error, Error::ConflictingManifests { .. }));
            assert_eq!(loads.get(), 0, "verify opened a shard");
        }
    }

    // A conflict is found at the first group that does not agree: no later
    // group is decrypted.
    #[test]
    fn test_conflict_stops_the_decrypts() {
        let set = Copied::new(SET);
        let a = set.shards();
        let a_man = a.join("manifest.age");
        let mut fields = fields_of(&open(&set.identity(), &a_man));
        fields.digests[1][0] ^= 1;
        let b = empty_dir(&set, "b");
        fs::write(b.join("manifest.age"), seal(&set.identity(), &fields)).expect("write");
        let c = empty_dir(&set, "c");
        reseal(&set.identity(), &a_man, &c.join("manifest.age"));
        let session = plain();
        let error = session
            .restore(
                &restore_options(&set, &[a, b, c], "out.bin"),
                &mut Vec::new(),
            )
            .expect_err("conflict");
        assert!(matches!(error, Error::ConflictingManifests { .. }));
        assert_eq!(decrypts(&session), 2);
    }

    // TestNoManifestPrecedesIdentityLoad: the blobs are read before the
    // identities, for one and for many directories.
    #[test]
    fn test_no_manifest_precedes_identity_load() {
        let set = Copied::new(SET);
        fs::remove_file(set.identity()).expect("remove the identity");
        let a = empty_dir(&set, "a");
        let b = empty_dir(&set, "b");
        for dirs in [vec![a.clone()], vec![a.clone(), b.clone()]] {
            let (result, _) = restore(&set, &dirs, "out.bin");
            let error = result.expect_err("no manifest");
            assert!(
                matches!(error, Error::NoManifest(_) | Error::NoManifestSearched(_)),
                "{error:?}"
            );
        }
    }

    // TestNoManifestWording: one directory names one path, many directories
    // name each path that was searched.
    #[test]
    fn test_no_manifest_wording() {
        let set = Copied::new(SET);
        let a = empty_dir(&set, "a");
        let b = empty_dir(&set, "b");
        let (result, _) = restore(&set, std::slice::from_ref(&a), "out.bin");
        assert_eq!(
            result.expect_err("one dir").to_string(),
            format!(
                "no manifest.age in the shard directory: {}",
                a.join("manifest.age").display()
            )
        );
        let (result, _) = restore(&set, &[a.clone(), b.clone()], "out.bin");
        assert_eq!(
            result.expect_err("two dirs").to_string(),
            format!(
                "no manifest.age in the shard directory: searched {}, {}",
                a.join("manifest.age").display(),
                b.join("manifest.age").display()
            )
        );
    }

    // TestForeignManifestNamesItsOwnPath: the line of a manifest of another
    // identity names that manifest, never the identity.
    #[test]
    fn test_foreign_manifest_names_its_own_path() {
        let set = Copied::new(SET);
        let other = set.dir.join("other.txt");
        plain().keygen(&other).expect("keygen");
        let other_out = split_to(&other, &[1], set.dir.path(), "other");
        let b = empty_dir(&set, "b");
        let b_man = b.join("manifest.age");
        copy_file(&other_out.join("manifest.age"), &b_man);
        let (result, status) = restore(&set, &[set.shards(), b], "out.bin");
        result.expect("restore");
        assert_payload(&set, "out.bin");
        let want = format!("no identity matched the file: {}\n", b_man.display());
        assert!(status.starts_with(&want), "{status}");
        assert!(
            !status.contains(&set.identity().display().to_string()),
            "{status}"
        );
    }

    // TestFailingManifestNoteIsNotFatal: a manifest that fails its MAC is
    // reported and is not fatal.
    #[test]
    fn test_failing_manifest_note_is_not_fatal() {
        let set = Copied::new(SET);
        let b = empty_dir(&set, "b");
        let b_man = b.join("manifest.age");
        flip_mac(&set.identity(), &set.shards().join("manifest.age"), &b_man);
        let (result, status) = restore(&set, &[set.shards(), b], "out.bin");
        result.expect("restore");
        assert_payload(&set, "out.bin");
        assert_eq!(
            status,
            format!(
                "manifest MAC mismatch: {}\nrestored 4096 bytes to {}\n",
                b_man.display(),
                set.dir.join("out.bin").display()
            )
        );
    }

    // TestWrongIdentityBuffersNoNotes: if no manifest authenticates, the error
    // names the identity, and stderr is empty.
    #[test]
    fn test_wrong_identity_buffers_no_notes() {
        let set = Copied::new(SET);
        let other = set.dir.join("other.txt");
        plain().keygen(&other).expect("keygen");
        let dirs: Vec<PathBuf> = ["a", "b", "c"]
            .iter()
            .map(|name| {
                let dir = empty_dir(&set, name);
                copy_file(
                    &set.shards().join("manifest.age"),
                    &dir.join("manifest.age"),
                );
                dir
            })
            .collect();
        let mut options = restore_options(&set, &dirs, "out.bin");
        options.identity_paths = vec![other.clone()];
        let session = plain();
        let mut status = Vec::new();
        let error = session
            .restore(&options, &mut status)
            .expect_err("wrong identity");
        assert_eq!(
            error.to_string(),
            format!("no identity matched the file: {}", other.display())
        );
        assert!(status.is_empty(), "{}", String::from_utf8_lossy(&status));
        // TestWrongIdentityFirstErr "three identical": one decrypt.
        assert_eq!(decrypts(&session), 1);
        assert_no_out(&set, "out.bin");
    }

    // TestManifestPresence: the manifest in the last directory only, in each
    // directory, and in none.
    #[test]
    fn test_manifest_presence() {
        let set = Copied::new(SET);
        let man = set.shards().join("manifest.age");

        let a = empty_dir(&set, "last-a");
        let b = empty_dir(&set, "last-b");
        copy_shards(&set.shards(), &a, N);
        copy_file(&man, &b.join("manifest.age"));
        let (result, status) = restore(&set, &[a, b], "last.bin");
        result.expect("last only");
        assert_payload(&set, "last.bin");
        assert_eq!(
            status,
            format!(
                "restored 4096 bytes to {}\n",
                set.dir.join("last.bin").display()
            )
        );

        let a = clone_dir(&set, "all-a");
        let b = empty_dir(&set, "all-b");
        copy_file(&man, &b.join("manifest.age"));
        let (result, _) = restore(&set, &[a, b], "all.bin");
        result.expect("all directories");
        assert_payload(&set, "all.bin");

        let a = empty_dir(&set, "none-a");
        let b = empty_dir(&set, "none-b");
        let (result, _) = restore(&set, &[a, b], "none.bin");
        assert!(matches!(result, Err(Error::NoManifestSearched(_))));
        assert_no_out(&set, "none.bin");
    }

    /// A candidate whose read failed, with the text `read <path>: failed`.
    fn unread(path: &str) -> Candidate {
        Candidate {
            path: PathBuf::from(path),
            blob: Err(Error::File(envelope_filetxn::OsError::new(
                "read",
                path,
                io::Error::other("failed"),
            ))),
        }
    }

    /// A candidate that holds `blob`.
    fn copy_of(path: &str, blob: &[u8]) -> Candidate {
        Candidate {
            path: PathBuf::from(path),
            blob: Ok(blob.to_vec()),
        }
    }

    /// The paths of each group.
    fn group_paths(groups: &[ManifestGroup]) -> Vec<Vec<String>> {
        groups
            .iter()
            .map(|g| g.paths.iter().map(|p| p.display().to_string()).collect())
            .collect()
    }

    /// The members as text: `u` for an unread candidate, `<group>.<k>` for a
    /// copy.
    fn member_text(order: &[Member]) -> Vec<String> {
        order
            .iter()
            .map(|member| match member {
                Member::Unread(error) => format!("u {error}"),
                Member::Copy { group, k } => format!("{group}.{k}"),
            })
            .collect()
    }

    // TestGroupCandidates: the equal blobs are one group in -in order, and each
    // failed read is a member of its own.
    #[test]
    fn test_group_candidates() {
        let same = b"same-blob";
        let candidates = vec![
            copy_of("p1", same),
            unread("e1"),
            copy_of("p2", same),
            unread("e2"),
            copy_of("p3", b"other-blob"),
            copy_of("p4", same),
        ];
        let (groups, order) = group_candidates(candidates);
        assert_eq!(group_paths(&groups), [vec!["p1", "p2", "p4"], vec!["p3"]]);
        assert_eq!(groups[0].blob, same);
        assert_eq!(groups[1].blob, b"other-blob");
        assert_eq!(
            member_text(&order),
            [
                "0.0",
                "u read e1: failed",
                "0.1",
                "u read e2: failed",
                "1.0",
                "0.2"
            ]
        );
    }

    // TestDecryptsEqualDistinctBlobs: three equal manifests cost one decrypt,
    // as one directory does.
    #[test]
    fn test_equal_manifests_in_three_directories_decrypt_one_time() {
        let set = Copied::new(SET);
        let dirs = [set.shards(), clone_dir(&set, "b"), clone_dir(&set, "c")];
        let session = plain();
        session
            .restore(&restore_options(&set, &dirs, "three.bin"), &mut Vec::new())
            .expect("restore");
        assert_payload(&set, "three.bin");
        assert_eq!(decrypts(&session), 1);

        let session = plain();
        session
            .restore(
                &restore_options(&set, &dirs[..1], "one.bin"),
                &mut Vec::new(),
            )
            .expect("restore");
        assert_eq!(decrypts(&session), 1);

        let session = plain();
        let options = VerifyOptions {
            identity_paths: vec![set.identity()],
            in_dirs: dirs.to_vec(),
        };
        session.verify(&options, &mut Vec::new()).expect("verify");
        assert_eq!(decrypts(&session), 1);
    }

    // TestThreeDirsTwoBlobsCostTwoDecrypts and
    // TestResealedManifestCostsTwoDecrypts: distinct blobs are each opened.
    #[test]
    fn test_distinct_blobs_cost_one_decrypt_each() {
        let set = Copied::new(SET);
        let man = set.shards().join("manifest.age");
        let b = clone_dir(&set, "b");
        let c = empty_dir(&set, "c");
        reseal(&set.identity(), &man, &c.join("manifest.age"));
        copy_shards(&set.shards(), &c, N);
        let session = plain();
        session
            .restore(
                &restore_options(&set, &[set.shards(), b, c.clone()], "three.bin"),
                &mut Vec::new(),
            )
            .expect("restore");
        assert_eq!(decrypts(&session), 2);

        let session = plain();
        session
            .restore(
                &restore_options(&set, &[set.shards(), c], "two.bin"),
                &mut Vec::new(),
            )
            .expect("restore");
        assert_eq!(decrypts(&session), 2, "distinct blobs still both open");
    }

    // TestErrorCandidatesNamedIndividually: each unreadable manifest gets its
    // own line, in -in order. With no readable manifest, the error is the first
    // one and stderr is empty.
    #[test]
    fn test_error_candidates_named_individually() {
        let set = Copied::new(SET);
        let man = set.shards().join("manifest.age");
        let rows: [&[bool]; 4] = [
            &[true, false, false],
            &[false, false, true],
            &[false, true, false],
            &[false, false, false],
        ];
        for (row, kinds) in rows.into_iter().enumerate() {
            let mut dirs = Vec::new();
            let mut want = String::new();
            for (i, &readable) in kinds.iter().enumerate() {
                let dir = empty_dir(&set, &format!("row{row}-{i}"));
                copy_shards(&set.shards(), &dir, N);
                let p = dir.join("manifest.age");
                if readable {
                    copy_file(&man, &p);
                } else {
                    fs::create_dir(&p).expect("mkdir");
                    want.push_str(&format!(
                        "manifest.age is not a regular file: {}\n",
                        p.display()
                    ));
                }
                dirs.push(dir);
            }
            assert_choose_replay(&set, &dirs, &set.identity());
            let out = format!("row{row}.bin");
            let (session, loads) = counting_loads();
            let mut status = Vec::new();
            let result = session.restore(&restore_options(&set, &dirs, &out), &mut status);
            let status = String::from_utf8(status).expect("UTF-8");
            if kinds.iter().all(|readable| !readable) {
                let error = result.expect_err("no readable manifest");
                assert!(matches!(error, Error::ManifestNotRegular(_)), "{error:?}");
                assert_eq!(
                    format!("{error}\n"),
                    want.lines().next().expect("a line").to_owned() + "\n"
                );
                assert!(status.is_empty(), "{status}");
                assert_eq!(decrypts(&session), 0);
                assert_eq!(loads.get(), 0);
                continue;
            }
            result.unwrap_or_else(|error| panic!("row {row}: {error}"));
            assert_eq!(
                status,
                format!(
                    "{want}restored 4096 bytes to {}\n",
                    set.dir.join(&out).display()
                ),
                "row {row}"
            );
        }
    }

    /// A frozen copy of the Go loop before the dedup (`chooseManifestRef`):
    /// each candidate is opened in -in order. Gives the error text, stderr and
    /// the SHA-256 of each decrypted blob.
    fn choose_reference(
        set: &envelope_key::Set,
        candidates: Vec<Candidate>,
        identity_path: &Path,
    ) -> (String, String, Vec<[u8; 32]>) {
        let deps = Deps::default();
        let mut chosen: Option<(Manifest, PathBuf)> = None;
        let mut first: Option<String> = None;
        let mut notes = String::new();
        for Candidate { path, blob } in candidates {
            let blob = match blob {
                Ok(blob) => blob,
                Err(error) => {
                    first.get_or_insert_with(|| error.to_string());
                    notes.push_str(&format!("{error}\n"));
                    continue;
                }
            };
            match open_manifest(set, &blob, &deps) {
                Err(error) => {
                    // Go: shown names the manifest, returned names the
                    // identity for a wrong identity.
                    let wrong = crate::keys::is_wrong_identity(&error);
                    let text = crate::error::manifest_text(&error);
                    let render = |p: &Path| {
                        String::from_utf8(crate::error::with_path(&text, p)).expect("UTF-8")
                    };
                    let shown = render(&path);
                    first.get_or_insert_with(|| {
                        if wrong {
                            render(identity_path)
                        } else {
                            shown.clone()
                        }
                    });
                    notes.push_str(&format!("{shown}\n"));
                }
                Ok(manifest) => match &chosen {
                    None => chosen = Some((manifest, path)),
                    Some((c, c_path)) if c.mac() != manifest.mac() => {
                        let error = Error::ConflictingManifests {
                            first: c_path.clone(),
                            second: path,
                            mixed: false,
                        };
                        let opens = deps.manifest_opens.borrow().clone();
                        return (error.to_string(), String::new(), opens);
                    }
                    Some(_) => {}
                },
            }
        }
        let opens = deps.manifest_opens.borrow().clone();
        match chosen {
            None => (first.expect("an error"), String::new(), opens),
            Some(_) => ("<ok>".to_owned(), notes, opens),
        }
    }

    /// Runs [`choose_manifest`] on `groups` and `order`. Gives the error text,
    /// stderr and the SHA-256 of each decrypted blob.
    fn choose_with(
        set: &envelope_key::Set,
        (groups, order): (Vec<ManifestGroup>, Vec<Member>),
        identity_path: &Path,
    ) -> (String, String, Vec<[u8; 32]>) {
        let deps = Deps::default();
        let mut status = Vec::new();
        let text =
            match choose_manifest(set, &deps, &groups, order, identity_path, true, &mut status) {
                Ok(_) => "<ok>".to_owned(),
                Err(error) => error.to_string(),
            };
        let opens = deps.manifest_opens.borrow().clone();
        (text, String::from_utf8(status).expect("UTF-8"), opens)
    }

    /// One group for each candidate: the pass with no dedup (Go
    /// `chooseManifestEach`).
    fn ungrouped(candidates: Vec<Candidate>) -> (Vec<ManifestGroup>, Vec<Member>) {
        let mut groups = Vec::new();
        let mut order = Vec::new();
        for Candidate { path, blob } in candidates {
            match blob {
                Err(error) => order.push(Member::Unread(error)),
                Ok(blob) => {
                    order.push(Member::Copy {
                        group: groups.len(),
                        k: 0,
                    });
                    groups.push(ManifestGroup {
                        blob,
                        paths: vec![path],
                    });
                }
            }
        }
        (groups, order)
    }

    /// The first occurrence of each value of `opens`, in order.
    fn first_occurrences(opens: &[[u8; 32]]) -> Vec<[u8; 32]> {
        let mut want = Vec::new();
        for open in opens {
            if !want.contains(open) {
                want.push(*open);
            }
        }
        want
    }

    /// Asserts that the grouped pass over the manifests of `dirs` gives the
    /// error and stderr of the pass with no dedup. Go `assertChooseReplay`.
    fn assert_choose_replay(set: &Copied, dirs: &[PathBuf], identity: &Path) {
        let keys = load(identity);
        let id_path = identity_source(&keys, &[identity.to_path_buf()]);
        let make = || gather_manifests(dirs).0;
        let (want_err, want_status, _) = choose_with(&keys, ungrouped(make()), &id_path);
        let (got_err, got_status, _) = choose_with(&keys, group_candidates(make()), &id_path);
        assert_eq!(got_err, want_err, "{}", set.dir.path().display());
        assert_eq!(got_status, want_status);
    }

    // TestWrongIdentityFirstErr "unread then copies": the first error is the
    // unreadable path, not the identity path, for each identity.
    #[test]
    fn test_wrong_identity_first_err() {
        let set = Copied::new(SET);
        let other = set.dir.join("other.txt");
        plain().keygen(&other).expect("keygen");
        let unread_dir = clone_dir(&set, "unread");
        fs::remove_file(unread_dir.join("manifest.age")).expect("remove");
        fs::create_dir(unread_dir.join("manifest.age")).expect("mkdir");
        let d2 = clone_dir(&set, "d2");
        let d3 = clone_dir(&set, "d3");
        let dirs = [unread_dir.clone(), d2, d3];
        assert_choose_replay(&set, &dirs, &other);
        assert_choose_replay(&set, &dirs, &set.identity());
        let mut options = restore_options(&set, &dirs, "out.bin");
        options.identity_paths = vec![other];
        let error = plain()
            .restore(&options, &mut Vec::new())
            .expect_err("wrong identity");
        assert_eq!(
            error.to_string(),
            format!(
                "manifest.age is not a regular file: {}",
                unread_dir.join("manifest.age").display()
            )
        );
    }

    // TestGroupedDiagnosticsFollowCandidateOrder: the members of two groups
    // interleave, and the lines keep the -in order.
    #[test]
    fn test_grouped_diagnostics_follow_candidate_order() {
        let set = Copied::new(SET);
        let keys = load(&set.identity());
        let valid = read(&set.shards().join("manifest.age"));
        let make = || {
            vec![
                copy_of("a/manifest.age", b"not an age file"),
                unread("b/manifest.age"),
                copy_of("c/manifest.age", b"not an age file"),
                copy_of("d/manifest.age", &valid),
            ]
        };
        let id = set.identity();
        let reference = choose_reference(&keys, make(), &id);
        let grouped = choose_with(&keys, group_candidates(make()), &id);
        assert_eq!((&grouped.0, &grouped.1), (&reference.0, &reference.1));
        assert_eq!(
            grouped.1,
            "malformed age file: a/manifest.age\nread b/manifest.age: failed\n\
             malformed age file: c/manifest.age\n"
        );
        assert_eq!(
            grouped.2.len(),
            2,
            "the two equal bad blobs decrypt one time"
        );
    }

    // TestGroupedReplayMatchesUngroupedReference: each sequence of 1 to 4
    // candidates of {malformed, unreadable, valid, resealed, conflicting, other
    // identity} gives the error and stderr of the frozen reference. The grouped
    // pass decrypts the blobs of the reference with each repeat removed.
    #[test]
    fn test_grouped_replay_matches_ungrouped_reference() {
        let set = Copied::new(SET);
        let id = set.identity();
        let man = set.shards().join("manifest.age");
        let resealed = set.dir.join("resealed.age");
        reseal(&id, &man, &resealed);
        let conflicting = split_to(&id, b"a different payload entirely", set.dir.path(), "d2");
        let other = Copied::new("geometry/2-3");
        let blob_of = |letter: u8| -> Vec<u8> {
            match letter {
                b'B' => b"not an age file".to_vec(),
                b'V' => read(&man),
                b'R' => read(&resealed),
                b'C' => read(&conflicting.join("manifest.age")),
                b'W' => read(&other.shards().join("manifest.age")),
                _ => unreachable!(),
            }
        };
        let blobs: Vec<(u8, Vec<u8>)> = b"BVRCW".iter().map(|&l| (l, blob_of(l))).collect();
        let keys = load(&id);
        let alphabet = b"BUVRCW";
        let mut sequences: Vec<Vec<u8>> = vec![Vec::new()];
        let mut all = Vec::new();
        for _ in 0..4 {
            sequences = sequences
                .iter()
                .flat_map(|prefix| {
                    alphabet.iter().map(move |&letter| {
                        let mut next = prefix.clone();
                        next.push(letter);
                        next
                    })
                })
                .collect();
            all.extend(sequences.iter().cloned());
        }
        assert_eq!(all.len(), 1554);
        for sequence in all {
            let name = String::from_utf8(sequence.clone()).expect("ASCII");
            let make = || -> Vec<Candidate> {
                sequence
                    .iter()
                    .enumerate()
                    .map(|(i, &letter)| {
                        let path = format!("d{i}/manifest.age");
                        if letter == b'U' {
                            return unread(&path);
                        }
                        let blob = &blobs.iter().find(|(l, _)| *l == letter).expect("a blob").1;
                        copy_of(&path, blob)
                    })
                    .collect()
            };
            let reference = choose_reference(&keys, make(), &id);
            let each = choose_with(&keys, ungrouped(make()), &id);
            let grouped = choose_with(&keys, group_candidates(make()), &id);
            assert_eq!(
                (&each.0, &each.1),
                (&reference.0, &reference.1),
                "{name}: singleton"
            );
            assert_eq!(each.2, reference.2, "{name}: singleton opens");
            assert_eq!(
                (&grouped.0, &grouped.1),
                (&reference.0, &reference.1),
                "{name}: grouped"
            );
            assert_eq!(
                grouped.2,
                first_occurrences(&reference.2),
                "{name}: grouped opens"
            );
        }
    }

    // TestSlotStateAggregation: the state of a slot across directories.
    #[test]
    fn test_slot_state_aggregation() {
        let set = Copied::new(SET);
        // (name, the damage of a, the damage of b, failed, missing, result)
        type Damage = fn(&Path);
        type Case<'a> = (
            &'a str,
            &'a [Damage],
            &'a [Damage],
            &'a [usize],
            &'a [usize],
            VerifyResult,
        );
        let flip_1: Damage = |d| flip(&d.join(shard(1)));
        let flip_3: Damage = |d| flip(&d.join(shard(3)));
        let remove_2: Damage = |d| fs::remove_file(d.join(shard(2))).expect("remove");
        let flip_2: Damage = |d| flip(&d.join(shard(2)));
        let none: Damage = |_| {};
        let cases: [Case<'_>; 5] = [
            (
                "usable",
                &[flip_1],
                &[none],
                &[],
                &[],
                VerifyResult::Healthy,
            ),
            (
                "corrupt",
                &[flip_3],
                &[flip_3],
                &[3],
                &[],
                VerifyResult::Damaged,
            ),
            (
                "missing",
                &[remove_2],
                &[remove_2],
                &[],
                &[2],
                VerifyResult::Degraded,
            ),
            (
                "mixed",
                &[remove_2, flip_3],
                &[remove_2, flip_3],
                &[3],
                &[2],
                VerifyResult::Damaged,
            ),
            (
                "present-outranks-absent",
                &[remove_2],
                &[flip_2],
                &[2],
                &[],
                VerifyResult::Damaged,
            ),
        ];
        for (name, damage_a, damage_b, failed, missing, result) in cases {
            let a = clone_dir(&set, &format!("{name}-a"));
            let b = clone_dir(&set, &format!("{name}-b"));
            damage_a.iter().for_each(|damage| damage(&a));
            damage_b.iter().for_each(|damage| damage(&b));
            let dirs = [a, b];
            let (restored, _) = select(&plain(), &set, &dirs, false);
            assert_eq!(restored.failed, failed, "{name}: failed");
            assert_eq!(restored.missing, missing, "{name}: missing");
            let (outcome, _) = verify(&set, &dirs);
            let outcome = outcome.expect("a report");
            assert_verify_slot_classes(&restored, &outcome);
            assert_eq!(outcome.report.result, result, "{name}");
            assert_eq!(
                matches!(outcome.error, Some(Error::Damaged)),
                !failed.is_empty(),
                "{name}"
            );
            let out = format!("{name}.bin");
            restore(&set, &dirs, &out).0.expect("restore");
            assert_payload(&set, &out);
        }
    }

    // TestSlotRottenEverywhereListedOnce: a slot that is rotten in each
    // directory is in the failed list one time, with one line for each copy.
    #[test]
    fn test_slot_rotten_everywhere_listed_once() {
        let set = Copied::new(SET);
        let a = clone_dir(&set, "a");
        let b = clone_dir(&set, "b");
        flip(&a.join(shard(2)));
        flip(&b.join(shard(2)));
        let dirs = [a.clone(), b.clone()];
        let lines = format!(
            "failed digest at index 2: {}\nfailed digest at index 2: {}\n",
            a.join(shard(2)).display(),
            b.join(shard(2)).display()
        );
        let (restored, status) = select(&plain(), &set, &dirs, false);
        assert_eq!(restored.failed, [2]);
        assert_eq!(status, lines);
        let (outcome, status) = verify(&set, &dirs);
        let outcome = outcome.expect("a report");
        assert!(matches!(outcome.error, Some(Error::Damaged)));
        assert_eq!(outcome.report.shards[2].state, ShardState::Corrupt);
        assert_verify_slot_classes(&restored, &outcome);
        assert_eq!(status, lines);
    }

    // TestScatteredRestoreMatchesGathered: each distribution restores the same
    // bytes, and verify is healthy.
    #[test]
    fn test_scattered_restore_matches_gathered() {
        let set = Copied::new(SET);
        for d in [2, 3, 5] {
            let dirs = scatter(&set, d);
            let out = format!("scatter-{d}.bin");
            let (result, status) = restore(&set, &dirs, &out);
            result.unwrap_or_else(|error| panic!("d={d}: {error}"));
            assert_payload(&set, &out);
            assert_eq!(
                status,
                format!("restored 4096 bytes to {}\n", set.dir.join(&out).display())
            );
            let (restored, _) = select(&plain(), &set, &dirs, false);
            assert_eq!(restored.have, N, "d={d}");
            let (outcome, status) = verify(&set, &dirs);
            let outcome = outcome.expect("a report");
            assert_verify_slot_classes(&restored, &outcome);
            assert_eq!(outcome.report.result, VerifyResult::Healthy, "d={d}");
            assert!(status.is_empty(), "d={d}: {status}");
        }
    }

    // TestRejectedCandidateNotRetained: a directory of rotten copies first, then
    // the scatter. Each rotten copy has a line, and each slot is rescued.
    #[test]
    fn test_rejected_candidate_not_retained() {
        let set = Copied::new(SET);
        let rot = clone_dir(&set, "rot");
        (0..N).for_each(|i| flip(&rot.join(shard(i))));
        let dirs: Vec<PathBuf> = std::iter::once(rot).chain(scatter(&set, 2)).collect();
        let (result, status) = restore(&set, &dirs, "out.bin");
        result.expect("restore");
        assert_payload(&set, "out.bin");
        assert_eq!(status.matches("failed digest at index").count(), N);
        let (restored, _) = select(&plain(), &set, &dirs, false);
        assert!(restored.failed.is_empty());
        let (outcome, _) = verify(&set, &dirs);
        let outcome = outcome.expect("a report");
        assert!(outcome.error.is_none());
        assert_verify_slot_classes(&restored, &outcome);
    }

    /// The path, the mode, the size and the bytes of each entry under `root`.
    fn snapshot(root: &Path) -> Vec<(PathBuf, u32, Vec<u8>)> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(path) = stack.pop() {
            let meta = fs::symlink_metadata(&path).expect("stat");
            let bytes = if meta.is_file() {
                read(&path)
            } else {
                Vec::new()
            };
            out.push((path.clone(), meta.permissions().mode(), bytes));
            if meta.is_dir() {
                for entry in fs::read_dir(&path).expect("read a directory") {
                    stack.push(entry.expect("an entry").path());
                }
            }
        }
        out.sort();
        out
    }

    // TestInDirsUnchanged: restore and verify change no -in directory.
    #[test]
    fn test_in_dirs_unchanged() {
        let set = Copied::new(SET);
        let dirs = scatter(&set, 3);
        let before: Vec<_> = dirs.iter().map(|d| snapshot(d)).collect();
        restore(&set, &dirs, "out.bin").0.expect("restore");
        let after: Vec<_> = dirs.iter().map(|d| snapshot(d)).collect();
        assert_eq!(after, before, "restore");
        verify(&set, &dirs).0.expect("verify");
        let after: Vec<_> = dirs.iter().map(|d| snapshot(d)).collect();
        assert_eq!(after, before, "verify");
    }

    // TestFiveDirsTwoEmptied: five directories, two of them empty.
    #[test]
    fn test_five_dirs_two_emptied() {
        let set = Copied::new(SET);
        let dirs = scatter(&set, 5);
        for dir in [&dirs[1], &dirs[4]] {
            fs::remove_dir_all(dir).expect("remove");
            fs::create_dir(dir).expect("mkdir");
        }
        restore(&set, &dirs, "out.bin").0.expect("restore");
        assert_payload(&set, "out.bin");
        let (restored, _) = select(&plain(), &set, &dirs, false);
        assert_eq!(restored.have, 3);
        assert_eq!(restored.missing, [1, 4]);
        assert!(restored.failed.is_empty());
        let (outcome, _) = verify(&set, &dirs);
        let outcome = outcome.expect("a report");
        assert_verify_slot_classes(&restored, &outcome);
        assert_eq!(outcome.report.result, VerifyResult::Degraded);
    }

    // TestSlotRescuedByLaterDirectory: a later directory fills a slot that the
    // first directory rejected, a FIFO or a wrong digest. Each command names the
    // rejected copy.
    #[test]
    fn test_slot_rescued_by_later_directory() {
        let set = Copied::new(SET);
        let mut sockets = Vec::new();
        for (name, line) in [
            ("fifo", "unusable shard at index 2"),
            ("digest", "failed digest at index 2"),
        ] {
            let a = clone_dir(&set, &format!("{name}-a"));
            let b = clone_dir(&set, &format!("{name}-b"));
            if name == "fifo" {
                sockets.push(not_regular(&a, 2));
            } else {
                flip(&a.join(shard(2)));
            }
            let dirs = [a.clone(), b];
            let want = format!("{line}: {}\n", a.join(shard(2)).display());
            let out = format!("{name}.bin");
            let (result, status) = restore(&set, &dirs, &out);
            result.expect("restore");
            assert_payload(&set, &out);
            assert!(status.starts_with(&want), "{name}: {status}");
            let (restored, _) = select(&plain(), &set, &dirs, false);
            assert!(restored.failed.is_empty(), "{name}");
            let (outcome, status) = verify(&set, &dirs);
            let outcome = outcome.expect("a report");
            assert!(outcome.error.is_none(), "{name}");
            assert_verify_slot_classes(&restored, &outcome);
            assert_eq!(status, want, "{name}");
        }
    }

    // TestDuplicateDirsAreSingleDirectoryBehaviour: the spellings of one
    // directory give the output of one directory, and the lines keep the order
    // of the reasons (unusable, then digest), not the index order.
    #[test]
    fn test_duplicate_dirs_are_single_directory_behaviour() {
        let set = Copied::new(SET);
        let src = set.shards();
        flip(&src.join(shard(2)));
        let _socket = not_regular(&src, 3);
        let (one_result, one) = restore(&set, std::slice::from_ref(&src), "a.bin");
        one_result.expect("restore");
        let (single, _) = select(&plain(), &set, std::slice::from_ref(&src), false);
        assert_eq!(single.failed, [3, 2]);
        let mut slash = src.clone().into_os_string();
        slash.push("/");
        let dup = [src.clone(), PathBuf::from(slash), src.join(".")];
        let (dup_result, many) = restore(&set, &dup, "b.bin");
        dup_result.expect("restore");
        let (shards, _) = select(&plain(), &set, &dup, false);
        assert_eq!(shards.failed, [3, 2]);
        let a = one.replace(&set.dir.join("a.bin").display().to_string(), "@OUT");
        let c = many.replace(&set.dir.join("b.bin").display().to_string(), "@OUT");
        assert_eq!(c, a);
        assert_eq!(
            a,
            "unusable shard at index 3\nfailed digest at index 2\nrestored 4096 bytes to @OUT\n"
        );
    }

    /// A session that records the indices of the slots that the
    /// reconstruction gets: the kept shards.
    fn observed(keep_every_shard: bool) -> (Session, Rc<RefCell<Vec<usize>>>) {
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
            keep_every_shard,
            ..Deps::default()
        };
        (Session::with_deps(Cancel::default(), deps), kept)
    }

    // A data shard with a wrong digest in the first directory and a good copy
    // in the second: the second copy is kept, and its bytes go to the
    // reconstruction.
    #[test]
    fn test_good_copy_in_the_second_directory_is_kept() {
        let set = Copied::new(SET);
        let a = clone_dir(&set, "a");
        let b = clone_dir(&set, "b");
        flip(&a.join(shard(0)));
        let good = read(&b.join(shard(0)));
        let bytes = Rc::new(RefCell::new(None));
        let seen = Rc::clone(&bytes);
        let deps = Deps {
            at_reconstruct: Some(Box::new(move |slots| {
                *seen.borrow_mut() = slots[0].clone();
            })),
            ..Deps::default()
        };
        let session = Session::with_deps(Cancel::default(), deps);
        let mut status = Vec::new();
        session
            .restore(
                &restore_options(&set, &[a.clone(), b], "out.bin"),
                &mut status,
            )
            .expect("restore");
        assert!(
            bytes.borrow().as_ref() == Some(&good),
            "slot 0 is not the copy of b"
        );
        assert_payload(&set, "out.bin");
        assert_eq!(
            String::from_utf8(status).expect("UTF-8"),
            format!(
                "failed digest at index 0: {}\nrestored 4096 bytes to {}\n",
                a.join(shard(0)).display(),
                set.dir.join("out.bin").display()
            )
        );
    }

    // ADR 0011: restore stops at the first usable copy of a slot and opens no
    // later directory for it. verify opens each copy.
    #[test]
    fn test_restore_stops_and_verify_scans() {
        let set = Copied::new(SET);
        let a = clone_dir(&set, "a");
        let b = clone_dir(&set, "b");
        let opened = Rc::new(RefCell::new(Vec::new()));
        let session = |opened: &Rc<RefCell<Vec<PathBuf>>>| {
            let seen = Rc::clone(opened);
            Session::with_deps(
                Cancel::default(),
                Deps {
                    at_load_shard: Some(Box::new(move |path| {
                        seen.borrow_mut().push(path.to_path_buf())
                    })),
                    ..Deps::default()
                },
            )
        };
        let dirs = [a.clone(), b.clone()];
        session(&opened)
            .restore(&restore_options(&set, &dirs, "out.bin"), &mut Vec::new())
            .expect("restore");
        let want: Vec<PathBuf> = (0..N).map(|i| a.join(shard(i))).collect();
        assert_eq!(*opened.borrow(), want, "restore");
        opened.borrow_mut().clear();
        let options = VerifyOptions {
            identity_paths: vec![set.identity()],
            in_dirs: dirs.to_vec(),
        };
        session(&opened)
            .verify(&options, &mut Vec::new())
            .expect("verify");
        let want: Vec<PathBuf> = (0..N)
            .flat_map(|i| [a.join(shard(i)), b.join(shard(i))])
            .collect();
        assert_eq!(*opened.borrow(), want, "verify");
    }

    // A full scan reports each bad copy: a corrupt copy and a short copy behind
    // a good copy are invisible to restore and named by verify, in the two-phase
    // order. The report is healthy.
    #[test]
    fn test_full_scan_reports_each_bad_copy() {
        let set = Copied::new(SET);
        let a = clone_dir(&set, "a");
        let b = clone_dir(&set, "b");
        let c = clone_dir(&set, "c");
        flip(&b.join(shard(4)));
        flip(&c.join(shard(1)));
        fs::write(b.join(shard(0)), b"short").expect("write");
        let dirs = [a, b.clone(), c.clone()];
        let (result, status) = restore(&set, &dirs, "out.bin");
        result.expect("restore");
        assert_eq!(
            status,
            format!(
                "restored 4096 bytes to {}\n",
                set.dir.join("out.bin").display()
            )
        );
        let (outcome, status) = verify(&set, &dirs);
        let outcome = outcome.expect("a report");
        assert_eq!(outcome.report.result, VerifyResult::Healthy);
        assert!(outcome.error.is_none());
        assert_eq!(
            status,
            format!(
                "unusable shard at index 0: {}\nfailed digest at index 1: {}\n\
                 failed digest at index 4: {}\n",
                b.join(shard(0)).display(),
                c.join(shard(1)).display(),
                b.join(shard(4)).display()
            )
        );
    }

    /// The state of one copy of a slot in [`test_kept_shards_never_above_k`].
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Slot {
        Present,
        Absent,
        /// A changed byte at an even index, a short file at an odd index.
        Damaged,
    }

    /// The slot states of pattern `number` in base 3, for `count` copies.
    fn pattern_of(mut number: usize, count: usize) -> Vec<Slot> {
        (0..count)
            .map(|_| {
                let slot = [Slot::Present, Slot::Absent, Slot::Damaged][number % 3];
                number /= 3;
                slot
            })
            .collect()
    }

    // I-12 across directories: for each pattern of two directories of the
    // (1, 2) and (2, 3) fixtures, the restore and the verify selection keep at
    // most k shards. Their counts, lists and stderr equal those of a pass that
    // keeps each first usable copy. restore and verify give the same slot
    // classes, the verify stderr has each restore line, and a pattern with k
    // usable slots restores the payload.
    #[test]
    fn test_kept_shards_never_above_k() {
        for (k, n) in [(1usize, 2usize), (2, 3)] {
            let set = Copied::new(&format!("geometry/{k}-{n}"));
            let manifest = read(&set.shards().join("manifest.age"));
            let shards: Vec<Vec<u8>> = (0..n).map(|i| read(&set.shard(i))).collect();
            let dirs = [set.dir.join("a"), set.dir.join("b")];
            for number in 0..3usize.pow(2 * n as u32) {
                let pattern = pattern_of(number, 2 * n);
                for (d, dir) in dirs.iter().enumerate() {
                    let _ = fs::remove_dir_all(dir);
                    fs::create_dir(dir).expect("mkdir");
                    fs::write(dir.join("manifest.age"), &manifest).expect("write");
                    for (index, bytes) in shards.iter().enumerate() {
                        let path = dir.join(shard(index));
                        match pattern[d * n + index] {
                            Slot::Present => fs::write(&path, bytes),
                            Slot::Absent => Ok(()),
                            Slot::Damaged if index % 2 == 0 => {
                                let mut bad = bytes.clone();
                                bad[0] ^= 1;
                                fs::write(&path, bad)
                            }
                            Slot::Damaged => fs::write(&path, &bytes[1..]),
                        }
                        .expect("write a shard");
                    }
                }
                let name = format!("{k}-{n} pattern {number}");
                let mut want_restore = String::new();
                let mut want_verify = String::new();
                let mut unusable = (String::new(), String::new());
                for index in 0..n {
                    let mut good = false;
                    for (d, dir) in dirs.iter().enumerate() {
                        let state = pattern[d * n + index];
                        if state != Slot::Damaged {
                            good |= state == Slot::Present;
                            continue;
                        }
                        let line = if index % 2 == 0 {
                            "failed digest at index"
                        } else {
                            "unusable shard at index"
                        };
                        let line =
                            format!("{line} {index}: {}\n", dir.join(shard(index)).display());
                        let short = index % 2 == 1;
                        let (r, v) = if short {
                            (&mut unusable.0, &mut unusable.1)
                        } else {
                            (&mut want_restore, &mut want_verify)
                        };
                        if !good {
                            r.push_str(&line);
                        }
                        v.push_str(&line);
                    }
                }
                let want_restore = format!("{}{want_restore}", unusable.0);
                let want_verify = format!("{}{want_verify}", unusable.1);
                let (restored, status) = select(&plain(), &set, &dirs, false);
                assert_eq!(status, want_restore, "{name}: restore stderr");
                let (scanned, status) = select(&plain(), &set, &dirs, true);
                assert_eq!(status, want_verify, "{name}: verify stderr");
                for (scan_all, shards) in [(false, &restored), (true, &scanned)] {
                    let held = shards.slots.iter().filter(|s| s.is_some()).count();
                    assert!(held <= k, "{name}: {held} shards held");
                    let (every, every_status) = select(&observed(true).0, &set, &dirs, scan_all);
                    assert_eq!(shards.have, every.have, "{name}: have");
                    assert_eq!(shards.failed, every.failed, "{name}: failed");
                    assert_eq!(shards.missing, every.missing, "{name}: missing");
                    let (_, status) = select(&plain(), &set, &dirs, scan_all);
                    assert_eq!(status, every_status, "{name}: stderr");
                }
                assert_eq!(
                    (restored.have, &restored.failed, &restored.missing),
                    (scanned.have, &scanned.failed, &scanned.missing),
                    "{name}: restore and verify"
                );
                if restored.have < k {
                    continue;
                }
                let held = restored.slots.iter().filter(|s| s.is_some()).count();
                assert_eq!(held, k, "{name}: {held} shards held");
                let (session, kept) = observed(false);
                let mut options = set.options();
                options.in_dirs = dirs.to_vec();
                let _ = fs::remove_file(set.out());
                session
                    .restore(&options, &mut Vec::new())
                    .unwrap_or_else(|error| panic!("{name}: {error}"));
                assert_eq!(kept.borrow().len(), k, "{name}: kept");
                let (len, digest) = set.payload();
                let bytes = read(&set.out());
                assert_eq!((bytes.len(), sha256_hex(&bytes)), (len, digest), "{name}");
            }
        }
    }

    // A slot that the first directory lacks and the second holds is kept from
    // the second directory: across directories the parity rule keeps only the
    // parity shards that replace lost data shards.
    #[test]
    fn test_parity_is_kept_only_for_lost_data_across_directories() {
        let set = Copied::new("geometry/3-5");
        let a = set.dir.join("a");
        let b = set.dir.join("b");
        fs::create_dir(&a).expect("mkdir");
        fs::create_dir(&b).expect("mkdir");
        copy_file(&set.shards().join("manifest.age"), &a.join("manifest.age"));
        // a: shard 1, 3, 4. b: shard 2, 3, 4. Shard 0 is lost.
        for index in [1, 3, 4] {
            copy_file(&set.shard(index), &a.join(shard(index)));
        }
        for index in [2, 3, 4] {
            copy_file(&set.shard(index), &b.join(shard(index)));
        }
        for scan_all in [false, true] {
            let (shards, _) = select(&plain(), &set, &[a.clone(), b.clone()], scan_all);
            let kept: Vec<usize> = (0..5).filter(|&i| shards.slots[i].is_some()).collect();
            assert_eq!(kept, [1, 2, 3], "scan_all={scan_all}");
            assert_eq!(shards.have, 4);
            assert_eq!(shards.missing, [0]);
        }
    }

    // A signal in the decrypt of the second manifest copy, after the first
    // copy authenticated: the run stops with one line, the cancel of that
    // copy. The cancel is never a note of a failed copy, and no shard is
    // read.
    #[test]
    fn test_cancel_between_two_manifests_gives_one_line() {
        let set = Copied::new(SET);
        let a = set.shards();
        let b = empty_dir(&set, "b");
        let b_man = b.join("manifest.age");
        reseal(&set.identity(), &a.join("manifest.age"), &b_man);
        let dirs = [a, b];
        for command in ["restore", "verify"] {
            let flag = Arc::new(AtomicBool::new(false));
            let raise = Arc::clone(&flag);
            let loads = Rc::new(Cell::new(0));
            let seen = Rc::clone(&loads);
            let deps = Deps {
                before_manifest_open: Some(Box::new(move |n| {
                    if n == 2 {
                        raise.store(true, Ordering::SeqCst);
                    }
                })),
                at_load_shard: Some(Box::new(move |_| seen.set(seen.get() + 1))),
                ..Deps::default()
            };
            let session = Session::with_deps(Cancel::new(flag), deps);
            let mut status = Vec::new();
            let error = if command == "restore" {
                session
                    .restore(&restore_options(&set, &dirs, "out.bin"), &mut status)
                    .expect_err("canceled")
            } else {
                let options = VerifyOptions {
                    identity_paths: vec![set.identity()],
                    in_dirs: dirs.to_vec(),
                };
                session.verify(&options, &mut status).expect_err("canceled")
            };
            assert_eq!(
                error.to_string(),
                format!("context canceled: {}", b_man.display()),
                "{command}"
            );
            assert_eq!(
                String::from_utf8(status).expect("UTF-8"),
                "",
                "{command}: stderr"
            );
            assert_eq!(decrypts(&session), 2, "{command}");
            assert_eq!(loads.get(), 0, "{command}: a shard was opened");
            assert_no_out(&set, "out.bin");
        }
    }

    // Go order: if no manifest read succeeds, the first read error is the
    // error, before the identity files are read.
    #[test]
    fn test_unreadable_manifests_come_before_identity_load() {
        let set = Copied::new(SET);
        let dirs: Vec<PathBuf> = ["a", "b"]
            .iter()
            .map(|name| {
                let dir = clone_dir(&set, name);
                fs::remove_file(dir.join("manifest.age")).expect("remove");
                fs::create_dir(dir.join("manifest.age")).expect("mkdir");
                dir
            })
            .collect();
        let mut options = restore_options(&set, &dirs, "out.bin");
        options.identity_paths = vec![set.dir.join("nope.txt")];
        let mut status = Vec::new();
        let error = plain()
            .restore(&options, &mut status)
            .expect_err("no manifest read");
        assert!(matches!(error, Error::ManifestNotRegular(_)), "{error:?}");
        assert_eq!(
            error.to_string(),
            format!(
                "manifest.age is not a regular file: {}",
                dirs[0].join("manifest.age").display()
            )
        );
        assert!(status.is_empty());
        assert_no_out(&set, "out.bin");
    }

    // The failed list groups a slot by the reason of its first rejected
    // copy in -in order, not its last: slot 2 fails its digest in a and is
    // short in b, slot 3 is short in a and fails its digest in b. Go gives
    // the unusable group [3], then the digest group [2].
    #[test]
    fn test_failed_reason_is_the_first_rejected_copy() {
        let set = Copied::new(SET);
        let a = clone_dir(&set, "a");
        let b = clone_dir(&set, "b");
        flip(&a.join(shard(2)));
        fs::write(b.join(shard(2)), b"short").expect("write");
        fs::write(a.join(shard(3)), b"short").expect("write");
        flip(&b.join(shard(3)));
        let dirs = [a.clone(), b.clone()];
        let lines = format!(
            "unusable shard at index 2: {}\nunusable shard at index 3: {}\n\
             failed digest at index 2: {}\nfailed digest at index 3: {}\n",
            b.join(shard(2)).display(),
            a.join(shard(3)).display(),
            a.join(shard(2)).display(),
            b.join(shard(3)).display()
        );
        for scan_all in [false, true] {
            let (shards, status) = select(&plain(), &set, &dirs, scan_all);
            assert_eq!(shards.failed, [3, 2], "scan_all={scan_all}");
            assert_eq!(status, lines, "scan_all={scan_all}");
        }
    }

    /// The error of a manifest decrypt whose identity attempts gave
    /// `members`, as the set joins them.
    fn joined(members: Vec<envelope_crypt::Error>) -> envelope_manifest::Error {
        envelope_manifest::Error::other(envelope_key::Error::Joined(
            members
                .into_iter()
                .map(envelope_key::Error::Crypt)
                .collect(),
        ))
    }

    // A cancel between two identity attempts: the set joins the wrong
    // identity of the first attempt and the cancel. The run gives only the
    // cancel, with the manifest path, as for a cancel before the first
    // attempt. Each other error is not a cancel.
    #[test]
    fn test_cancel_keeps_only_the_cancel_member() {
        use envelope_crypt::Error::{Canceled, WrongIdentity};
        let path = Path::new("b/manifest.age");
        for members in [vec![Canceled], vec![WrongIdentity, Canceled]] {
            let error = super::super::canceled(joined(members), path).expect("a cancel");
            assert!(matches!(&error, Error::Manifest { .. }), "{error:?}");
            assert_eq!(error.to_string(), "context canceled: b/manifest.age");
        }
        let other =
            super::super::canceled(joined(vec![WrongIdentity]), path).expect_err("not a cancel");
        assert!(crate::keys::is_wrong_identity(&other));
        assert!(matches!(
            super::super::canceled(envelope_manifest::Error::MacMismatch, path),
            Err(envelope_manifest::Error::MacMismatch)
        ));
    }
}

/// The results of a restore and of a verify of `dir` with `identity`, and
/// the number of shard loads of each run.
struct Runs {
    restore: Error,
    restore_status: String,
    restore_loads: usize,
    verify: Error,
    verify_status: Vec<u8>,
    verify_loads: usize,
}

/// A session with a hook that counts each shard load, and the counter.
fn counting() -> (Session, Rc<Cell<usize>>) {
    let loads = Rc::new(Cell::new(0));
    let counter = Rc::clone(&loads);
    let deps = Deps {
        at_load_shard: Some(Box::new(move |_| counter.set(counter.get() + 1))),
        ..Deps::default()
    };
    (Session::with_deps(Cancel::default(), deps), loads)
}

/// Runs a restore and a verify of `dir` with `identity`. Each run must fail.
/// A hook counts each shard load of each run.
fn restore_and_verify(identity: &Path, dir: &Path, out: &Path) -> Runs {
    let (session, restore_loads) = counting();
    let options = crate::RestoreOptions {
        identity_paths: vec![identity.to_path_buf()],
        in_dirs: vec![dir.to_path_buf()],
        out_path: out.to_path_buf(),
    };
    let mut status = Vec::new();
    let restore = session.restore(&options, &mut status).expect_err("restore");
    let restore_status = String::from_utf8(status).expect("UTF-8");

    let (session, verify_loads) = counting();
    let options = crate::VerifyOptions {
        identity_paths: vec![identity.to_path_buf()],
        in_dirs: vec![dir.to_path_buf()],
    };
    let mut verify_status = Vec::new();
    let verify = session
        .verify(&options, &mut verify_status)
        .expect_err("verify");
    Runs {
        restore,
        restore_status,
        restore_loads: restore_loads.get(),
        verify,
        verify_status,
        verify_loads: verify_loads.get(),
    }
}

/// Asserts that the restore and the verify of `runs` gave `want`, loaded no
/// shard, wrote no status and wrote no output file.
#[track_caller]
fn assert_refused_before_the_shards(runs: &Runs, want: &str, out: &Path) {
    assert_eq!(runs.restore.to_string(), want);
    assert_eq!(runs.verify.to_string(), want);
    assert!(
        matches!(runs.restore, Error::Manifest { .. }),
        "{:?}",
        runs.restore
    );
    assert_eq!(runs.restore_loads, 0, "restore loaded a shard");
    assert_eq!(runs.verify_loads, 0, "verify loaded a shard");
    assert_eq!(runs.restore_status, "");
    assert!(runs.verify_status.is_empty());
    assert!(!out.exists());
    let mut partial = out.as_os_str().to_owned();
    partial.push(".partial");
    assert!(!Path::new(&partial).exists());
}

// The Go-written v2 set with one bare identity of its recipients and no
// bundle: Go KeyIDFor gives ErrNoPin. The text names the manifest. No shard
// is loaded and no file is written.
#[test]
fn test_v2_manifest_with_a_bare_identity_gives_the_go_no_pin_text() {
    let fixture = crate::tests::kit::fixture("v2-native");
    let dir = TempDir::new();
    let data = fs::read_to_string(fixture.join("a.identity.bech32data")).expect("read");
    let identity = dir.join("a.txt");
    let prefix = format!("{}{}", "AGE-SECRET-KEY-", 1);
    fs::write(&identity, format!("{prefix}{}\n", data.trim_end())).expect("write");
    let out = dir.join("out.bin");

    let runs = restore_and_verify(&identity, &fixture, &out);
    let want = format!(
        "no identity bundle in this run; create one with envelope bind: {}",
        envelope_filetxn::join(&fixture, MANIFEST_NAME).display()
    );
    assert_refused_before_the_shards(&runs, &want, &out);
}

// A v2 body with the scalar source passes the check of the known source.
// Then Go KeyIDFor(2, 0) gives errMACSourceUnsupported. No shard is loaded
// and no file is written.
#[test]
fn test_v2_manifest_with_the_scalar_source_gives_the_go_text() {
    let set = Copied::new("geometry/3-5");
    let keys = crate::keys::load_set(
        &[set.identity()],
        &Cancel::default(),
        Feature::RestoreBundle,
    )
    .expect("load");
    let recipients = envelope_key::new_recipient_set(&keys.identities()[0]).expect("recipients");
    let digest = format!("\"{}\"", "A".repeat(43) + "=");
    let body = format!(
        concat!(
            r#"{{"version":2,"mac_source":0,"mac_key_id":"IiIiIiIiIiIiIiIiIiIiIg==","#,
            r#""k":3,"n":5,"ciphertext_len":3,"stripe_len":1,"digests":[{d},{d},{d},{d},{d}],"#,
            r#""mac":"{m}"}}"#
        ),
        d = digest,
        m = "A".repeat(43) + "="
    );
    // The hook counts the loads of a restore of the v1 set.
    let (session, loads) = counting();
    let mut status = Vec::new();
    let mut options = set.options();
    options.out_path = set.dir.join("v1.bin");
    session.restore(&options, &mut status).expect("restore v1");
    assert!(loads.get() >= 3, "loads {}", loads.get());

    let manifest = set.shards().join(MANIFEST_NAME);
    fs::write(
        &manifest,
        recipients.encrypt_bytes(body.as_bytes()).expect("encrypt"),
    )
    .expect("write the manifest");

    let runs = restore_and_verify(&set.identity(), &set.shards(), &set.out());
    let want = format!(
        "manifest MAC source is not supported: {}",
        manifest.display()
    );
    assert_refused_before_the_shards(&runs, &want, &set.out());
}
