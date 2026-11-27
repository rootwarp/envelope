//! The manifest read and the selection pass of one directory.

use std::fs;
use std::os::unix::fs::PermissionsExt;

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
