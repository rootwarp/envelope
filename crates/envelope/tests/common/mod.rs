//! Helpers that the script tests share.

use std::fs;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::{self, ErrorKind};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// The number of names that [`ScratchDir::new`] tries.
const ATTEMPTS: usize = 16;

/// A new directory under the temporary directory. Drop removes it.
///
/// Some tests put the directory in `PATH` and run its files. Thus, the
/// directory has mode 0700 and a random name, and it is never a directory
/// that existed before. Another user of a shared temporary directory cannot
/// put files in it.
pub struct ScratchDir {
    root: PathBuf,
}

impl ScratchDir {
    /// Makes an empty directory with the name `<prefix>-<16 hex digits>`.
    pub fn new(prefix: &str) -> ScratchDir {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        for _ in 0..ATTEMPTS {
            // The keys of RandomState come from the random source of the
            // operating system.
            let mut hasher = RandomState::new().build_hasher();
            hasher.write_u32(std::process::id());
            hasher.write_usize(NEXT.fetch_add(1, Ordering::Relaxed));
            let now = SystemTime::now().duration_since(UNIX_EPOCH);
            hasher.write_u128(now.map_or(0, |d| d.as_nanos()));
            let root = std::env::temp_dir().join(format!("{prefix}-{:016x}", hasher.finish()));
            match create_private_dir(&root) {
                Ok(()) => return ScratchDir { root },
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(error) => panic!("create the scratch directory {root:?}: {error}"),
            }
        }
        panic!("each of {ATTEMPTS} names of a scratch directory {prefix}-* exists");
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Writes `body` to the file at `relative`, and makes its parent directories.
    pub fn write(&self, relative: &str, body: &str) {
        let path = self.root.join(relative);
        fs::create_dir_all(path.parent().expect("a parent directory"))
            .expect("create the parent directory");
        fs::write(path, body).expect("write the file");
    }

    /// Copies the script `scripts/<name>` of this repository into the scratch
    /// directory, and gives the path of the copy.
    pub fn copy_script(&self, name: &str) -> PathBuf {
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../scripts")
            .join(name);
        let relative = format!("scripts/{name}");
        self.write(
            &relative,
            &fs::read_to_string(source).expect("read the script"),
        );
        self.root.join(relative)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Makes the directory `path` with mode 0700. An existing file or directory
/// at `path` is an error of the kind [`ErrorKind::AlreadyExists`].
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new().mode(0o700).create(path)
}
