//! Helpers that the script tests share.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

/// A new directory under the temporary directory. Drop removes it.
pub struct ScratchDir {
    root: PathBuf,
}

impl ScratchDir {
    /// Makes an empty directory with a name that starts with `prefix`.
    pub fn new(prefix: &str) -> ScratchDir {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "{prefix}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        if root.exists() {
            fs::remove_dir_all(&root).expect("remove an old scratch directory");
        }
        fs::create_dir_all(&root).expect("create the scratch directory");
        ScratchDir { root }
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
