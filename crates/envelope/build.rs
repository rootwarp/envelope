//! Makes the version constants of `envelope -version` from `Cargo.lock`.
//!
//! The script writes `pins.rs` in `OUT_DIR`. The file defines `PINS`: the
//! version of each primitive crate (architecture AD-2) that `Cargo.lock`
//! records. A build script must not start a process (AD-13), so the script
//! reads the lock file and does not run `cargo metadata`.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

#[path = "src/lockfile.rs"]
mod lockfile;

/// The lock file of the workspace, from the directory of this package.
const LOCK_FILE: &str = "../../Cargo.lock";

fn main() {
    println!("cargo::rerun-if-changed={LOCK_FILE}");
    println!("cargo::rerun-if-changed=src/lockfile.rs");

    let manifest_dir = env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR");
    let lock_path = PathBuf::from(manifest_dir).join(LOCK_FILE);
    // Without the lock file, -version cannot be true. Thus, the build fails.
    let lock = fs::read_to_string(&lock_path)
        .unwrap_or_else(|error| panic!("read {}: {error}", lock_path.display()));

    let mut source = String::from(
        "/// The primitive crates in `Cargo.lock` and their versions, from `build.rs`.\n\
         const PINS: &[(&str, &str)] = &[\n",
    );
    for (name, version) in lockfile::pins(&lock, lockfile::PRIMITIVE_CRATES) {
        writeln!(source, "    ({name:?}, {version:?}),").expect("write to a String");
    }
    source.push_str("];\n");

    let out_dir = env::var_os("OUT_DIR").expect("cargo sets OUT_DIR");
    let out_path = PathBuf::from(out_dir).join("pins.rs");
    fs::write(&out_path, source)
        .unwrap_or_else(|error| panic!("write {}: {error}", out_path.display()));
}
