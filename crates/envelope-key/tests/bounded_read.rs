//! The port of `TestNoOSReadFileInKeyOrPipeline`: the production code of
//! `envelope-key` and `envelope-pipeline` reads an identity file only with
//! the bounded read of `IdentityFile::read`. No production line calls a read
//! of a full file with no limit.

use std::fs;
use std::path::{Path, PathBuf};

/// The calls that read a full file or stream with no limit, and the paths
/// that name `std::fs::read`.
const UNBOUNDED: [&str; 6] = [
    "read_to_end",
    "read_to_string",
    "fs::read(",
    "fs::read,",
    "fs::read}",
    "fs::read;",
];

/// Gives each `.rs` file under `dir`, at each depth.
fn rust_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).expect("read the source directory") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            files.extend(rust_files(&path));
        } else if path.extension().is_some_and(|e| e == "rs") {
            files.push(path);
        }
    }
    files
}

/// Gives the production part of a source file: the text before the first
/// `#[cfg(test)]`. A file named `tests.rs` is test code only.
fn production_part(path: &Path) -> String {
    if path.file_name().is_some_and(|n| n == "tests.rs") {
        return String::new();
    }
    let text = fs::read_to_string(path).expect("read the source file");
    match text.find("#[cfg(test)]") {
        Some(at) => text[..at].to_owned(),
        None => text,
    }
}

/// Gives each unbounded read in the production part of each file under
/// `dirs`. Spaces are removed first, so that `fs :: read (` also matches.
fn findings(dirs: &[PathBuf]) -> Vec<String> {
    let mut found = Vec::new();
    for dir in dirs {
        for file in rust_files(dir) {
            let code: String = production_part(&file)
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            for needle in UNBOUNDED {
                if code.contains(needle) {
                    found.push(format!("{}: {needle}", file.display()));
                }
            }
            // A `use` of std::fs that names `read` in a group.
            for group in code.split("usestd::fs::{").skip(1) {
                let group = group.split('}').next().unwrap_or("");
                if group
                    .split(',')
                    .any(|item| item == "read" || item.starts_with("readas"))
                {
                    found.push(format!("{}: use of std::fs::read", file.display()));
                }
            }
        }
    }
    found
}

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

#[test]
fn test_no_unbounded_read_in_key_or_pipeline() {
    let dirs = [
        crates_dir().join("envelope-key/src"),
        crates_dir().join("envelope-pipeline/src"),
    ];
    let found = findings(&dirs);
    assert!(found.is_empty(), "unbounded reads: {found:#?}");
}

#[test]
fn test_the_gate_finds_each_form() {
    let dir = std::env::temp_dir().join(format!("envelope-key-gate-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("sub")).expect("mkdir");
    let cases = [
        "let a = std::fs::read(p);",
        "let a = fs :: read (p);",
        "f.read_to_end(&mut v);",
        "let s = std::io::read_to_string(f);",
        "use std::fs::{File, read};",
        "use std::fs::{read as slurp};",
    ];
    for (i, case) in cases.iter().enumerate() {
        fs::write(dir.join("sub").join(format!("c{i}.rs")), case).expect("write");
    }
    // Test code is not production code.
    fs::write(dir.join("tests.rs"), "fs::read(p);").expect("write");
    fs::write(dir.join("t.rs"), "fn a() {}\n#[cfg(test)]\nfs::read(p);").expect("write");
    let found = findings(std::slice::from_ref(&dir));
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(found.len(), cases.len(), "{found:#?}");
}
