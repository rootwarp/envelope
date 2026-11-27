//! `Dir`, `Clean` and `Join` of Go `path/filepath` for Unix, ported from
//! `src/internal/filepathlite/path.go` and `src/path/filepath/path_unix.go`
//! of go1.26.6.
//!
//! The notice of the source file, kept as BSD-3-Clause clause 1 requires:
//!
//! > Copyright 2024 The Go Authors. All rights reserved.
//! > Use of this source code is governed by a BSD-style
//! > license that can be found in the LICENSE file.
//!
//! The functions are a port of Go source. The Go licence (BSD-3-Clause)
//! applies to them, not the MIT licence of this repository. The full text of
//! the Go licence is in `crates/envelope-filetxn/src/GO-LICENSE`.
//!
//! The functions work on bytes, as the Go functions do. Thus a path that is
//! not UTF-8 keeps each byte.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

const SEPARATOR: u8 = b'/';

/// Gives the directory of `path`, as Go `filepath.Dir` does: all but the last
/// element, cleaned. The directory of `id.txt` is `.`, and the directory of
/// `/id.txt` is `/`.
///
/// The Go binary syncs this directory after it makes a file. The value is a
/// text operation. It does not follow a symbolic link.
pub fn dir(path: &Path) -> PathBuf {
    let bytes = path.as_os_str().as_bytes();
    let end = bytes
        .iter()
        .rposition(|&b| b == SEPARATOR)
        .map_or(0, |i| i + 1);
    PathBuf::from(OsStr::from_bytes(&clean(&bytes[..end])))
}

/// Joins `dir` and `name` with one separator and cleans the result, as Go
/// `filepath.Join(dir, name)` does on Unix. An empty element is ignored. Two
/// empty elements give an empty path.
///
/// The pipeline names each file of a shard directory with this function.
/// Thus `-in .` gives `manifest.age`, not `./manifest.age`, as in the Go
/// binary.
pub fn join(dir: &Path, name: &str) -> PathBuf {
    let dir = dir.as_os_str().as_bytes();
    let joined = match (dir.is_empty(), name.is_empty()) {
        (true, true) => return PathBuf::new(),
        (true, false) => clean(name.as_bytes()),
        (false, true) => clean(dir),
        (false, false) => clean(&[dir, b"/", name.as_bytes()].concat()),
    };
    PathBuf::from(OsStr::from_bytes(&joined))
}

/// Gives the shortest path that names the same file as `path` by text
/// operations only, as Go `filepath.Clean` does on Unix.
fn clean(path: &[u8]) -> Vec<u8> {
    if path.is_empty() {
        return b".".to_vec();
    }
    let rooted = path[0] == SEPARATOR;
    let n = path.len();
    let mut out: Vec<u8> = Vec::with_capacity(n);
    // r is the index of the next byte to read. dotdot is the index in out
    // where `..` must stop: the leading slash or a leading `../..` prefix.
    let (mut r, mut dotdot) = (0, 0);
    if rooted {
        out.push(SEPARATOR);
        (r, dotdot) = (1, 1);
    }
    let is_sep = |i: usize| i == n || path[i] == SEPARATOR;
    while r < n {
        if path[r] == SEPARATOR {
            // An empty element.
            r += 1;
        } else if path[r] == b'.' && is_sep(r + 1) {
            // A `.` element.
            r += 1;
        } else if path[r] == b'.' && path[r + 1] == b'.' && is_sep(r + 2) {
            // A `..` element: remove up to the last separator.
            r += 2;
            if out.len() > dotdot {
                out.pop();
                while out.len() > dotdot && out[out.len() - 1] != SEPARATOR {
                    out.pop();
                }
                // Go keeps the index at the separator and drops it.
                if out.len() > dotdot {
                    out.pop();
                }
            } else if !rooted {
                if !out.is_empty() {
                    out.push(SEPARATOR);
                }
                out.extend_from_slice(b"..");
                dotdot = out.len();
            }
        } else {
            // A real element. Add a separator if necessary.
            if (rooted && out.len() != 1) || (!rooted && !out.is_empty()) {
                out.push(SEPARATOR);
            }
            while r < n && path[r] != SEPARATOR {
                out.push(path[r]);
                r += 1;
            }
        }
    }
    if out.is_empty() {
        out.push(b'.');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean_str(path: &str) -> String {
        String::from_utf8(clean(path.as_bytes())).expect("UTF-8")
    }

    // The Unix cases of cleantests in src/path/filepath/path_test.go of
    // go1.26.6.
    #[test]
    fn test_clean_gives_the_go_result() {
        let cases = [
            ("abc", "abc"),
            ("abc/def", "abc/def"),
            ("a/b/c", "a/b/c"),
            (".", "."),
            ("..", ".."),
            ("../..", "../.."),
            ("../../abc", "../../abc"),
            ("/abc", "/abc"),
            ("/", "/"),
            ("", "."),
            ("abc/", "abc"),
            ("abc/def/", "abc/def"),
            ("a/b/c/", "a/b/c"),
            ("./", "."),
            ("../", ".."),
            ("../../", "../.."),
            ("/abc/", "/abc"),
            ("abc//def//ghi", "abc/def/ghi"),
            ("//abc", "/abc"),
            ("///abc", "/abc"),
            ("//abc//", "/abc"),
            ("abc//", "abc"),
            ("abc/./def", "abc/def"),
            ("/./abc/def", "/abc/def"),
            ("abc/.", "abc"),
            ("abc/def/ghi/../jkl", "abc/def/jkl"),
            ("abc/def/../ghi/../jkl", "abc/jkl"),
            ("abc/def/..", "abc"),
            ("abc/def/../..", "."),
            ("/abc/def/../..", "/"),
            ("abc/def/../../..", ".."),
            ("/abc/def/../../..", "/"),
            ("abc/def/../../../ghi/jkl/../../../mno", "../../mno"),
            ("/../abc", "/abc"),
            ("a/../b:/../../c", "../c"),
            ("abc/./../def", "def"),
            ("abc//./../def", "def"),
            ("abc/../../././../def", "../../def"),
        ];
        for (path, want) in cases {
            assert_eq!(clean_str(path), want, "{path:?}");
        }
    }

    // The Unix cases of dirtests in src/path/filepath/path_test.go of
    // go1.26.6.
    #[test]
    fn test_dir_gives_the_go_result() {
        let cases = [
            ("", "."),
            (".", "."),
            ("/.", "/"),
            ("/", "/"),
            ("/foo", "/"),
            ("x/", "x"),
            ("abc", "."),
            ("abc/def", "abc"),
            ("a/b/.x", "a/b"),
            ("a/b/c.", "a/b"),
            ("a/b/c.x", "a/b"),
            ("id.txt", "."),
            ("./id.txt", "."),
            ("dir//id.txt", "dir"),
        ];
        for (path, want) in cases {
            assert_eq!(dir(Path::new(path)), Path::new(want), "{path:?}");
        }
    }

    // The cases of jointests in src/path/filepath/path_test.go of go1.26.6
    // with two elements, and the shard names of the pipeline.
    #[test]
    fn test_join_gives_the_go_result() {
        let cases = [
            ("a", "b", "a/b"),
            ("a", "", "a"),
            ("", "b", "b"),
            ("/", "a", "/a"),
            ("/", "a/b", "/a/b"),
            ("/", "", "/"),
            ("//", "a", "/a"),
            ("/a", "b", "/a/b"),
            ("a/", "b", "a/b"),
            ("a/", "", "a"),
            ("", "", ""),
            (".", "manifest.age", "manifest.age"),
            ("./shards/", "shard-00", "shards/shard-00"),
            ("a,b", "manifest.age", "a,b/manifest.age"),
            ("shards ", "manifest.age", "shards /manifest.age"),
            ("../x/../y", "shard-01", "../y/shard-01"),
        ];
        for (dir, name, want) in cases {
            assert_eq!(
                join(Path::new(dir), name),
                Path::new(want),
                "{dir:?} {name:?}"
            );
        }
    }

    #[test]
    fn test_dir_keeps_bytes_that_are_not_utf8() {
        let path = OsStr::from_bytes(b"d\xff/id.txt");
        assert_eq!(dir(Path::new(path)).as_os_str().as_bytes(), b"d\xff");
    }
}
