//! The error of a failed call of the operating system, with the Go text.
//!
//! The Go binary prints a failed file operation as `*os.PathError`
//! (`<op> <path>: <errno text>`) or as `*os.LinkError`
//! (`<op> <old> <new>: <errno text>`). The errno text is the text of Go
//! `syscall.Errno.Error`, not the text of the C library.

use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::errno::ERRNO_TEXTS;

/// A failed call of the operating system on one path, or on two paths for a
/// rename.
///
/// [`OsError::render`] gives the Go text as bytes, because a path can hold
/// bytes that are not UTF-8 and the Go binary prints them as they are.
/// `Display` gives the same text with each such byte replaced.
#[derive(Debug)]
pub struct OsError {
    op: &'static str,
    path: PathBuf,
    new_path: Option<PathBuf>,
    source: io::Error,
}

impl OsError {
    /// The error of the call `op` on `path`, as Go `*os.PathError`.
    pub fn new(op: &'static str, path: impl Into<PathBuf>, source: io::Error) -> OsError {
        OsError {
            op,
            path: path.into(),
            new_path: None,
            source,
        }
    }

    /// The error of the call `op` from `old` to `new`, as Go `*os.LinkError`.
    pub fn link(
        op: &'static str,
        old: impl Into<PathBuf>,
        new: impl Into<PathBuf>,
        source: io::Error,
    ) -> OsError {
        OsError {
            op,
            path: old.into(),
            new_path: Some(new.into()),
            source,
        }
    }

    /// The name of the call, for example `open`.
    pub fn op(&self) -> &'static str {
        self.op
    }

    /// The path of the call. For a rename, the old path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The new path of a rename, or `None` for a call on one path.
    pub fn new_path(&self) -> Option<&Path> {
        self.new_path.as_deref()
    }

    /// The errno of the error, if it is an OS error.
    pub fn raw_os_error(&self) -> Option<i32> {
        self.source.raw_os_error()
    }

    /// The kind of the error.
    pub fn kind(&self) -> io::ErrorKind {
        self.source.kind()
    }

    /// The Go text of the error, as bytes.
    pub fn render(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(self.op.as_bytes());
        out.push(b' ');
        out.extend_from_slice(self.path.as_os_str().as_bytes());
        if let Some(new) = &self.new_path {
            out.push(b' ');
            out.extend_from_slice(new.as_os_str().as_bytes());
        }
        out.extend_from_slice(b": ");
        out.extend_from_slice(errno_text(&self.source).as_bytes());
        out
    }
}

impl fmt::Display for OsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_lossy(f, &self.render())
    }
}

impl std::error::Error for OsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Writes `bytes` to `f`. Each byte sequence that is not UTF-8 becomes
/// U+FFFD.
pub(crate) fn write_lossy(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    f.write_str(&OsStr::from_bytes(bytes).to_string_lossy())
}

/// The text of an OS error as Go `syscall.Errno.Error` gives it: the text of
/// the Go table for the target, or `errno N` for a number that the table does
/// not have. An error that is not an OS error keeps its own text.
pub fn errno_text(error: &io::Error) -> String {
    let Some(errno) = error.raw_os_error() else {
        return error.to_string();
    };
    usize::try_from(errno)
        .ok()
        .and_then(|index| ERRNO_TEXTS.get(index))
        .filter(|text| !text.is_empty())
        .map_or_else(|| format!("errno {errno}"), |text| (*text).to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(errno: i32) -> io::Error {
        io::Error::from_raw_os_error(errno)
    }

    /// A sample of `syscall.Errno(n).Error()` of go1.26.6 for the target. Go
    /// keeps the upper case of "RPC" and gives `errno N` for a number that its
    /// table does not have.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    const GO_ERRNO_SAMPLE: &[(i32, &str)] = &[
        (0, "errno 0"),
        (-1, "errno -1"),
        (2, "no such file or directory"),
        (45, "operation not supported"),
        (72, "RPC struct is bad"),
        (106, "interface output queue is full"),
        (107, "errno 107"),
    ];

    /// A sample of `syscall.Errno(n).Error()` of go1.26.6 for the target.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    const GO_ERRNO_SAMPLE: &[(i32, &str)] = &[
        (0, "errno 0"),
        (-1, "errno -1"),
        (2, "no such file or directory"),
        (41, "errno 41"),
        (95, "operation not supported"),
        (132, "operation not possible due to RF-kill"),
        (133, "errno 133"),
    ];

    #[test]
    fn test_errno_text_is_the_go_text() {
        for &(errno, text) in GO_ERRNO_SAMPLE {
            assert_eq!(errno_text(&os(errno)), text, "errno {errno}");
        }
        let other = io::Error::new(io::ErrorKind::WriteZero, "short write");
        assert_eq!(errno_text(&other), "short write");
    }

    #[test]
    fn test_path_error_text() {
        let error = OsError::new("open", "dir/id.txt", os(2));
        assert_eq!(
            error.to_string(),
            "open dir/id.txt: no such file or directory"
        );
        assert_eq!(error.op(), "open");
        assert_eq!(error.path(), Path::new("dir/id.txt"));
        assert_eq!(error.new_path(), None);
        assert_eq!(error.raw_os_error(), Some(2));
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        let source = std::error::Error::source(&error)
            .and_then(|e| e.downcast_ref::<io::Error>())
            .and_then(io::Error::raw_os_error);
        assert_eq!(source, Some(2));
    }

    #[test]
    fn test_link_error_text() {
        let error = OsError::link("rename", "a", "b", os(2));
        assert_eq!(error.to_string(), "rename a b: no such file or directory");
        assert_eq!(error.path(), Path::new("a"));
        assert_eq!(error.new_path(), Some(Path::new("b")));
    }

    #[test]
    fn test_render_keeps_bytes_that_are_not_utf8() {
        let path = PathBuf::from(OsStr::from_bytes(b"id\xff.txt"));
        let error = OsError::new("open", path, os(13));
        assert_eq!(error.render(), b"open id\xff.txt: permission denied");
        assert_eq!(error.to_string(), "open id\u{fffd}.txt: permission denied");
    }
}
