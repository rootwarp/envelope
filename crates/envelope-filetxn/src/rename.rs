//! `Rename` of Go `os` for Unix, ported from `src/os/file_unix.go` of
//! go1.26.6.
//!
//! The notice of the source file, kept as BSD-3-Clause clause 1 requires:
//!
//! > Copyright 2009 The Go Authors. All rights reserved.
//! > Use of this source code is governed by a BSD-style
//! > license that can be found in the LICENSE file.
//!
//! The function is a port of Go source. The Go licence (BSD-3-Clause)
//! applies to it, not the MIT licence of this repository. The full text of
//! the Go licence is in `crates/envelope-filetxn/src/GO-LICENSE`.

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::errno::EEXIST;
use crate::os_error::OsError;

/// Renames `from` to `to`, as Go `os.Rename` does on Unix.
///
/// Go checks the new name before it calls rename(2). If `to` is a directory
/// (by `lstat`, so a symbolic link is not followed), Go gives an error and
/// calls nothing:
///
/// - the error of the `lstat` of `from`, if that call fails,
/// - else `EEXIST`, if the two names are equal or name different files.
///
/// Thus a directory as the new name gives `file exists` on each target. The
/// rename(2) of Linux gives `EISDIR` for that case. A rename that is
/// interrupted is done again.
///
/// # Errors
///
/// The error of the check or of rename(2), with the text of Go
/// `*os.LinkError`: `rename <from> <to>: <errno text>`.
pub fn rename(from: &Path, to: &Path) -> Result<(), OsError> {
    if let Ok(new) = fs::symlink_metadata(to)
        && new.is_dir()
    {
        match fs::symlink_metadata(from) {
            Err(error) => return Err(OsError::link("rename", from, to, error)),
            Ok(old) => {
                let same_file = old.dev() == new.dev() && old.ino() == new.ino();
                // Different names of one file are a change of case on a file
                // system with no case. Go lets rename(2) do that.
                if from == to || !same_file {
                    return Err(OsError::link(
                        "rename",
                        from,
                        to,
                        io::Error::from_raw_os_error(EEXIST),
                    ));
                }
            }
        }
    }
    loop {
        match fs::rename(from, to) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result.map_err(|error| OsError::link("rename", from, to, error)),
        }
    }
}
