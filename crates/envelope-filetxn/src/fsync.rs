//! The `fsync` call of the C library on darwin. This module holds the only
//! unsafe code of the crate.
//!
//! The standard library has no plain `fsync` on darwin: `File::sync_all` is
//! `fcntl(F_FULLFSYNC)`. The C library is part of each darwin process, so the
//! call needs no crate.
#![allow(unsafe_code)]

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::raw::c_int;

unsafe extern "C" {
    /// `fsync(2)` of the C library.
    fn fsync(fd: c_int) -> c_int;
}

/// Calls `fsync(2)` on the descriptor of `file`, again after each `EINTR`.
pub(crate) fn plain_fsync(file: &File) -> io::Result<()> {
    loop {
        // SAFETY: `fsync` reads only its integer argument. The descriptor
        // comes from the borrow of an open `File`, so it stays open for the
        // call. An invalid descriptor gives EBADF and changes no memory.
        let rc = unsafe { fsync(file.as_raw_fd()) };
        if rc == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    #[test]
    fn test_fsync_syncs_an_open_file() {
        let path = std::env::temp_dir().join(format!("envelope-fsync-{}", std::process::id()));
        let mut file = File::create(&path).expect("create");
        file.write_all(b"x").expect("write");
        let result = plain_fsync(&file);
        let _ = std::fs::remove_file(&path);
        result.expect("fsync");
    }
}
