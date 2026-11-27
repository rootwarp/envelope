//! The error of the crate. Each text is the Go text.

use std::ffi::OsStr;
use std::fmt;
use std::os::unix::ffi::OsStrExt;

use envelope_age::KeyError;
use envelope_filetxn::OsError;

/// The error of an identity operation.
#[derive(Debug)]
pub enum Error {
    /// [`crate::create`] found a file at the path. The file did not change.
    /// Go `ErrIdentityExists`.
    IdentityExists,
    /// The identity file has no identity or more than one. Go
    /// `ErrNotSingleIdentity`.
    NotSingleIdentity,
    /// A line of the identity file is not an identity that this build can
    /// parse. Go `ErrInvalidIdentity`. The error holds no part of the line.
    InvalidIdentity,
    /// The identity file is larger than
    /// [`IDENTITY_FILE_MAX_BYTES`](crate::IDENTITY_FILE_MAX_BYTES). Go
    /// `ErrIdentityTooLarge`.
    IdentityTooLarge,
    /// A file operation failed. The text is the Go text of the operation.
    File(envelope_filetxn::Error),
    /// The random source of the system failed. The value is
    /// [`KeyError::Random`], whose text is the Go text of `filippo.io/age`.
    Random(KeyError),
}

impl Error {
    /// The Go text of the error, as bytes. A path can hold bytes that are not
    /// UTF-8.
    pub fn render(&self) -> Vec<u8> {
        match self {
            Error::IdentityExists => b"identity file already exists".to_vec(),
            Error::NotSingleIdentity => b"identity file must contain exactly one identity".to_vec(),
            Error::InvalidIdentity => b"identity file is invalid".to_vec(),
            Error::IdentityTooLarge => b"identity file exceeds size limit".to_vec(),
            Error::File(error) => error.render(),
            Error::Random(error) => error.to_string().into_bytes(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&OsStr::from_bytes(&self.render()).to_string_lossy())
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::File(error) => Some(error),
            Error::Random(error) => Some(error),
            _ => None,
        }
    }
}

impl From<OsError> for Error {
    fn from(error: OsError) -> Error {
        Error::File(envelope_filetxn::Error::Os(error))
    }
}

impl From<envelope_filetxn::Error> for Error {
    fn from(error: envelope_filetxn::Error) -> Error {
        Error::File(error)
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn test_error_texts_are_the_go_texts() {
        let cases = [
            (Error::IdentityExists, "identity file already exists"),
            (
                Error::NotSingleIdentity,
                "identity file must contain exactly one identity",
            ),
            (Error::InvalidIdentity, "identity file is invalid"),
            (Error::IdentityTooLarge, "identity file exceeds size limit"),
        ];
        for (error, want) in cases {
            assert_eq!(error.to_string(), want, "{error:?}");
            assert!(std::error::Error::source(&error).is_none());
        }
    }

    #[test]
    fn test_file_error_keeps_the_go_text_and_the_bytes() {
        let path = PathBuf::from(OsStr::from_bytes(b"id\xff.txt"));
        let error = Error::from(OsError::new("open", path, io::Error::from_raw_os_error(2)));
        assert_eq!(
            error.render(),
            b"open id\xff.txt: no such file or directory"
        );
        assert_eq!(
            error.to_string(),
            "open id\u{fffd}.txt: no such file or directory"
        );
        assert!(std::error::Error::source(&error).is_some());
        let txn = Error::from(envelope_filetxn::Error::NotOwned);
        assert_eq!(
            txn.to_string(),
            "commit source was not created by this transaction"
        );
    }
}
