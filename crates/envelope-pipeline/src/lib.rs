//! The session and the commands of Envelope: split, restore, verify, bind and the input sets.
//!
//! Only the `envelope` crate depends on this crate.
//!
//! [`keygen`] and [`recipient`] are stubs. Each gives [`Error::NotBuilt`] and
//! touches no file.

use std::fmt;
use std::path::Path;

/// The error of a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The command has no pipeline function yet. The text is
    /// `<command> is not built yet`.
    NotBuilt(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotBuilt(command) => write!(f, "{command} is not built yet"),
        }
    }
}

impl std::error::Error for Error {}

/// Makes a new identity file at `identity_path`.
///
/// # Errors
///
/// The function is a stub. It always gives [`Error::NotBuilt`] and does not
/// touch `identity_path`.
pub fn keygen(identity_path: &Path) -> Result<(), Error> {
    let _ = identity_path;
    Err(Error::NotBuilt("keygen"))
}

/// Gives the recipient strings of the identity file at `identity_path`.
///
/// # Errors
///
/// The function is a stub. It always gives [`Error::NotBuilt`] and does not
/// read `identity_path`.
pub fn recipient(identity_path: &Path) -> Result<Vec<String>, Error> {
    let _ = identity_path;
    Err(Error::NotBuilt("recipient"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keygen_is_not_built_yet() {
        assert_eq!(
            keygen(Path::new("identity.txt")),
            Err(Error::NotBuilt("keygen"))
        );
    }

    #[test]
    fn test_recipient_is_not_built_yet() {
        assert_eq!(
            recipient(Path::new("identity.txt")),
            Err(Error::NotBuilt("recipient"))
        );
    }

    #[test]
    fn test_not_built_text() {
        assert_eq!(
            Error::NotBuilt("keygen").to_string(),
            "keygen is not built yet"
        );
    }
}
