//! `envelope -version`.

use std::ffi::OsString;
use std::io::{self, Write};

use crate::error::Error;

include!(concat!(env!("OUT_DIR"), "/pins.rs"));

/// The version of the package.
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Reports if the first argument is `-version` or `--version`. The flag is a
/// branch before the dispatch, so `-version split` prints the version.
pub(crate) fn is_version_arg(args: &[OsString]) -> bool {
    args.first()
        .is_some_and(|first| first == "-version" || first == "--version")
}

/// Writes the version lines to `stdout`.
///
/// # Errors
///
/// Returns [`Error::Stdout`] if a write fails.
pub(crate) fn print_version(stdout: &mut dyn Write) -> Result<(), Error> {
    write_version(stdout, VERSION, PINS).map_err(Error::Stdout)
}

/// Writes `envelope <version>` and one line for each pin.
fn write_version(w: &mut dyn Write, version: &str, pins: &[(&str, &str)]) -> io::Result<()> {
    writeln!(w, "envelope {version}")?;
    for (name, pin) in pins {
        writeln!(w, "{name} {pin}")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_version_arg_takes_only_the_first_argument() {
        let args = |list: &[&str]| list.iter().map(OsString::from).collect::<Vec<_>>();
        assert!(is_version_arg(&args(&["-version"])));
        assert!(is_version_arg(&args(&["--version"])));
        assert!(is_version_arg(&args(&["-version", "split"])));
        assert!(is_version_arg(&args(&["-version", "-bogus"])));
        assert!(!is_version_arg(&args(&[])));
        assert!(!is_version_arg(&args(&["split", "-version"])));
        assert!(!is_version_arg(&args(&["--version=true"])));
        assert!(!is_version_arg(&args(&["-version=true"])));
        assert!(!is_version_arg(&args(&[" -version"])));
        assert!(!is_version_arg(&args(&["-v"])));
        assert!(!is_version_arg(&args(&["version"])));
        assert!(!is_version_arg(&args(&["---version"])));
    }

    #[test]
    fn test_write_version_gives_one_line_for_each_pin() {
        let mut out = Vec::new();
        write_version(
            &mut out,
            "0.0.0-test",
            &[("x25519-dalek", "2.0.1"), ("sha2", "0.10.9")],
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "envelope 0.0.0-test\nx25519-dalek 2.0.1\nsha2 0.10.9\n"
        );
    }

    #[test]
    fn test_write_version_with_no_pin_gives_one_line() {
        let mut out = Vec::new();
        write_version(&mut out, "0.2.0-dev", &[]).unwrap();
        assert_eq!(out, b"envelope 0.2.0-dev\n");
    }

    #[test]
    fn test_pins_are_the_primitive_crates_of_the_lock_file() {
        let lock = include_str!("../../../Cargo.lock");
        for (name, version) in PINS {
            let entry = format!("name = \"{name}\"\nversion = \"{version}\"\n");
            assert!(lock.contains(&entry), "Cargo.lock records {name} {version}");
        }
        assert_eq!(VERSION, "0.2.0-dev");
    }
}
