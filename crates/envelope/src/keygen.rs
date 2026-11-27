//! The `keygen` command.
//!
//! The Go source is the `keygen` row of the command table in
//! `cmd/envelope/app.go`.

use std::path::Path;

use crate::app::{Action, Command, Io, required_path};
use crate::error::Error;
use crate::parser::{Flag, FlagKind, Invocation};
use crate::usage::{DESCRIPTION_KEYGEN, SUMMARY_KEYGEN, USAGE_KEYGEN};

/// The flag that names the new identity file.
const OUT: &str = "out";

/// The row of `keygen` in the command table.
pub(crate) const KEYGEN: Command = Command {
    name: "keygen",
    summary: SUMMARY_KEYGEN,
    usage: USAGE_KEYGEN,
    description: DESCRIPTION_KEYGEN,
    flags: &[Flag::required(OUT, FlagKind::Path).with_help("identity `FILE`")],
    action: Action::Run(keygen),
};

/// Makes the identity file of `-out`. On success the command prints nothing.
fn keygen(invocation: &Invocation, _: &mut Io<'_>) -> Result<(), Error> {
    keygen_with(invocation, envelope_pipeline::keygen)
}

/// Calls `create` with the path of `-out`. The handler gives the pipeline
/// function as `create`, and a test gives a fake.
fn keygen_with(
    invocation: &Invocation,
    create: impl FnOnce(&Path) -> Result<(), envelope_pipeline::Error>,
) -> Result<(), Error> {
    create(required_path(invocation, OUT))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::sync::Arc;

    use super::*;
    use crate::parser::parse;

    fn invocation(args: &[&str]) -> Invocation {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        parse(&args, KEYGEN.flags, |_| false).expect("the arguments parse")
    }

    #[test]
    fn test_keygen_gives_the_out_path_to_the_pipeline() {
        let seen = RefCell::new(None::<PathBuf>);
        let result = keygen_with(&invocation(&["-out", "dir/id.txt"]), |path| {
            *seen.borrow_mut() = Some(path.to_path_buf());
            Ok(())
        });
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(seen.into_inner(), Some(PathBuf::from("dir/id.txt")));
    }

    #[test]
    fn test_keygen_gives_the_pipeline_error() {
        let result = keygen_with(&invocation(&["-out", "x"]), |_| {
            Err(envelope_pipeline::Error::NotBuilt("keygen"))
        });
        assert!(
            matches!(
                result,
                Err(Error::Pipeline(envelope_pipeline::Error::NotBuilt(
                    "keygen"
                )))
            ),
            "{result:?}"
        );
    }

    #[test]
    fn test_keygen_handler_prints_nothing() {
        let cancel = Arc::default();
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let result = keygen(
            &invocation(&["-out", "x"]),
            &mut Io {
                stdout: &mut stdout,
                stderr: &mut stderr,
                cancel: &cancel,
            },
        );
        assert!(matches!(result, Err(Error::Pipeline(_))), "{result:?}");
        assert!(stdout.is_empty() && stderr.is_empty());
    }
}
