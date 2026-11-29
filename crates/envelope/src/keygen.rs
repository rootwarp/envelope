//! The `keygen` command.
//!
//! The Go source is the `keygen` row of the command table in
//! `cmd/envelope/app.go`.

use std::path::Path;
use std::sync::Arc;

use envelope_pipeline::{Cancel, Session};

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
fn keygen(invocation: &Invocation, io: &mut Io<'_>) -> Result<(), Error> {
    let session = Session::new(Cancel::new(Arc::clone(io.signals.cancel())));
    keygen_with(invocation, |path| session.keygen(path))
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

    use super::*;
    use crate::parser::parse;
    use crate::terminal::Signals;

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
        let dir = ScratchDir::new();
        let path = dir.0.join("id.txt");
        std::fs::write(&path, "keep").expect("write");
        let error = Session::new(Cancel::default())
            .keygen(&path)
            .expect_err("the file exists");
        let result = keygen_with(&invocation(&["-out", "x"]), |_| Err(error));
        assert!(
            matches!(&result, Err(Error::Pipeline(e)) if e.to_string() == "identity file already exists"),
            "{result:?}"
        );
    }

    /// A new empty directory under the temporary directory. Drop removes
    /// it.
    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new() -> ScratchDir {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "envelope-keygen-unit-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create the directory");
            ScratchDir(path)
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_keygen_handler_makes_the_file_and_prints_nothing() {
        let dir = ScratchDir::new();
        let path = dir.0.join("id.txt");
        let path_text = path.to_str().expect("UTF-8");
        let signals = Signals::default();
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let result = keygen(
            &invocation(&["-out", path_text]),
            &mut Io {
                stdout: &mut stdout,
                stderr: &mut stderr,
                signals: &signals,
            },
        );
        assert!(result.is_ok(), "{result:?}");
        assert!(stdout.is_empty() && stderr.is_empty());
        envelope_pipeline::Session::new(Cancel::default())
            .recipient(&path)
            .expect("the handler made an identity file");
    }
}
