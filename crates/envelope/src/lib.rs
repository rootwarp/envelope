//! The library of the `envelope` binary: the parser, the commands, the help and the completion.
//!
//! [`run`] is the full command. `main` registers the signal handlers, builds
//! the [`Signals`] of the run and calls [`run`] with the process streams. The
//! library registers no signal handler. Tests call [`run`] in the process
//! with buffers and [`Signals::default`], and [`run_with`] with a test table.
//!
//! The exit codes are 0 (success), 1 (failure) and 2 (usage).
//!
//! [`plugin_process`] is the process transport of the age plugins. It is the
//! only module of the workspace that starts a process (AD-13). The module
//! `terminal` gives each run that can start a plugin the terminal of the
//! user, `/dev/tty`.

// Only main names the process streams (I-14). A print macro writes to them.
#![deny(clippy::print_stdout, clippy::print_stderr)]

use std::ffi::OsString;
use std::io::Write;

mod app;
mod bind;
mod completion;
mod error;
mod help;
mod isprint;
mod keygen;
#[cfg(test)]
mod lockfile;
mod parser;
pub mod plugin_process;
mod process;
mod recipient;
mod restore;
mod split;
mod sticky;
mod strconv;
mod suggest;
mod terminal;
mod usage;
mod verify;
mod version;

pub use app::{Action, Command, Handler, Io};
pub use error::{Error, UsageFailed};
pub use parser::{Flag, FlagKind, Invocation};
pub use process::ProcessStream;
pub use sticky::StickyWriter;
pub use terminal::{Arming, Signals};

/// Runs the command line `args` (without the program name) and gives the exit
/// code. The function writes only to `stdout` and `stderr`.
pub fn run(
    args: &[OsString],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    signals: Signals,
) -> i32 {
    run_with(app::COMMANDS, args, stdout, stderr, signals)
}

/// Runs `args` against the command table `commands`. [`run`] calls it with the
/// table of the binary, and tests call it with a test table.
///
/// A write error on stdout gives exit code 1, also if the command does not
/// look at the error, because stdout is a [`StickyWriter`]. Help is the
/// exception: the help printer of the Go binary discards a write error, so a
/// help run gives exit code 0.
pub fn run_with(
    commands: &[Command],
    args: &[OsString],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    signals: Signals,
) -> i32 {
    let mut stdout = StickyWriter::new(stdout);
    let result = run_err(
        commands,
        args,
        &mut Io {
            stdout: &mut stdout,
            stderr,
            signals: &signals,
        },
    );
    // The error of the command comes first. If it is a stdout error, the
    // sticky writer has the same error, and it is printed one time.
    let result = match result {
        Ok(app::Done::Help) => {
            let _ = stdout.finish();
            Ok(())
        }
        Ok(app::Done::Command) => stdout.finish().map_err(Error::Stdout),
        Err(error) => Err(error),
    };
    error::exit_code(result, stderr)
}

/// The warning of `AGEDEBUG=plugin`, the text of Go `ageDebugPluginWarning`
/// of `cmd/envelope/main.go`. The debug copy of the plugin protocol holds
/// the PIN.
const AGEDEBUG_WARNING: &str =
    "AGEDEBUG=plugin is set; this is unsafe with a real secret because it writes the PIN to stderr";

/// The run before the mapping to an exit code.
fn run_err(commands: &[Command], args: &[OsString], io: &mut Io<'_>) -> Result<app::Done, Error> {
    // -version is a flag, not a command. It is a branch before the dispatch.
    if version::is_version_arg(args) {
        return version::print_version(io.stdout).map(|()| app::Done::Command);
    }
    // Before the dispatch, so the warning comes before any plugin starts.
    // Go ignores the error of this write.
    if io.signals.plugin_debug().is_some() {
        let _ = io
            .stderr
            .write_all(format!("{AGEDEBUG_WARNING}\n").as_bytes());
    }
    app::dispatch(commands, args, io)
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    /// A writer that refuses each write with the text of Go `io.ErrClosedPipe`.
    struct ClosedPipe;

    impl Write for ClosedPipe {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "io: read/write on closed pipe",
            ))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Runs `args` against the production table with buffers.
    fn run_production(args: &[&str]) -> Result<app::Done, Error> {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        let signals = Signals::default();
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        run_err(
            app::COMMANDS,
            &args,
            &mut Io {
                stdout: &mut stdout,
                stderr: &mut stderr,
                signals: &signals,
            },
        )
    }

    // The rows of keygen and recipient call the pipeline, not the stub of the
    // table (Action::NotBuilt). A path in a missing directory gives the Go
    // open error of the pipeline and makes no file.
    #[test]
    fn test_keygen_and_recipient_call_the_pipeline() {
        let dir = std::env::temp_dir().join(format!("envelope-lib-absent-{}", std::process::id()));
        assert!(!dir.exists(), "the test directory exists");
        let path = dir.join("x");
        let path_text = path.to_str().expect("UTF-8");
        for args in [
            ["keygen", "-out", path_text],
            ["recipient", "-identity", path_text],
        ] {
            let result = run_production(&args);
            let want = format!("open {path_text}: no such file or directory");
            assert!(
                matches!(&result, Err(Error::Pipeline(e)) if e.to_string() == want),
                "{args:?}: {result:?}"
            );
        }
        assert!(!dir.exists(), "a command made the directory");
    }

    // The row of restore calls the pipeline, not the stub of the table
    // (Action::NotBuilt). With one -in, the pipeline reads the absent
    // manifest first. With two -in values, it checks each directory first.
    // Neither makes a file.
    #[test]
    fn test_restore_calls_the_pipeline() {
        let dir = std::env::temp_dir().join(format!("envelope-lib-restore-{}", std::process::id()));
        assert!(!dir.exists(), "the test directory exists");
        let path = |name: &str| dir.join(name).to_str().expect("UTF-8").to_owned();
        let (identity, shards, out) = (path("id.txt"), path("shards"), path("out.bin"));
        let one = [
            "restore",
            "-identity",
            &identity,
            "-in",
            &shards,
            "-out",
            &out,
        ];
        let result = run_production(&one);
        assert!(
            matches!(
                &result,
                Err(Error::Pipeline(envelope_pipeline::Error::NoManifest(p)))
                    if *p == dir.join("shards").join("manifest.age")
            ),
            "{result:?}"
        );
        let many = [
            "restore",
            "-identity",
            &identity,
            "-in",
            &shards,
            "-in",
            &shards,
            "-out",
            &out,
        ];
        let result = run_production(&many);
        assert!(
            matches!(
                &result,
                Err(Error::Pipeline(envelope_pipeline::Error::InDir(e)))
                    if e.path() == dir.join("shards")
            ),
            "{result:?}"
        );
        assert!(!dir.exists(), "restore made the directory");
    }

    /// Runs `args` against the production table with buffers, with the
    /// debug copy of `AGEDEBUG=plugin` if `debug` is true. Gives the exit
    /// code and stderr.
    fn run_debug(args: &[&str], debug: bool) -> (i32, String) {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        let mut signals = Signals::default();
        if debug {
            signals =
                signals.with_plugin_debug(plugin_process::DebugStream::new(Box::new(io::sink())));
        }
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let code = run(&args, &mut stdout, &mut stderr, signals);
        (code, String::from_utf8(stderr).expect("UTF-8"))
    }

    // Go main.go: with AGEDEBUG=plugin, the warning is the first line of
    // stderr for each command except -version, also for a usage error and
    // for help. The text is the Go text, byte for byte. With no debug copy,
    // no command writes it.
    #[test]
    fn test_agedebug_warning_is_the_first_stderr_line_except_for_version() {
        let go = "AGEDEBUG=plugin is set; this is unsafe with a real secret because it writes \
                  the PIN to stderr\n";
        assert_eq!(format!("{AGEDEBUG_WARNING}\n"), go);
        for args in [
            &["keygen"][..],
            &["help"],
            &["-h"],
            &[],
            &["nosuch"],
            &["version"],
        ] {
            let (code, stderr) = run_debug(args, true);
            assert!(stderr.starts_with(go), "{args:?}: {stderr:?}");
            let (plain_code, plain) = run_debug(args, false);
            assert_eq!(code, plain_code, "{args:?}");
            assert_eq!(&stderr[go.len()..], plain, "{args:?}");
            assert!(!plain.contains("AGEDEBUG"), "{args:?}: {plain:?}");
        }
        for args in [&["-version"][..], &["--version"], &["-version", "x"]] {
            let (code, stderr) = run_debug(args, true);
            assert_eq!((code, stderr.as_str()), (0, ""), "{args:?}");
        }
    }

    // Ported from cmd/envelope/stdout_test.go.
    #[test]
    fn test_write_version_reports_stdout_failure() {
        let signals = Signals::default();
        let mut stderr = Vec::new();
        let result = run_err(
            app::COMMANDS,
            &[OsString::from("-version")],
            &mut Io {
                stdout: &mut ClosedPipe,
                stderr: &mut stderr,
                signals: &signals,
            },
        );
        let Err(error) = result else {
            panic!("stdout failure ignored");
        };
        assert!(
            matches!(&error, Error::Stdout(e) if e.kind() == io::ErrorKind::BrokenPipe),
            "stdout failure ignored: {error:?}"
        );
        assert!(
            !error.to_string().contains("envelope "),
            "write error carries version text: {error}"
        );
    }
}
