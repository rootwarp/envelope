//! The command table and the dispatch of a run.
//!
//! The Go source is `cmd/envelope/app.go`. Each later phase adds its commands
//! to [`COMMANDS`].

use std::ffi::OsString;
use std::fmt;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use crate::error::{Error, UsageReason, usage_fail};
use crate::parser::{Flag, FlagKind, Invocation, parse};
use crate::suggest::suggest;
use crate::usage::USAGE_VERSION;

/// The commands of the binary. The table is empty at this phase. The root
/// flag `-version` is in [`ROOT_FLAGS`].
pub(crate) const COMMANDS: &[Command] = &[];

/// The flags of the root. `-version` is a branch before the dispatch. At the
/// root it is also a flag, so `--version=true` parses and gives the usage text,
/// as in the Go binary.
const ROOT_FLAGS: &[Flag] = &[Flag::optional("version", FlagKind::Boolean)];

/// The function of a command. It gets the parsed command line and the
/// streams of the run.
pub type Handler = fn(&Invocation, &mut Io<'_>) -> Result<(), Error>;

/// What a command does.
#[derive(Debug, Clone, Copy)]
pub enum Action {
    /// The pipeline function of the command is not built yet. The command
    /// gives the error `<command> is not built yet` and exit code 1.
    NotBuilt,
    /// The command calls the handler.
    Run(Handler),
}

/// One row of the command table.
#[derive(Debug, Clone, Copy)]
pub struct Command {
    /// The name on the command line.
    pub name: &'static str,
    /// The usage line, the contract that a usage error prints. The usage text
    /// of the root has the usage line of each command.
    pub usage: &'static str,
    /// The flag table.
    pub flags: &'static [Flag],
    /// What the command does.
    pub action: Action,
}

/// The streams and the cancellation token of one run. A command writes only
/// to these streams (I-14).
pub struct Io<'a> {
    /// The output that the operator asked for.
    pub stdout: &'a mut dyn Write,
    /// The status lines and the errors.
    pub stderr: &'a mut dyn Write,
    /// The signal handlers of `main` set the token.
    pub cancel: &'a Arc<AtomicBool>,
}

impl fmt::Debug for Io<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Io")
            .field("cancel", &self.cancel)
            .finish_non_exhaustive()
    }
}

/// The usage text of the root: the usage line of each command, then the line
/// of `-version`.
fn usage_text(commands: &[Command]) -> String {
    let mut text = String::new();
    for command in commands {
        text.push_str(command.usage.strip_suffix('\n').unwrap_or(command.usage));
        text.push('\n');
    }
    text.push_str(USAGE_VERSION);
    text.push('\n');
    text
}

/// Parses the root flags and runs the command that the first positional
/// argument names.
pub(crate) fn dispatch(
    commands: &[Command],
    args: &[OsString],
    io: &mut Io<'_>,
) -> Result<(), Error> {
    let is_command = |name: &[u8]| commands.iter().any(|c| c.name.as_bytes() == name);
    let root = parse(args, ROOT_FLAGS, is_command)
        .map_err(|reason| usage_fail(io.stderr, &usage_text(commands), Some(reason)))?;
    let Some((name, rest)) = root.positionals().split_first() else {
        return Err(usage_fail(io.stderr, &usage_text(commands), None));
    };
    // The parse finds a command with the trimmed argument, but the dispatch
    // uses the raw argument, as in the Go binary.
    match commands
        .iter()
        .find(|c| c.name.as_bytes() == name.as_bytes())
    {
        Some(command) => run_command(command, rest, io),
        None => {
            let reason = suggest(name.as_bytes(), commands.iter().map(|c| c.name))
                .map(UsageReason::DidYouMean);
            Err(usage_fail(io.stderr, &usage_text(commands), reason))
        }
    }
}

/// Parses the flags of `command` and runs it. The checks come in the
/// sequence of the Go binary: the parse, the required flags, then the
/// positional arguments.
fn run_command(command: &Command, args: &[OsString], io: &mut Io<'_>) -> Result<(), Error> {
    let fail = |stderr: &mut dyn Write, reason| usage_fail(stderr, command.usage, Some(reason));
    let invocation = parse(args, command.flags, |_| false).map_err(|r| fail(io.stderr, r))?;
    let missing = invocation.missing_required();
    if !missing.is_empty() {
        return Err(fail(io.stderr, UsageReason::RequiredFlags(missing)));
    }
    if !invocation.positionals().is_empty() {
        return Err(fail(io.stderr, UsageReason::Positional));
    }
    match command.action {
        Action::NotBuilt => Err(Error::NotBuilt(command.name)),
        Action::Run(handler) => handler(&invocation, io),
    }
}
