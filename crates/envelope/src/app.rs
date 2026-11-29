//! The command table and the dispatch of a run.
//!
//! The Go source is `cmd/envelope/app.go`. Each later phase adds its commands
//! to [`COMMANDS`].

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::bind::BIND;
use crate::completion::{self, COMPLETION_NAME};
use crate::error::{Error, UsageReason, usage_fail};
use crate::help::{self, HELP_FLAG, Parsed, parse_with_help};
use crate::keygen::KEYGEN;
use crate::parser::{Flag, FlagKind, Invocation};
use crate::recipient::RECIPIENT;
use crate::restore::RESTORE;
use crate::split::SPLIT;
use crate::suggest::suggest;
use crate::terminal::Signals;
use crate::usage::{USAGE_COMPLETION, USAGE_HELP, USAGE_VERSION};
use crate::verify::VERIFY;

/// The commands of the binary, in the order of the Go binary. The help
/// command and `completion` are not in the table, because each table has
/// them. The root flag `-version` is in [`ROOT_FLAGS`].
pub(crate) const COMMANDS: &[Command] = &[KEYGEN, BIND, SPLIT, RESTORE, VERIFY, RECIPIENT];

/// The hidden flag of the completion scripts of the Go binary, without its
/// two dashes. A Go script appends `--generate-shell-completion` to the words
/// before the cursor. The port has no such flag (known-differences.md).
const GO_COMPLETION_FLAG: &str = "generate-shell-completion";

/// The flags of the root. `-version` is a branch before the dispatch. At the
/// root it is also a flag, so `--version=true` parses and gives the usage text,
/// as in the Go binary.
pub(crate) const ROOT_FLAGS: &[Flag] = &[
    Flag::optional("version", FlagKind::Boolean).with_help("print version and dependency pins"),
    HELP_FLAG,
];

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

/// What a run did, if it succeeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Done {
    /// A command or `-version` ran. A stdout write error gives exit code 1.
    Command,
    /// A help page was printed. A stdout write error has no effect.
    Help,
}

/// One row of the command table.
#[derive(Debug, Clone, Copy)]
pub struct Command {
    /// The name on the command line.
    pub name: &'static str,
    /// The summary on the help pages.
    pub summary: &'static str,
    /// The usage line, the contract that a usage error prints. The usage text
    /// of the root has the usage line of each command.
    pub usage: &'static str,
    /// The description on the help page of the command. It can be empty.
    pub description: &'static str,
    /// The flag table.
    pub flags: &'static [Flag],
    /// What the command does.
    pub action: Action,
}

/// The streams and the signals of one run. A command writes only to these
/// streams (I-14).
pub struct Io<'a> {
    /// The output that the operator asked for.
    pub stdout: &'a mut dyn Write,
    /// The status lines and the errors.
    pub stderr: &'a mut dyn Write,
    /// The cancellation token and the prompt control of the signal
    /// handlers of `main`.
    pub signals: &'a Signals,
}

impl fmt::Debug for Io<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Io")
            .field("signals", &self.signals)
            .finish_non_exhaustive()
    }
}

/// The value of the required path flag `name`. The dispatch checks each
/// required flag before it calls the handler, so the value is set. If the
/// flag table has no path flag `name`, the path is empty, as the value that
/// `c.String` gives in the Go binary.
pub(crate) fn required_path<'a>(invocation: &'a Invocation, name: &str) -> &'a Path {
    invocation.path(name).unwrap_or_else(|| Path::new(""))
}

/// The value of the integer flag `name`, or its default. If the flag table
/// has no integer flag `name`, the value is 0, as the value that `c.Int`
/// gives in the Go binary.
pub(crate) fn integer(invocation: &Invocation, name: &str) -> i64 {
    invocation.integer(name).unwrap_or(0)
}

/// The values of the required path list flag `name`, in the order of the
/// command line. The dispatch checks each required flag before it calls the
/// handler, so the list has at least one value. If the flag table has no list
/// flag `name`, the list is empty, as the value that `c.StringSlice` gives in
/// the Go binary.
pub(crate) fn required_paths(invocation: &Invocation, name: &str) -> Vec<PathBuf> {
    invocation
        .list(name)
        .unwrap_or_default()
        .iter()
        .map(PathBuf::from)
        .collect()
}

/// The values of the optional path list flag `name`, in the order of the
/// command line. The list is empty if the command line does not set the
/// flag, or if the flag table has no list flag `name`, as the value that
/// `c.StringSlice` gives in the Go binary.
pub(crate) fn paths(invocation: &Invocation, name: &str) -> Vec<PathBuf> {
    required_paths(invocation, name)
}

/// The values of the string list flag `name`, in the order of the command
/// line and as the operator gave them. The list is empty if the command line
/// does not set the flag, or if the flag table has no list flag `name`.
pub(crate) fn strings(invocation: &Invocation, name: &str) -> Vec<OsString> {
    invocation.list(name).unwrap_or_default().to_vec()
}

/// The usage text of the root: the usage line of each command, then the lines
/// of `help`, `completion` and `-version`. For the production table, the text
/// is the Go constant `usageAll`.
pub(crate) fn usage_text(commands: &[Command]) -> String {
    let mut text = String::new();
    for usage in commands.iter().map(|command| command.usage).chain([
        USAGE_HELP,
        USAGE_COMPLETION,
        USAGE_VERSION,
    ]) {
        text.push_str(usage.strip_suffix('\n').unwrap_or(usage));
        text.push('\n');
    }
    text
}

/// The command with the name `name`. The name must be equal to the raw
/// argument, as in the Go binary.
pub(crate) fn find_command<'a>(commands: &'a [Command], name: &OsStr) -> Option<&'a Command> {
    commands
        .iter()
        .find(|command| command.name.as_bytes() == name.as_bytes())
}

/// Parses the root flags and runs the command that the first positional
/// argument names.
pub(crate) fn dispatch(
    commands: &[Command],
    args: &[OsString],
    io: &mut Io<'_>,
) -> Result<Done, Error> {
    let is_command = |name: &[u8]| {
        help::is_help_name(name)
            || completion::is_completion_name(name)
            || commands.iter().any(|c| c.name.as_bytes() == name)
    };
    let root = match parse_with_help(args, ROOT_FLAGS, is_command) {
        Parsed::Run(root) => root,
        Parsed::Help(topic) => return help::root_help(commands, topic.as_deref(), io),
        Parsed::Failed(reason) => {
            return Err(usage_fail(io.stderr, &usage_text(commands), Some(reason)));
        }
    };
    let Some((name, rest)) = root.positionals().split_first() else {
        return Err(usage_fail(io.stderr, &usage_text(commands), None));
    };
    // The parse finds a command with the trimmed argument, but the dispatch
    // uses the raw argument, as in the Go binary.
    if help::is_help_name(name.as_bytes()) {
        return help::run_help(commands, rest, io);
    }
    if completion::is_completion_name(name.as_bytes()) {
        return completion::run_completion(commands, rest, io);
    }
    match find_command(commands, name) {
        Some(command) => run_command(commands, command, rest, io),
        None => {
            // help is not a suggestion target. completion is the last
            // target, as in the Go binary.
            let names = commands.iter().map(|c| c.name).chain([COMPLETION_NAME]);
            let reason = suggest(name.as_bytes(), names).map(UsageReason::DidYouMean);
            Err(usage_fail(io.stderr, &usage_text(commands), reason))
        }
    }
}

/// Parses the flags of `command` and runs it. The checks come in the
/// sequence of the Go binary: the parse and the help flag, the required
/// flags, then the positional arguments. Help does not call the handler.
fn run_command(
    commands: &[Command],
    command: &Command,
    args: &[OsString],
    io: &mut Io<'_>,
) -> Result<Done, Error> {
    let fail = |stderr: &mut dyn Write, reason| usage_fail(stderr, command.usage, Some(reason));
    let flags = [command.flags, &[HELP_FLAG]].concat();
    let invocation = match parse_with_help(args, &flags, |_| false) {
        Parsed::Run(invocation) => invocation,
        Parsed::Help(topic) => {
            return help::command_help(commands, command, topic.as_deref(), io);
        }
        Parsed::Failed(reason) => return Err(fail(io.stderr, reason)),
    };
    // An old Go completion script can make the hidden flag the value of a
    // path flag, for example `restore ... -out --generate-shell-completion`.
    // The Go binary runs no command for such a line, so the port refuses it
    // before each other check and before the handler.
    if is_go_completion_request(args) {
        let reason = UsageReason::UnknownFlag(GO_COMPLETION_FLAG.as_bytes().to_vec());
        return Err(fail(io.stderr, reason));
    }
    let missing = invocation.missing_required();
    if !missing.is_empty() {
        return Err(fail(io.stderr, UsageReason::RequiredFlags(missing)));
    }
    if !invocation.positionals().is_empty() {
        return Err(fail(io.stderr, UsageReason::Positional));
    }
    match command.action {
        Action::NotBuilt => Err(Error::NotBuilt(command.name)),
        Action::Run(handler) => handler(&invocation, io).map(|()| Done::Command),
    }
}

/// Reports if the last argument is the hidden flag of the Go completion
/// scripts, with two dashes, as a Go script appends it.
fn is_go_completion_request(args: &[OsString]) -> bool {
    args.last()
        .and_then(|last| last.as_bytes().strip_prefix(b"--"))
        .is_some_and(|name| name == GO_COMPLETION_FLAG.as_bytes())
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::*;
    use crate::parser::parse;

    #[test]
    fn test_required_path() {
        let flags = [Flag::required("out", FlagKind::Path)];
        let args = [OsString::from("-out"), OsString::from("a b")];
        let invocation = parse(&args, &flags, |_| false).expect("the arguments parse");
        assert_eq!(required_path(&invocation, "out"), Path::new("a b"));
        assert_eq!(required_path(&invocation, "identity"), Path::new(""));
    }

    #[test]
    fn test_integer() {
        let flags = [
            Flag::optional("k", FlagKind::Integer { default: 3 }),
            Flag::optional("n", FlagKind::Integer { default: 5 }),
        ];
        let args = [OsString::from("-n"), OsString::from("-7")];
        let invocation = parse(&args, &flags, |_| false).expect("the arguments parse");
        assert_eq!(integer(&invocation, "k"), 3);
        assert_eq!(integer(&invocation, "n"), -7);
        assert_eq!(integer(&invocation, "x"), 0);
    }

    #[test]
    fn test_paths_and_strings() {
        let flags = [
            Flag::optional("identity", FlagKind::PathList),
            Flag::optional("recipient", FlagKind::StringList),
            Flag::optional("out", FlagKind::Path),
        ];
        let args = ["-recipient", " b ", "-identity", "x", "--recipient=a"].map(OsString::from);
        let invocation = parse(&args, &flags, |_| false).expect("the arguments parse");
        assert_eq!(paths(&invocation, "identity"), [PathBuf::from("x")]);
        assert_eq!(
            strings(&invocation, "recipient"),
            [OsString::from(" b "), OsString::from("a")]
        );
        assert!(strings(&invocation, "out").is_empty());
        assert!(strings(&invocation, "absent").is_empty());
        let none = parse(&[], &flags, |_| false).expect("no arguments");
        assert!(paths(&none, "identity").is_empty());
        assert!(strings(&none, "recipient").is_empty());
    }

    #[test]
    fn test_required_paths() {
        let flags = [
            Flag::required("in", FlagKind::PathList),
            Flag::required("out", FlagKind::Path),
        ];
        let args = ["-in", "b", "-out", "o", "--in=a,c"].map(OsString::from);
        let invocation = parse(&args, &flags, |_| false).expect("the arguments parse");
        assert_eq!(
            required_paths(&invocation, "in"),
            [PathBuf::from("b"), PathBuf::from("a,c")]
        );
        assert!(required_paths(&invocation, "out").is_empty());
        assert!(required_paths(&invocation, "identity").is_empty());
    }
}
