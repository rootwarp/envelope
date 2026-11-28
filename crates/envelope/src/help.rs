//! Help: `help`, `help <command>`, the alias `h`, and the flag `-h` or
//! `--help` at the root and after each command.
//!
//! The Go source is `cmd/envelope/help.go`. The Go binary takes its layout
//! from `urfave/cli`. The port writes the pages from the command table, the
//! flag tables and the constants of `usage.rs`. A page goes to stdout and the
//! exit code is 0 (ADR-0007). A usage error of help gives the usage text, with
//! no echo of the token of the operator.

use std::ffi::{OsStr, OsString};
use std::iter;
use std::os::unix::ffi::OsStrExt;

use crate::app::{Command, Done, Io, ROOT_FLAGS, find_command, usage_text};
use crate::completion::{COMPLETION_NAME, Shell, is_completion_name};
use crate::error::{Error, UsageReason, usage_fail};
use crate::parser::{Flag, FlagKind, Invocation, parse};
use crate::usage::{
    DESCRIPTION_COMPLETION, SUMMARY_COMPLETION, SUMMARY_HELP, SUMMARY_ROOT, USAGE_COMPLETION,
    USAGE_HELP,
};

/// The names of the help command. Neither name is a suggestion target.
pub(crate) const HELP_NAMES: &[&str] = &["help", "h"];

/// The help flag. The root, each command and the help command have it.
pub(crate) const HELP_FLAG: Flag = Flag::optional("help", FlagKind::Boolean)
    .with_alias("h")
    .with_help("show help");

/// The indent of each line in a section of a page.
const INDENT: &str = "   ";

/// The space between the two columns of a table.
const COLUMN_GAP: &str = "  ";

/// The result of a parse with the help flag.
pub(crate) enum Parsed {
    /// No help: the parse is complete.
    Run(Invocation),
    /// The help flag is true. The topic is the first positional argument if
    /// it is not empty and the parse is complete. After a parse error, or if
    /// the first positional argument is absent or empty, there is no topic,
    /// and the page is the page of the current command, as in the Go binary.
    Help(Option<OsString>),
    /// A usage error before the help flag.
    Failed(UsageReason),
}

/// Parses `args` against `flags`, which include [`HELP_FLAG`]. A help flag
/// before a usage error wins, as in the Go binary. Thus, `split -h -bogus`
/// gives help, and `split -bogus -h` gives a usage error.
pub(crate) fn parse_with_help(
    args: &[OsString],
    flags: &[Flag],
    is_command: impl Fn(&[u8]) -> bool,
) -> Parsed {
    let (invocation, reason) = match parse(args, flags, is_command) {
        Ok(invocation) => (invocation, None),
        Err(error) => (error.partial, Some(error.reason)),
    };
    if invocation.boolean(HELP_FLAG.name) == Some(true) {
        let topic = match reason {
            Some(_) => None,
            None => invocation
                .positionals()
                .first()
                .filter(|topic| !topic.is_empty())
                .cloned(),
        };
        return Parsed::Help(topic);
    }
    match reason {
        Some(reason) => Parsed::Failed(reason),
        None => Parsed::Run(invocation),
    }
}

/// Reports if `name` is a name of the help command.
pub(crate) fn is_help_name(name: &[u8]) -> bool {
    HELP_NAMES.iter().any(|help| help.as_bytes() == name)
}

/// Runs the help command with the arguments after its name.
pub(crate) fn run_help(
    commands: &[Command],
    args: &[OsString],
    io: &mut Io<'_>,
) -> Result<Done, Error> {
    match parse_with_help(args, &[HELP_FLAG], |_| false) {
        Parsed::Help(None) => Ok(write_page(io, &help_page())),
        Parsed::Help(Some(_)) => Err(usage_fail(io.stderr, &usage_text(commands), None)),
        Parsed::Failed(reason) => Err(usage_fail(io.stderr, USAGE_HELP, Some(reason))),
        Parsed::Run(invocation) => match invocation.positionals() {
            [] => Ok(write_page(io, &root_page(commands))),
            [name] if !is_help_name(name.as_bytes()) => match topic_page(commands, name) {
                Some(page) => Ok(write_page(io, &page)),
                None => Err(usage_fail(io.stderr, &usage_text(commands), None)),
            },
            _ => Err(usage_fail(io.stderr, &usage_text(commands), None)),
        },
    }
}

/// Answers the help flag at the root. With no topic, the function prints the
/// root page. If the topic names a command, it prints the page of that
/// command, and the later arguments have no effect.
pub(crate) fn root_help(
    commands: &[Command],
    topic: Option<&OsStr>,
    io: &mut Io<'_>,
) -> Result<Done, Error> {
    let Some(name) = topic else {
        return Ok(write_page(io, &root_page(commands)));
    };
    match topic_page(commands, name) {
        Some(page) => Ok(write_page(io, &page)),
        None => Err(usage_fail(io.stderr, &usage_text(commands), None)),
    }
}

/// Answers the help flag after `command`. A topic gives the usage text, as in
/// the Go binary.
pub(crate) fn command_help(
    commands: &[Command],
    command: &Command,
    topic: Option<&OsStr>,
    io: &mut Io<'_>,
) -> Result<Done, Error> {
    match topic {
        None => Ok(write_page(io, &command_page(command))),
        Some(_) => Err(usage_fail(io.stderr, &usage_text(commands), None)),
    }
}

/// The page of the help command, of `completion` or of the command `name`.
/// `None` if `name` names no command.
fn topic_page(commands: &[Command], name: &OsStr) -> Option<String> {
    if is_help_name(name.as_bytes()) {
        return Some(help_page());
    }
    if is_completion_name(name.as_bytes()) {
        return Some(completion_page());
    }
    find_command(commands, name).map(command_page)
}

/// Writes `page` to stdout. The help printer of the Go binary discards a
/// write error, so a help run gives exit code 0 and an empty stderr. A pipe
/// with no reader still stops the process, because the process stdout raises
/// SIGPIPE.
pub(crate) fn write_page(io: &mut Io<'_>, page: &str) -> Done {
    let _ = io.stdout.write_all(page.as_bytes());
    Done::Help
}

/// The root page: the summary, the usage text, the commands and the root
/// flags. The help command comes first and `completion` comes last, as in
/// the Go binary.
fn root_page(commands: &[Command]) -> String {
    let mut rows = vec![(HELP_NAMES.join(", "), SUMMARY_HELP.to_owned())];
    rows.extend(
        commands
            .iter()
            .map(|command| (command.name.to_owned(), command.summary.to_owned())),
    );
    rows.push((COMPLETION_NAME.to_owned(), SUMMARY_COMPLETION.to_owned()));
    [
        section("NAME", [name_line("envelope", SUMMARY_ROOT)]),
        section("USAGE", usage_text(commands).lines()),
        section("COMMANDS", table(&rows)),
        section("GLOBAL OPTIONS", table(&flag_rows(ROOT_FLAGS))),
    ]
    .join("\n")
}

fn command_page(command: &Command) -> String {
    page(
        command.name,
        command.summary,
        command.usage,
        command.description,
        command.flags,
    )
}

fn help_page() -> String {
    page(HELP_NAMES[0], SUMMARY_HELP, USAGE_HELP, "", &[])
}

/// The page of `completion`. The shells are in its usage line and in its
/// description.
pub(crate) fn completion_page() -> String {
    page(
        COMPLETION_NAME,
        SUMMARY_COMPLETION,
        USAGE_COMPLETION,
        DESCRIPTION_COMPLETION,
        &[],
    )
}

/// The page of `completion <shell>`.
pub(crate) fn shell_page(shell: Shell) -> String {
    let name = format!("{COMPLETION_NAME} {}", shell.name());
    page(&name, shell.summary(), &format!("envelope {name}"), "", &[])
}

/// The page of one command. Each command has the help flag, so the flag
/// list ends with it.
fn page(name: &str, summary: &str, usage: &str, description: &str, flags: &[Flag]) -> String {
    let mut sections = vec![
        section("NAME", [name_line(&format!("envelope {name}"), summary)]),
        section("USAGE", usage.lines()),
    ];
    if !description.is_empty() {
        sections.push(section("DESCRIPTION", description.lines()));
    }
    let flags: Vec<Flag> = flags.iter().copied().chain([HELP_FLAG]).collect();
    sections.push(section("OPTIONS", table(&flag_rows(&flags))));
    sections.join("\n")
}

fn name_line(title: &str, summary: &str) -> String {
    if summary.is_empty() {
        title.to_owned()
    } else {
        format!("{title} - {summary}")
    }
}

/// A title line and each line with the indent. An empty line stays empty.
fn section<S: AsRef<str>>(title: &str, lines: impl IntoIterator<Item = S>) -> String {
    let mut text = format!("{title}:\n");
    for line in lines {
        let line = line.as_ref();
        if !line.is_empty() {
            text.push_str(INDENT);
            text.push_str(line);
        }
        text.push('\n');
    }
    text
}

/// Two columns. The first column has the width of its longest entry.
fn table(rows: &[(String, String)]) -> Vec<String> {
    let width = rows
        .iter()
        .map(|(term, _)| term.chars().count())
        .max()
        .unwrap_or(0);
    rows.iter()
        .map(|(term, text)| {
            format!("{term:<width$}{COLUMN_GAP}{text}")
                .trim_end()
                .to_owned()
        })
        .collect()
}

fn flag_rows(flags: &[Flag]) -> Vec<(String, String)> {
    flags.iter().map(flag_row).collect()
}

/// The names and the value of a flag, and its text. A list flag shows that it
/// can be repeated, and an integer flag shows its default, as in the Go
/// binary.
fn flag_row(flag: &Flag) -> (String, String) {
    let names = iter::once(flag.name)
        .chain(flag.alias)
        .map(|name| format!("-{name}"))
        .collect::<Vec<_>>()
        .join(", ");
    let (placeholder, text) = placeholder(flag);
    let term = match flag.kind {
        FlagKind::Boolean => names,
        FlagKind::PathList | FlagKind::StringList => {
            format!("{names} {placeholder} [ {names} {placeholder} ]")
        }
        FlagKind::Path | FlagKind::Integer { .. } => format!("{names} {placeholder}"),
    };
    let text = match flag.kind {
        FlagKind::Integer { default } => format!("{text} (default: {default})"),
        _ => text,
    };
    (term, text)
}

/// The text of a flag on a page, without the backticks of the placeholder.
pub(crate) fn flag_text(flag: &Flag) -> String {
    placeholder(flag).1
}

/// The placeholder of the value and the text of the flag. The placeholder is
/// the word in backticks in the help text, without the backticks. If the text
/// has no word in backticks, the placeholder is the name of the type, as in
/// `urfave/cli`.
fn placeholder(flag: &Flag) -> (&'static str, String) {
    if let Some((before, rest)) = flag.help.split_once('`')
        && let Some((word, after)) = rest.split_once('`')
    {
        return (word, format!("{before}{word}{after}"));
    }
    let placeholder = match flag.kind {
        FlagKind::Path | FlagKind::PathList | FlagKind::StringList => "string",
        FlagKind::Integer { .. } => "int",
        FlagKind::Boolean => "",
    };
    (placeholder, flag.help.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::COMMANDS;

    #[test]
    fn test_each_production_command_has_its_help_text() {
        for command in COMMANDS {
            assert!(
                !command.summary.is_empty(),
                "{} has no summary",
                command.name
            );
            assert!(
                !command.description.is_empty(),
                "{} has no description",
                command.name
            );
            for flag in command.flags {
                assert!(
                    !flag.help.is_empty(),
                    "{} -{} has no help text",
                    command.name,
                    flag.name
                );
                assert!(
                    flag.matches(b"help").is_none() && flag.matches(b"h").is_none(),
                    "{} -{} hides the help flag",
                    command.name,
                    flag.name
                );
            }
        }
        for flag in ROOT_FLAGS {
            assert!(!flag.help.is_empty(), "-{} has no help text", flag.name);
        }
    }

    #[test]
    fn test_flag_row_placeholder_and_default() {
        let row = |flag: Flag| flag_row(&flag);
        assert_eq!(
            row(Flag::required("out", FlagKind::Path).with_help("output `DIR`")),
            ("-out DIR".to_owned(), "output DIR".to_owned())
        );
        assert_eq!(
            row(Flag::optional("recipient", FlagKind::StringList).with_help("public age recipient")),
            (
                "-recipient string [ -recipient string ]".to_owned(),
                "public age recipient".to_owned()
            )
        );
        assert_eq!(
            row(Flag::optional("k", FlagKind::Integer { default: 3 }).with_help("shards")),
            ("-k int".to_owned(), "shards (default: 3)".to_owned())
        );
        assert_eq!(
            row(Flag::optional("x", FlagKind::Path).with_help("one `back tick")),
            ("-x string".to_owned(), "one `back tick".to_owned())
        );
        assert_eq!(
            row(HELP_FLAG),
            ("-help, -h".to_owned(), "show help".to_owned())
        );
    }
}
