//! `completion bash|zsh|fish`: a completion script on stdout.
//!
//! The Go source is `cmd/envelope/completion.go`. The Go binary takes its
//! scripts from `urfave/cli`, and those scripts call the binary with a hidden
//! flag. The port writes each script from static text and from the command
//! table and the flag tables, so a script calls no command of the binary
//! (architecture section 10). A script completes the command names, the flag
//! names of the current command, and file names after a path flag.
//!
//! A run of `completion` writes text only. It calls no handler of the table.

use std::ffi::OsString;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;

use crate::app::{Command, Done, Io, ROOT_FLAGS, usage_text};
use crate::error::{Error, UsageReason, usage_fail};
use crate::help::{self, HELP_FLAG, HELP_NAMES, Parsed, parse_with_help};
use crate::parser::{Flag, FlagKind};
use crate::usage::{SUMMARY_COMPLETION, SUMMARY_HELP, USAGE_COMPLETION};

/// The name of the command.
pub(crate) const COMPLETION_NAME: &str = "completion";

/// The reason of a usage error for no shell or an unknown shell. It is the
/// text of Go `configureCompletion`, which does not echo the token.
const NEEDS_A_SHELL: &str = "completion needs one of: bash, zsh, fish";

/// A shell that has a script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shell {
    Bash,
    Zsh,
    Fish,
}

impl Shell {
    /// The shells, in the order of the Go binary.
    const ALL: [Shell; 3] = [Shell::Bash, Shell::Zsh, Shell::Fish];

    /// The name on the command line.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Shell::Bash => "bash",
            Shell::Zsh => "zsh",
            Shell::Fish => "fish",
        }
    }

    /// The summary on the help page, as in `urfave/cli`.
    pub(crate) fn summary(self) -> &'static str {
        match self {
            Shell::Bash => "Output bash completion script",
            Shell::Zsh => "Output zsh completion script",
            Shell::Fish => "Output fish completion script",
        }
    }

    /// The shell with the name `name`. The name must be equal to the raw
    /// argument, as in the Go binary.
    fn from_name(name: &[u8]) -> Option<Shell> {
        Shell::ALL
            .into_iter()
            .find(|shell| shell.name().as_bytes() == name)
    }

    /// The script of the shell for the command table `commands`.
    fn script(self, commands: &[Command]) -> String {
        let contexts = contexts(commands);
        match self {
            Shell::Bash => [BASH_HEAD, &case_lines(&contexts), BASH_TAIL].concat(),
            Shell::Zsh => [ZSH_HEAD, &case_lines(&contexts), ZSH_TAIL].concat(),
            Shell::Fish => [FISH_HEAD, &fish_lines(&contexts)].concat(),
        }
    }
}

/// Reports if `name` is the name of the command.
pub(crate) fn is_completion_name(name: &[u8]) -> bool {
    name == COMPLETION_NAME.as_bytes()
}

/// Runs `completion` with the arguments after its name.
///
/// The parse has the structure of the Go binary, where each shell is a
/// subcommand of `completion`. The flags before the shell are the flags of
/// `completion`, and the flags after the shell are the flags of the shell.
/// Each level has only the help flag.
///
/// # Errors
///
/// Gives a usage error for no shell, an unknown shell, a flag that is not
/// the help flag, a positional argument after the shell, and a help topic
/// that is not a shell. Gives [`Error::Stdout`] if the write of the script
/// fails.
pub(crate) fn run_completion(
    commands: &[Command],
    args: &[OsString],
    io: &mut Io<'_>,
) -> Result<Done, Error> {
    let fail = |stderr: &mut dyn Write, reason| usage_fail(stderr, USAGE_COMPLETION, Some(reason));
    let is_shell = |name: &[u8]| Shell::from_name(name).is_some();
    let invocation = match parse_with_help(args, &[HELP_FLAG], is_shell) {
        Parsed::Run(invocation) => invocation,
        Parsed::Help(None) => return Ok(help::write_page(io, &help::completion_page())),
        Parsed::Help(Some(topic)) => {
            return match Shell::from_name(topic.as_bytes()) {
                Some(shell) => Ok(help::write_page(io, &help::shell_page(shell))),
                None => Err(usage_fail(io.stderr, &usage_text(commands), None)),
            };
        }
        Parsed::Failed(reason) => return Err(fail(io.stderr, reason)),
    };
    let shell_and_rest = invocation
        .positionals()
        .split_first()
        .and_then(|(name, rest)| Shell::from_name(name.as_bytes()).map(|shell| (shell, rest)));
    let Some((shell, rest)) = shell_and_rest else {
        let reason = UsageReason::Rejected(NEEDS_A_SHELL.as_bytes().to_vec());
        return Err(fail(io.stderr, reason));
    };
    match parse_with_help(rest, &[HELP_FLAG], |_| false) {
        Parsed::Run(invocation) if invocation.positionals().is_empty() => io
            .stdout
            .write_all(shell.script(commands).as_bytes())
            .map(|()| Done::Command)
            .map_err(Error::Stdout),
        Parsed::Run(_) => Err(fail(io.stderr, UsageReason::Positional)),
        Parsed::Help(None) => Ok(help::write_page(io, &help::shell_page(shell))),
        Parsed::Help(Some(_)) => Err(usage_fail(io.stderr, &usage_text(commands), None)),
        Parsed::Failed(reason) => Err(fail(io.stderr, reason)),
    }
}

/// One place on the command line where a script completes words: the root,
/// or the word after a command name.
#[derive(Debug)]
struct Context {
    /// The command name, or empty for the root.
    command: &'static str,
    /// The words that can come next, each with its summary: the command
    /// names at the root and after `help`, and the shell names after
    /// `completion`.
    words: Vec<(&'static str, &'static str)>,
    /// The flags of the command.
    flags: Vec<Flag>,
}

/// The contexts of the table `commands`: the root, `help`, each command of
/// the table, and `completion`. Each command has the help flag.
fn contexts(commands: &[Command]) -> Vec<Context> {
    let topics: Vec<(&'static str, &'static str)> = commands
        .iter()
        .map(|command| (command.name, command.summary))
        .chain([(COMPLETION_NAME, SUMMARY_COMPLETION)])
        .collect();
    let help_name = HELP_NAMES[0];
    let mut contexts = vec![
        Context {
            command: "",
            words: [vec![(help_name, SUMMARY_HELP)], topics.clone()].concat(),
            flags: ROOT_FLAGS.to_vec(),
        },
        Context {
            command: help_name,
            words: topics,
            flags: vec![HELP_FLAG],
        },
    ];
    contexts.extend(commands.iter().map(|command| Context {
        command: command.name,
        words: Vec::new(),
        flags: [command.flags, &[HELP_FLAG]].concat(),
    }));
    contexts.push(Context {
        command: COMPLETION_NAME,
        words: Shell::ALL
            .iter()
            .map(|shell| (shell.name(), shell.summary()))
            .collect(),
        flags: vec![HELP_FLAG],
    });
    contexts
}

/// The name and the alias of a flag, without dashes.
fn names(flag: &Flag) -> impl Iterator<Item = &'static str> {
    [Some(flag.name), flag.alias].into_iter().flatten()
}

/// The names of a flag on the command line, each with one dash.
fn flag_names(flag: &Flag) -> impl Iterator<Item = String> {
    names(flag).map(|name| format!("-{name}"))
}

/// Reports if the value of `flag` is a path, so that a script completes a
/// file name after it.
fn takes_a_path(flag: &Flag) -> bool {
    matches!(flag.kind, FlagKind::Path | FlagKind::PathList)
}

/// The branches of the `case` statement of the bash and the zsh script: one
/// line for each context. A line sets the words, the flags and the path
/// flags of the context. The names of the tables have only letters, digits
/// and dashes (a test checks it), so a name needs no quotes.
fn case_lines(contexts: &[Context]) -> String {
    let mut text = String::new();
    for context in contexts {
        let pattern = if context.command.is_empty() {
            "''"
        } else {
            context.command
        };
        let words: Vec<&str> = context.words.iter().map(|(word, _)| *word).collect();
        let flags: Vec<String> = context.flags.iter().flat_map(flag_names).collect();
        let paths: Vec<String> = context
            .flags
            .iter()
            .filter(|flag| takes_a_path(flag))
            .flat_map(flag_names)
            .collect();
        text.push_str(&format!(
            "        {pattern}) names='{}'; flags='{}'; paths='{}' ;;\n",
            words.join(" "),
            flags.join(" "),
            paths.join(" ")
        ));
    }
    text
}

/// The `complete` lines of the fish script: one line for each word and for
/// each flag name of each context. A flag line has the form with one dash
/// (`-o`) and the form with two dashes (`-l`), because the parser accepts
/// both.
fn fish_lines(contexts: &[Context]) -> String {
    let mut text = String::new();
    for context in contexts {
        let condition = if context.command.is_empty() {
            "__envelope_at".to_owned()
        } else {
            format!("__envelope_at {}", context.command)
        };
        let line = |arguments: &str, description: &str| {
            let mut line = format!("complete -c envelope -n '{condition}' {arguments}");
            if !description.is_empty() {
                line.push_str(" -d ");
                line.push_str(&fish_quote(description));
            }
            line.push('\n');
            line
        };
        for (word, summary) in &context.words {
            text.push_str(&line(&format!("-a '{word}'"), summary));
        }
        for flag in &context.flags {
            let value = match flag.kind {
                FlagKind::Path | FlagKind::PathList => " -r -F",
                FlagKind::StringList | FlagKind::Integer { .. } => " -x",
                FlagKind::Boolean => "",
            };
            let description = help::flag_text(flag);
            for name in names(flag) {
                text.push_str(&line(&format!("-o {name} -l {name}{value}"), &description));
            }
        }
    }
    text
}

/// `text` in single quotes for fish. fish reads `\\` and `\'` in single
/// quotes as escapes.
fn fish_quote(text: &str) -> String {
    format!("'{}'", text.replace('\\', "\\\\").replace('\'', "\\'"))
}

/// The bash script before the branches of the `case` statement. The script
/// runs in bash 3.2 and with `set -u`, so each variable has a value. The function finds the command name: the first word
/// that is not a flag. After a `--` that follows the command name, it gives
/// no flag, because the flags end there. It gives no word after a path flag,
/// and then bash completes a file name (`complete -o default`).
const BASH_HEAD: &str = r#"# bash completion for envelope.
# Load it with: eval "$(envelope completion bash)"

_envelope() {
    local cur prev cmd ended names flags paths i
    COMPREPLY=()
    cur=${COMP_WORDS[COMP_CWORD]}
    prev=${COMP_WORDS[COMP_CWORD-1]}
    cmd=
    ended=
    names=
    flags=
    paths=
    for ((i = 1; i < COMP_CWORD; i++)); do
        case ${COMP_WORDS[i]} in
            --) [[ -n $cmd ]] && ended=1 ;;
            -*) ;;
            *) [[ -z $cmd ]] && cmd=${COMP_WORDS[i]} ;;
        esac
    done
    case $cmd in
"#;

/// The bash script after the branches of the `case` statement. A word that
/// starts with two dashes completes the flags with two dashes.
const BASH_TAIL: &str = r#"    esac
    if [[ -n $ended ]]; then
        flags=
    fi
    case $prev in
        --*) prev=${prev#-} ;;
    esac
    case $prev in
        -*)
            case " $paths " in
                *" $prev "*) return 0 ;;
            esac
            ;;
    esac
    case $cur in
        --*) COMPREPLY=($(compgen -P - -W "$flags" -- "${cur#-}")) ;;
        *) COMPREPLY=($(compgen -W "$names $flags" -- "$cur")) ;;
    esac
}

complete -o default -F _envelope envelope
"#;

/// The zsh script before the branches of the `case` statement. The file
/// works with `source` and as an autoloaded function in `fpath`. The rules
/// are the rules of the bash script.
const ZSH_HEAD: &str = r#"#compdef envelope
# zsh completion for envelope.
# Load it with: source <(envelope completion zsh)

_envelope() {
    local cmd ended prev names flags paths
    local -i i
    cmd=
    ended=
    for ((i = 2; i < CURRENT; i++)); do
        case ${words[i]} in
            --) [[ -n $cmd ]] && ended=1 ;;
            -*) ;;
            *) [[ -z $cmd ]] && cmd=${words[i]} ;;
        esac
    done
    case $cmd in
"#;

/// The zsh script after the branches of the `case` statement.
const ZSH_TAIL: &str = r#"    esac
    if [[ -n $ended ]]; then
        flags=
        paths=
    fi
    prev=${words[CURRENT-1]}
    case $prev in
        --*) prev=${prev#-} ;;
    esac
    case $prev in
        -*)
            case " $paths " in
                *" $prev "*) _files; return ;;
            esac
            ;;
    esac
    case $PREFIX in
        --*) compadd -- ${${=flags}/#-/--} ;;
        *) compadd -- ${=names} ${=flags} ;;
    esac
}

if [[ $funcstack[1] == _envelope ]]; then
    _envelope "$@"
else
    compdef _envelope envelope
fi
"#;

/// The fish script before the `complete` lines. `__envelope_at` is true if
/// the command name is its argument, or if there is no command name and no
/// argument. fish itself gives no flag after `--`.
const FISH_HEAD: &str = r#"# fish completion for envelope.
# Save it with: envelope completion fish > ~/.config/fish/completions/envelope.fish

function __envelope_command
    set -l tokens (commandline -opc)
    set -e tokens[1]
    for token in $tokens
        switch $token
            case '-*'
            case '*'
                echo $token
                return 0
        end
    end
end

function __envelope_at
    set -l cmd (__envelope_command)
    test "$cmd" = "$argv[1]"
end

complete -c envelope -f
"#;

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;
    use crate::app::COMMANDS;

    /// What a script completes in one context.
    #[derive(Debug, Default, PartialEq, Eq)]
    struct Completions {
        words: BTreeSet<String>,
        flags: BTreeSet<String>,
        paths: BTreeSet<String>,
    }

    fn set<'a>(items: impl IntoIterator<Item = &'a str>) -> BTreeSet<String> {
        items.into_iter().map(str::to_owned).collect()
    }

    /// The names of the flags in `flags`, with one dash, read from the table
    /// and not from the code of the scripts.
    fn names_of<'a>(flags: impl IntoIterator<Item = &'a Flag>) -> BTreeSet<String> {
        let mut names = BTreeSet::new();
        for flag in flags {
            names.insert(format!("-{}", flag.name));
            if let Some(alias) = flag.alias {
                names.insert(format!("-{alias}"));
            }
        }
        names
    }

    /// What each context must complete, from the tables of the binary.
    fn expected(commands: &[Command]) -> BTreeMap<String, Completions> {
        let topics = commands
            .iter()
            .map(|c| c.name)
            .chain(["completion"])
            .collect::<Vec<_>>();
        let help = [HELP_FLAG];
        let mut map = BTreeMap::new();
        map.insert(
            String::new(),
            Completions {
                words: set(["help"].into_iter().chain(topics.iter().copied())),
                flags: names_of(ROOT_FLAGS),
                paths: BTreeSet::new(),
            },
        );
        map.insert(
            "help".to_owned(),
            Completions {
                words: set(topics.iter().copied()),
                flags: names_of(&help),
                paths: BTreeSet::new(),
            },
        );
        for command in commands {
            let flags: Vec<&Flag> = command.flags.iter().chain(&help).collect();
            map.insert(
                command.name.to_owned(),
                Completions {
                    words: BTreeSet::new(),
                    flags: names_of(flags.iter().copied()),
                    paths: names_of(
                        flags.iter().copied().filter(|flag| {
                            matches!(flag.kind, FlagKind::Path | FlagKind::PathList)
                        }),
                    ),
                },
            );
        }
        map.insert(
            "completion".to_owned(),
            Completions {
                words: set(["bash", "zsh", "fish"]),
                flags: names_of(&help),
                paths: BTreeSet::new(),
            },
        );
        map
    }

    /// The text between `start` and the next single quote after it.
    fn quoted<'a>(line: &'a str, start: &str) -> Option<&'a str> {
        let rest = &line[line.find(start)? + start.len()..];
        rest.split_once('\'').map(|(value, _)| value)
    }

    /// Reads the branches of the `case` statement of the bash or the zsh
    /// script.
    fn read_cases(script: &str) -> BTreeMap<String, Completions> {
        let mut map = BTreeMap::new();
        for line in script.lines().map(str::trim) {
            let Some((pattern, _)) = line.split_once(") names='") else {
                continue;
            };
            let field = |name: &str| {
                set(quoted(line, &format!("{name}='"))
                    .expect("a field")
                    .split_whitespace())
            };
            let context = Completions {
                words: field("names"),
                flags: field("flags"),
                paths: field("paths"),
            };
            let pattern = if pattern == "''" { "" } else { pattern };
            assert!(
                map.insert(pattern.to_owned(), context).is_none(),
                "two branches for {pattern:?}"
            );
        }
        map
    }

    /// Reads the `complete` lines of the fish script.
    fn read_fish(script: &str) -> BTreeMap<String, Completions> {
        let mut map: BTreeMap<String, Completions> = BTreeMap::new();
        let start = "complete -c envelope -n '__envelope_at";
        for line in script.lines().filter(|line| line.starts_with(start)) {
            let condition = quoted(line, "-n '").expect("a condition");
            let command = condition.trim_start_matches("__envelope_at").trim();
            let context = map.entry(command.to_owned()).or_default();
            let rest = &line[start.len()..];
            if let Some(word) = quoted(rest, " -a '") {
                context.words.insert(word.to_owned());
            }
            if let Some((_, after)) = rest.split_once(" -o ") {
                let tokens: Vec<&str> = after.split_whitespace().take(3).collect();
                let [name, "-l", long] = tokens[..] else {
                    panic!("a flag line with no -l: {line}");
                };
                assert_eq!(long, name, "the two forms of -{name}: {line}");
                context.flags.insert(format!("-{name}"));
                if after.contains(" -F") {
                    context.paths.insert(format!("-{name}"));
                }
            }
        }
        map
    }

    // Each flag of the parser tables is in each script, with file names
    // after each path flag, and no script has a flag that the tables do not
    // have. The same holds for the command names and the shell names.
    #[test]
    fn test_each_script_has_the_names_of_the_tables() {
        let want = expected(COMMANDS);
        assert_eq!(read_cases(&Shell::Bash.script(COMMANDS)), want, "bash");
        assert_eq!(read_cases(&Shell::Zsh.script(COMMANDS)), want, "zsh");
        assert_eq!(read_fish(&Shell::Fish.script(COMMANDS)), want, "fish");
    }

    // The scripts put the names of the tables in the shell code with no
    // quotes, so each name has only lowercase letters, digits and dashes.
    #[test]
    fn test_names_of_the_tables_need_no_quotes() {
        let is_plain = |name: &str| {
            name.starts_with(|c: char| c.is_ascii_lowercase())
                && name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        };
        for context in contexts(COMMANDS) {
            assert!(
                context.command.is_empty() || is_plain(context.command),
                "{context:?}"
            );
            for (word, _) in &context.words {
                assert!(is_plain(word), "{word}");
            }
            for flag in &context.flags {
                assert!(
                    flag_names(flag).all(|name| is_plain(&name[1..])),
                    "{flag:?}"
                );
            }
        }
    }

    #[test]
    fn test_fish_quote() {
        assert_eq!(fish_quote("show help"), "'show help'");
        assert_eq!(fish_quote(r"it's a \ x"), r"'it\'s a \\ x'");
    }

    // The fish line of each kind of flag: a path takes a file name, another
    // value takes no file name, and a boolean takes no value.
    #[test]
    fn test_fish_lines_of_each_kind() {
        let script = Shell::Fish.script(COMMANDS);
        for line in [
            "complete -c envelope -n '__envelope_at split' -o in -l in -r -F -d 'input FILE'\n",
            "complete -c envelope -n '__envelope_at split' -o k -l k -x -d 'shards needed to restore'\n",
            "complete -c envelope -n '__envelope_at split' -o recipient -l recipient -x -d 'public age recipient'\n",
            "complete -c envelope -n '__envelope_at' -o version -l version -d 'print version and dependency pins'\n",
            "complete -c envelope -n '__envelope_at' -a 'split' -d 'encrypt a file and write n shards'\n",
            "complete -c envelope -n '__envelope_at completion' -a 'fish' -d 'Output fish completion script'\n",
            "complete -c envelope -n '__envelope_at restore' -o h -l h -d 'show help'\n",
        ] {
            assert!(script.contains(line), "{line}");
        }
    }

    #[test]
    fn test_shell_names() {
        for shell in Shell::ALL {
            assert_eq!(Shell::from_name(shell.name().as_bytes()), Some(shell));
            assert!(shell.summary().contains(shell.name()));
        }
        for name in ["pwsh", "Bash", " bash", "", "bash "] {
            assert_eq!(Shell::from_name(name.as_bytes()), None, "{name:?}");
        }
    }
}
