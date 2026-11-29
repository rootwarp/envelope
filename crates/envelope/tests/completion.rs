//! The command `completion bash|zsh|fish`.
//!
//! The tests call `run` and `run_with` in the process. They port
//! `cmd/envelope/completion_test.go` and the completion rows of
//! `cmd/envelope/matrix_test.go`. The Go binary of this tree gave each
//! expected stderr. The page of `completion` and the hidden flag of the Go
//! scripts are different in the port (known-differences.md).
//!
//! The shell tests run `bash`, `zsh` and `fish` where the shell is on the
//! machine. If a shell is absent, the test prints a message and skips it.

use std::ffi::OsString;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use envelope::{Action, Command, Error, Flag, FlagKind, Invocation, Io};

const EXIT_OK: i32 = 0;
const EXIT_USAGE: i32 = 2;

/// A synthetic argument: never a path and never a usage substring, so an echo
/// is obvious. The Go tests use the same marker.
const USAGE_MARK: &str = "MARKERxyzzy";

/// The usage line of `completion`, as Go `usageCompletion` prints it.
const USAGE_COMPLETION: &str = "envelope completion bash|zsh|fish\n";

/// The text of Go `configureCompletion` for no shell and an unknown shell.
const NEEDS_A_SHELL: &str = "completion needs one of: bash, zsh, fish\n";

/// The Go constant `usageAll` of `cmd/envelope/usage.go`, byte for byte.
const GO_USAGE_ALL: &str = "\
envelope keygen  -out identity.txt
envelope bind    -identity stub.txt -recipient age1... -out bundle.txt
envelope bind    -bundle bundle.txt -add-recipient age1...
envelope bind    -bundle bundle.txt -replace-identity stub.txt
envelope split   -identity identity.txt -in secret.bin -out shards/ [-k 3] [-n 5]
envelope restore -identity identity.txt -in shards/ -out secret.bin
envelope verify -identity identity.txt -in shards/
envelope recipient -identity identity.txt
envelope help [command]
envelope completion bash|zsh|fish
envelope -version
";

/// The page of `completion`.
const COMPLETION_PAGE: &str = "\
NAME:
   envelope completion - Output shell completion script for bash, zsh, or fish

USAGE:
   envelope completion bash|zsh|fish

DESCRIPTION:
   Output shell completion script for bash, zsh, or fish.
   Source the output to enable completion.

   # .bashrc
   eval \"$(envelope completion bash)\"

   # .zshrc
   source <(envelope completion zsh)

   # fish
   envelope completion fish > ~/.config/fish/completions/envelope.fish

OPTIONS:
   -help, -h  show help
";

/// The page of `completion bash`. The summary is the Go text.
const BASH_PAGE: &str = "\
NAME:
   envelope completion bash - Output bash completion script

USAGE:
   envelope completion bash

OPTIONS:
   -help, -h  show help
";

/// The streams and the exit code of one run.
#[derive(Debug)]
struct Outcome {
    code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl Outcome {
    fn out_text(&self) -> String {
        String::from_utf8(self.stdout.clone()).expect("stdout is UTF-8")
    }

    fn err_text(&self) -> String {
        String::from_utf8(self.stderr.clone()).expect("stderr is UTF-8")
    }

    /// Asserts a usage error with exactly `stderr` on stderr, nothing on
    /// stdout and no echo of the marker.
    fn assert_usage(&self, name: &str, stderr: &str) {
        assert_eq!(self.code, EXIT_USAGE, "{name}: {self:?}");
        assert!(
            self.stdout.is_empty(),
            "{name}: stdout {:?}",
            self.out_text()
        );
        assert_eq!(self.err_text(), stderr, "{name}");
        assert!(!self.err_text().contains(USAGE_MARK), "{name}: marker");
    }

    /// Asserts exit code 0, an empty stderr, and gives stdout.
    fn success(&self, name: &str) -> String {
        assert_eq!(self.code, EXIT_OK, "{name}: {self:?}");
        assert!(
            self.stderr.is_empty(),
            "{name}: stderr {:?}",
            self.err_text()
        );
        self.out_text()
    }
}

fn args(list: &[&str]) -> Vec<OsString> {
    list.iter().map(OsString::from).collect()
}

/// Runs the production table.
fn run(list: &[&str]) -> Outcome {
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let code = envelope::run(
        &args(list),
        &mut stdout,
        &mut stderr,
        envelope::Signals::default(),
    );
    Outcome {
        code,
        stdout,
        stderr,
    }
}

/// Runs the test table.
fn run_table(list: &[&str]) -> Outcome {
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let code = envelope::run_with(
        COMMANDS,
        &args(list),
        &mut stdout,
        &mut stderr,
        envelope::Signals::default(),
    );
    Outcome {
        code,
        stdout,
        stderr,
    }
}

/// The script of `shell` from the production table.
fn script(shell: &str) -> String {
    run(&["completion", shell]).success(shell)
}

// Ported from completion_test.go TestCompletionScripts: completion bash, zsh
// and fish each print a script and no home path.
#[test]
fn test_completion_scripts() {
    let tmp = std::env::temp_dir();
    let tmp = tmp.to_str().expect("UTF-8");
    for shell in ["bash", "zsh", "fish"] {
        let out = script(shell);
        assert!(out.contains("envelope"), "{shell}: {out}");
        for needle in ["/Users/", "/home/", tmp] {
            assert!(!out.contains(needle), "{shell}: script contains {needle}");
        }
        // A script calls no command of the binary: it has no hidden flag.
        assert!(!out.contains("generate-shell-completion"), "{shell}: {out}");
    }
}

// The flag forms of the Go parser select the same script.
#[test]
fn test_completion_flag_forms() {
    let bash = script("bash");
    for list in [
        &["completion", "--", "bash"][..],
        &["completion", "bash", "--"],
        &["completion", "--help=false", "bash"],
        &["completion", "bash", "-h=false"],
        &["completion", "bash", "--help=false"],
    ] {
        assert_eq!(run(list).success(&format!("{list:?}")), bash, "{list:?}");
    }
}

// Ported from matrix_test.go ("completion", "completion MARK") and from Go
// configureCompletion: no shell and an unknown shell give one message, with
// no echo of the token. pwsh is an unknown shell in the port.
#[test]
fn test_completion_needs_a_shell() {
    let want = format!("{NEEDS_A_SHELL}{USAGE_COMPLETION}");
    for list in [
        &["completion"][..],
        &["completion", USAGE_MARK],
        &["completion", "pwsh"],
        &["completion", "Bash"],
        &["completion", " bash"],
        &["completion", ""],
        &["completion", "-"],
        &["completion", "-", "bash"],
        &["completion", "help"],
        &["completion", "h"],
        &["completion", "-h=false"],
        &["completion", USAGE_MARK, "bash"],
        &["completion", "pwsh", USAGE_MARK],
    ] {
        run(list).assert_usage(&format!("{list:?}"), &want);
    }
}

// Ported from matrix_test.go ("completion bash extra", "completion bash
// -bogus") and the -bogus probe of TestEveryCommandHasHooks: the usage line
// of completion follows each reason.
#[test]
fn test_completion_usage_errors() {
    let positional = format!("unexpected positional argument\n{USAGE_COMPLETION}");
    let bogus = format!("flag provided but not defined: -bogus\n{USAGE_COMPLETION}");
    let version = format!("flag provided but not defined: -version\n{USAGE_COMPLETION}");
    let rows: &[(&[&str], &str)] = &[
        (&["completion", "bash", "extra"], &positional),
        (&["completion", "bash", USAGE_MARK], &positional),
        (&["completion", "fish", "fish"], &positional),
        (&["completion", "bash", "-bogus"], &bogus),
        (&["completion", "bash", "--bogus"], &bogus),
        (&["completion", "-bogus"], &bogus),
        (&["completion", "-bogus", "bash"], &bogus),
        (&["completion", USAGE_MARK, "-bogus"], &bogus),
        (&["completion", "-bogus", "-h"], &bogus),
        (&["completion", "bash", "-bogus", "-h"], &bogus),
        (&["completion", "-version"], &version),
        (&["completion", "bash", "-version"], &version),
        (
            &["completion", "-h=foo"],
            &format!("invalid value \"foo\" for flag -h: parse error\n{USAGE_COMPLETION}"),
        ),
    ];
    for (list, want) in rows {
        run(list).assert_usage(&format!("{list:?}"), want);
    }
}

// Help for completion prints a page on stdout and exits 0. As in the Go
// binary, a help flag before a parse error wins, and a topic that is not a
// shell gives the usage text.
#[test]
fn test_completion_help() {
    for list in [
        &["completion", "-h"][..],
        &["completion", "--help"],
        &["completion", "-help"],
        &["completion", "-h", "-bogus"],
        &["completion", "-h", "-h"],
        &["help", "completion"],
        &["h", "completion"],
        &["-h", "completion"],
        &["--help", "completion", "extra"],
    ] {
        let name = format!("{list:?}");
        assert_eq!(run(list).success(&name), COMPLETION_PAGE, "{name}");
    }
    for list in [
        &["completion", "bash", "-h"][..],
        &["completion", "-h", "bash"],
        &["completion", "-h", "bash", USAGE_MARK],
        &["completion", "bash", "-h", "-bogus"],
    ] {
        let name = format!("{list:?}");
        assert_eq!(run(list).success(&name), BASH_PAGE, "{name}");
    }
    let zsh = run(&["completion", "zsh", "--help"]).success("zsh --help");
    assert!(
        zsh.starts_with("NAME:\n   envelope completion zsh - Output zsh completion script\n"),
        "{zsh}"
    );
    for list in [
        &["completion", "-h", USAGE_MARK][..],
        &["completion", USAGE_MARK, "-h"],
        &["completion", "bash", "-h", USAGE_MARK],
        &["completion", "-h", "pwsh"],
        &["help", "completion", "bash"],
        &["help", "completion", "-h"],
    ] {
        run(list).assert_usage(&format!("{list:?}"), GO_USAGE_ALL);
    }
}

/// The number of calls of [`record`].
static HANDLER_CALLS: AtomicUsize = AtomicUsize::new(0);

/// The handler of each command of the test table. A completion run must not
/// call it.
fn record(_: &Invocation, io: &mut Io<'_>) -> Result<(), Error> {
    HANDLER_CALLS.fetch_add(1, Ordering::SeqCst);
    io.stdout.write_all(b"ACTED\n").map_err(Error::Stdout)
}

/// A test table with one path flag. Its handler counts its calls.
const COMMANDS: &[Command] = &[Command {
    name: "probe",
    summary: "probe the table",
    usage: "envelope probe -file f",
    description: "",
    flags: &[Flag::required("file", FlagKind::Path).with_help("a `FILE`")],
    action: Action::Run(record),
}];

// A completion run never calls a pipeline function: the script, the help
// pages and the usage errors of completion call no handler. The script is
// the script of the table of the run.
#[test]
fn test_completion_never_calls_a_handler() {
    for shell in ["bash", "zsh", "fish"] {
        let out = run_table(&["completion", shell]).success(shell);
        assert!(out.contains("probe") && out.contains("file"), "{out}");
        assert!(!out.contains("ACTED"), "{shell}: {out}");
    }
    for list in [
        &["completion", "-h"][..],
        &["completion", "bash", "-h"],
        &["help", "completion"],
        &["completion"],
        &["completion", "bash", "-file", "x"],
        &["completion", "bash", "probe"],
    ] {
        let out = run_table(list);
        assert!(!out.out_text().contains("ACTED"), "{list:?}: {out:?}");
    }
    assert_eq!(HANDLER_CALLS.load(Ordering::SeqCst), 0, "a handler ran");
}

// The usage text equals the Go constant usageAll byte for byte. completion
// is the line before -version.
#[test]
fn test_usage_text_is_the_go_text() {
    run(&[]).assert_usage("bare", GO_USAGE_ALL);
    run(&[USAGE_MARK]).assert_usage("unknown", GO_USAGE_ALL);
}

// Ported from help_test.go TestSuggestion: completion is a suggestion target,
// as in the Go binary.
#[test]
fn test_completion_suggestion() {
    let want = format!("did you mean \"completion\"?\n{GO_USAGE_ALL}");
    for typo in ["completio", "compleion", "Completion", "completions"] {
        run(&[typo]).assert_usage(typo, &want);
    }
}

/// A directory under the temporary directory for one test. Drop removes it.
struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> TestDir {
        let path =
            std::env::temp_dir().join(format!("envelope-completion-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).expect("create the test directory");
        TestDir(path)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().expect("UTF-8").to_owned()
    }

    fn is_empty(&self) -> bool {
        std::fs::read_dir(&self.0)
            .expect("read the test directory")
            .next()
            .is_none()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// Ported from completion_test.go TestCompletionNeverActs and
// TestRootCompletion. The port has no hidden flag --generate-shell-completion
// (known-differences.md). The flag is an unknown flag: exit code 2, the usage
// line, and no file.
#[test]
fn test_hidden_completion_flag_is_unknown() {
    let dir = TestDir::new("hidden");
    let flag = "--generate-shell-completion";
    let reason = "flag provided but not defined: -generate-shell-completion\n";
    let (id, input, out) = (dir.path("id"), dir.path("in"), dir.path("out"));
    let rows: &[(&[&str], &str)] = &[
        (
            &["keygen", "-out", &out, flag],
            "envelope keygen  -out identity.txt\n",
        ),
        (
            &["split", "-identity", &id, "-in", &input, "-out", &out, flag],
            "envelope split   -identity identity.txt -in secret.bin -out shards/ [-k 3] [-n 5]\n",
        ),
        (
            &[
                "restore",
                "-identity",
                &id,
                "-in",
                &input,
                "-out",
                &out,
                flag,
            ],
            "envelope restore -identity identity.txt -in shards/ -out secret.bin\n",
        ),
        (
            &["split", flag],
            "envelope split   -identity identity.txt -in secret.bin -out shards/ [-k 3] [-n 5]\n",
        ),
        (&[flag], GO_USAGE_ALL),
    ];
    for (list, usage) in rows {
        run(list).assert_usage(&format!("{list:?}"), &format!("{reason}{usage}"));
    }
    // The check of the flag comes after the parse: an earlier parse error
    // gives its own text, and a help flag gives the page.
    run(&["split", "-bogus", flag]).assert_usage(
        "split -bogus",
        "flag provided but not defined: -bogus\n\
         envelope split   -identity identity.txt -in secret.bin -out shards/ [-k 3] [-n 5]\n",
    );
    let page = run(&["keygen", "-h", flag]).success("keygen -h");
    assert!(page.starts_with("NAME:\n   envelope keygen - "), "{page}");
    assert!(dir.is_empty(), "a command made a file");
}

/// Runs the built binary with `args` in the directory `dir`.
#[expect(
    clippy::disallowed_types,
    reason = "the test runs the built binary in a scratch directory"
)]
fn envelope_in(dir: &Path, args: &[&str]) -> Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_envelope"))
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .expect("run the envelope binary")
}

/// The names in the directory `dir`, sorted.
fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("read the directory")
        .map(|entry| {
            entry
                .expect("a directory entry")
                .file_name()
                .into_string()
                .expect("UTF-8")
        })
        .collect();
    names.sort();
    names
}

// An old Go completion script appends --generate-shell-completion to the
// words before the cursor, so the flag can be the value of a path flag. If
// the last argument is the flag, no command runs: the unknown-flag text, the
// usage line of the command and exit code 2. The commands run in a scratch
// directory with a real identity and a real shard set, so that a command
// that runs makes a file there.
#[test]
fn test_hidden_flag_as_the_last_value_runs_no_command() {
    let dir = TestDir::new("hidden-value");
    let root = dir.0.as_path();
    let flag = "--generate-shell-completion";
    let reason = "flag provided but not defined: -generate-shell-completion\n";
    let made = envelope_in(root, &["keygen", "-out", "id.txt"]);
    assert_eq!(
        made.status.code(),
        Some(EXIT_OK),
        "keygen: {:?}",
        made.stderr
    );
    std::fs::write(root.join("in.bin"), b"a secret of the test").expect("write the input");
    let made = envelope_in(
        root,
        &[
            "split",
            "-identity",
            "id.txt",
            "-in",
            "in.bin",
            "-out",
            "shards",
        ],
    );
    assert_eq!(
        made.status.code(),
        Some(EXIT_OK),
        "split: {:?}",
        made.stderr
    );
    let shards = names_in(&root.join("shards"));
    let rows: &[(&[&str], &str)] = &[
        (
            &["keygen", "-out", flag],
            "envelope keygen  -out identity.txt\n",
        ),
        (
            &[
                "split",
                "-identity",
                "id.txt",
                "-in",
                "in.bin",
                "-out",
                flag,
            ],
            "envelope split   -identity identity.txt -in secret.bin -out shards/ [-k 3] [-n 5]\n",
        ),
        (
            &[
                "restore",
                "-identity",
                "id.txt",
                "-in",
                "shards",
                "-out",
                flag,
            ],
            "envelope restore -identity identity.txt -in shards/ -out secret.bin\n",
        ),
        (
            &[
                "split",
                "-identity",
                "id.txt",
                "-in",
                "in.bin",
                "-out",
                "x",
                "--",
                flag,
            ],
            "envelope split   -identity identity.txt -in secret.bin -out shards/ [-k 3] [-n 5]\n",
        ),
    ];
    for (list, usage) in rows {
        let out = envelope_in(root, list);
        assert_eq!(out.status.code(), Some(EXIT_USAGE), "{list:?}: {out:?}");
        assert!(out.stdout.is_empty(), "{list:?}: {out:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            format!("{reason}{usage}"),
            "{list:?}"
        );
    }
    assert_eq!(
        names_in(root),
        ["id.txt", "in.bin", "shards"],
        "a command made a file"
    );
    assert_eq!(
        names_in(&root.join("shards")),
        shards,
        "a command changed the shards"
    );
}

/// The scratch directory of the shell tests. Its directory `bin` holds a
/// recorder named `envelope`, which is first on the PATH of each shell. The
/// recorder writes a line to the file `calls` for each call, so a test can
/// show that a script calls no command of the binary. Each shell runs in the
/// directory `work`, which holds only the file `secret.bin`, for the file
/// completion of fish.
struct ShellDir(TestDir);

impl ShellDir {
    fn new(name: &str) -> ShellDir {
        let dir = TestDir::new(name);
        let bin = dir.0.join("bin");
        std::fs::create_dir(&bin).expect("create the directory of the recorder");
        let recorder = bin.join("envelope");
        std::fs::write(
            &recorder,
            "#!/bin/sh\necho \"$@\" >> \"$(dirname \"$0\")/../calls\"\n",
        )
        .expect("write the recorder");
        std::fs::set_permissions(&recorder, std::fs::Permissions::from_mode(0o755))
            .expect("make the recorder executable");
        let work = dir.0.join("work");
        std::fs::create_dir(&work).expect("create the work directory");
        std::fs::write(work.join("secret.bin"), b"").expect("write a file");
        ShellDir(dir)
    }

    fn root(&self) -> &Path {
        &self.0.0
    }

    /// The PATH of a shell: the recorder first, then the PATH of the test.
    fn path_variable(&self) -> OsString {
        let mut path = self.root().join("bin").into_os_string();
        if let Some(inherited) = std::env::var_os("PATH") {
            path.push(":");
            path.push(inherited);
        }
        path
    }

    /// Asserts that no run called the recorder.
    fn assert_no_call(&self, name: &str) {
        let calls = self.root().join("calls");
        assert!(
            !calls.exists(),
            "{name}: the script called envelope: {:?}",
            std::fs::read_to_string(&calls)
        );
    }

    /// Runs `program` with `args` in the directory, with the recorder first
    /// on PATH and with `stdin` on its standard input. Gives `None` if the
    /// program is not on the machine. Asserts that the run did not call the
    /// recorder.
    #[expect(
        clippy::disallowed_types,
        reason = "the shell tests run the shells of the machine"
    )]
    fn shell(&self, program: &str, args: &[&str], stdin: &str) -> Option<Output> {
        let child = std::process::Command::new(program)
            .args(args)
            .current_dir(self.root().join("work"))
            .env("PATH", self.path_variable())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        let mut child = match child {
            Ok(child) => child,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
            Err(error) => panic!("start {program}: {error}"),
        };
        child
            .stdin
            .take()
            .expect("the stdin of the shell")
            .write_all(stdin.as_bytes())
            .expect("write the script to the shell");
        let out = child.wait_with_output().expect("wait for the shell");
        self.assert_no_call(program);
        Some(out)
    }
}

/// The shell `program` on the machine, or a message that the test skips it.
fn skip_message(program: &str) {
    eprintln!("skip: {program} is not on this machine");
}

// Each script passes the syntax check of its shell, where the shell is on
// the machine.
#[test]
fn test_scripts_pass_the_syntax_check() {
    let dir = ShellDir::new("syntax");
    let checks: [(&str, &[&str]); 3] = [
        ("bash", &["--norc", "--noprofile", "-n"]),
        ("zsh", &["-f", "-n"]),
        ("fish", &["--no-config", "--no-execute"]),
    ];
    for (program, check) in checks {
        let text = script(program);
        let Some(out) = dir.shell(program, check, &text) else {
            skip_message(program);
            continue;
        };
        assert!(
            out.status.success() && out.stderr.is_empty(),
            "{program}: {out:?}"
        );
    }
}

/// The words that the bash script completes for the command line `words`.
/// The last word is the word under the cursor. The driver runs with
/// `set -u`, as some operators do. Gives `None` if bash is not
/// on the machine.
fn bash_completions(dir: &ShellDir, script: &str, words: &[&str]) -> Option<Vec<String>> {
    let quoted: Vec<String> = words.iter().map(|w| format!("'{w}'")).collect();
    let driver = format!(
        "set -u\n{script}\nCOMP_WORDS=({})\nCOMP_CWORD={}\n_envelope\nprintf '%s\\n' ${{COMPREPLY[@]+\"${{COMPREPLY[@]}}\"}}\ncomplete -p envelope\n",
        quoted.join(" "),
        words.len() - 1
    );
    let out = dir.shell("bash", &["--norc", "--noprofile", "-s"], &driver)?;
    assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
    let text = String::from_utf8(out.stdout).expect("UTF-8");
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let spec = lines.pop().expect("the line of complete -p");
    assert_eq!(spec, "complete -o default -F _envelope envelope");
    Some(lines.into_iter().filter(|line| !line.is_empty()).collect())
}

/// The stubs of the zsh completion system for the zsh drivers: `compadd`
/// prints its words, `_files` prints the word `<files>`, and `compdef`
/// prints its arguments.
const ZSH_STUBS: &str = "\
compadd() { [[ $1 == -- ]] && shift; print -rl -- \"$@\"; }
_files() { print -r -- '<files>'; }
compdef() { print -r -- \"compdef $*\"; }
";

/// The lines of a zsh driver that set the command line `words` and call the
/// function `_envelope`, as the completion system does.
fn zsh_call(words: &[&str]) -> String {
    let quoted: Vec<String> = words.iter().map(|w| format!("'{w}'")).collect();
    format!(
        "words=({})\nCURRENT={}\nPREFIX=${{words[CURRENT]}}\n_envelope\n",
        quoted.join(" "),
        words.len()
    )
}

/// The words that the zsh script completes for the command line `words`,
/// with the stubs of [`ZSH_STUBS`]. The driver loads the script with
/// `source`. Gives `None` if zsh is not on the machine.
fn zsh_completions(dir: &ShellDir, script: &str, words: &[&str]) -> Option<Vec<String>> {
    let driver = format!("{ZSH_STUBS}{script}\n{}", zsh_call(words));
    let out = dir.shell("zsh", &["-f", "-s"], &driver)?;
    assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
    let text = String::from_utf8(out.stdout).expect("UTF-8");
    let mut lines = text.lines().map(str::to_owned);
    assert_eq!(
        lines.next().as_deref(),
        Some("compdef _envelope envelope"),
        "the script registers its function"
    );
    Some(lines.filter(|line| !line.is_empty()).collect())
}

/// The words that the zsh script completes for the command line `words` if
/// the script is the file `_envelope` in `fpath`. The driver loads it with
/// `autoload -Uz` and calls it one time, so the first call completes.
/// Gives `None` if zsh is not on the machine.
fn zsh_fpath_completions(dir: &ShellDir, script: &str, words: &[&str]) -> Option<Vec<String>> {
    let functions = dir.root().join("functions");
    std::fs::create_dir_all(&functions).expect("create the fpath directory");
    std::fs::write(functions.join("_envelope"), script).expect("write the function file");
    let driver = format!(
        "{ZSH_STUBS}fpath=('{}' $fpath)\nautoload -Uz _envelope\n{}",
        functions.to_str().expect("UTF-8"),
        zsh_call(words)
    );
    let out = dir.shell("zsh", &["-f", "-s"], &driver)?;
    assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
    let text = String::from_utf8(out.stdout).expect("UTF-8");
    Some(
        text.lines()
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect(),
    )
}

/// The words that zsh shows: compadd gets each word, and zsh selects the
/// words that start with the current word. `<files>` stays.
fn zsh_selects(words: &[&str], got: Vec<String>) -> Vec<String> {
    if got == ["<files>"] {
        return got;
    }
    let current = words.last().expect("a word");
    got.into_iter().filter(|w| w.starts_with(current)).collect()
}

/// The command lines of the completion tests and the words that each
/// completes. `<files>` marks the file completion of the shell.
fn completion_cases() -> Vec<(Vec<&'static str>, Vec<&'static str>)> {
    let commands = vec![
        "help",
        "keygen",
        "bind",
        "split",
        "restore",
        "verify",
        "recipient",
        "completion",
    ];
    let root = [commands.clone(), vec!["-version", "-help", "-h"]].concat();
    let split_flags = vec![
        "-identity",
        "-recipient",
        "-in",
        "-out",
        "-k",
        "-n",
        "-help",
        "-h",
    ];
    vec![
        (vec!["envelope", ""], root),
        (vec!["envelope", "sp"], vec!["split"]),
        (vec!["envelope", "re"], vec!["restore", "recipient"]),
        (vec!["envelope", "-v"], vec!["-version"]),
        (vec!["envelope", "split", "-"], split_flags.clone()),
        (
            vec!["envelope", "-version", "split", "-i"],
            vec!["-identity", "-in"],
        ),
        (
            vec!["envelope", "bind", "-re"],
            vec!["-recipient", "-replace-identity"],
        ),
        (vec!["envelope", "split", "-out", ""], vec!["<files>"]),
        (vec!["envelope", "split", "--in", ""], vec!["<files>"]),
        (vec!["envelope", "split", "-in", "se"], vec!["<files>"]),
        (
            vec!["envelope", "restore", "-in", "x", "-in", ""],
            vec!["<files>"],
        ),
        (
            vec!["envelope", "bind", "-replace-identity", ""],
            vec!["<files>"],
        ),
        (vec!["envelope", "split", "-k", "-"], split_flags),
        (
            vec!["envelope", "completion", ""],
            vec!["bash", "zsh", "fish", "-help", "-h"],
        ),
        (vec!["envelope", "help", "ke"], vec!["keygen"]),
        (vec!["envelope", "help", "co"], vec!["completion"]),
        (vec!["envelope", "nothing", ""], vec![]),
        (vec!["envelope", "split", "--i"], vec!["--identity", "--in"]),
        (vec!["envelope", "-version", "--v"], vec!["--version"]),
        (vec!["envelope", "split", "--", "-i"], vec![]),
        (vec!["envelope", "split", "-in", "x", "--", ""], vec![]),
        (vec!["envelope", "split", "--", "-out", ""], vec![]),
        (
            vec!["envelope", "completion", "--", ""],
            vec!["bash", "zsh", "fish"],
        ),
        (vec!["envelope", "$(envelope x)", ""], vec![]),
        (vec!["envelope", "split", "`envelope`", "-o"], vec!["-out"]),
        (
            vec!["envelope", "split", "-in", "$(envelope)", "-k"],
            vec!["-k"],
        ),
        (vec!["envelope", "*", "-"], vec![]),
    ]
}

// The bash script completes the command names, the flag names of the
// current command, and file names after a path flag. bash gives file names
// itself if the function gives no word (complete -o default).
#[test]
fn test_bash_script_completes() {
    let dir = ShellDir::new("bash");
    let text = script("bash");
    for (words, want) in completion_cases() {
        let Some(got) = bash_completions(&dir, &text, &words) else {
            skip_message("bash");
            return;
        };
        let want: Vec<&str> = want.into_iter().filter(|w| *w != "<files>").collect();
        assert_eq!(got, want, "{words:?}");
    }
}

// The zsh script completes the command names, the flag names of the current
// command, and file names after a path flag.
#[test]
fn test_zsh_script_completes() {
    let dir = ShellDir::new("zsh");
    let text = script("zsh");
    for (words, want) in completion_cases() {
        let Some(got) = zsh_completions(&dir, &text, &words) else {
            skip_message("zsh");
            return;
        };
        assert_eq!(zsh_selects(&words, got), want, "{words:?}");
    }
}

// The zsh script also works as the file _envelope in fpath. The first call
// of the autoloaded function completes the words, and the file does not
// call compdef.
#[test]
fn test_zsh_script_completes_from_fpath() {
    let dir = ShellDir::new("zsh-fpath");
    let text = script("zsh");
    for (words, want) in completion_cases() {
        let Some(got) = zsh_fpath_completions(&dir, &text, &words) else {
            skip_message("zsh");
            return;
        };
        assert!(
            !got.iter().any(|line| line.starts_with("compdef")),
            "{got:?}"
        );
        assert_eq!(zsh_selects(&words, got), want, "{words:?}");
    }
}

/// The words that the fish script completes for the command line `words`,
/// without their descriptions, in the order of fish.
/// Gives `None` if fish is not on the machine.
fn fish_completions(dir: &ShellDir, script: &str, words: &[&str]) -> Option<Vec<String>> {
    let driver = format!("{script}\ncomplete -C '{}'\n", words.join(" "));
    let out = dir.shell("fish", &["--no-config"], &driver)?;
    assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
    let text = String::from_utf8(out.stdout).expect("UTF-8");
    Some(
        text.lines()
            .map(|line| line.split('\t').next().unwrap_or(line).to_owned())
            .collect(),
    )
}

// The fish script completes the command names, the flag names of the current
// command, and file names after a path flag. fish sorts the words, shows a
// flag only for a word that starts with a dash, and gives no word for the
// value of a flag that is not a path. Each flag has a form with one dash and
// a form with two dashes, as in the parser.
#[test]
fn test_fish_script_completes() {
    let dir = ShellDir::new("fish");
    let text = script("fish");
    for (words, want) in completion_cases() {
        // fish gives no word for the value of -k.
        if words[..words.len() - 1].contains(&"-k") {
            continue;
        }
        let Some(mut got) = fish_completions(&dir, &text, &words) else {
            skip_message("fish");
            return;
        };
        let current = *words.last().expect("a word");
        let mut want: Vec<String> = match want.as_slice() {
            ["<files>"] => vec!["secret.bin".to_owned()],
            _ => want
                .into_iter()
                .filter(|w| current.starts_with('-') || !w.starts_with('-'))
                .flat_map(|w| {
                    if w.starts_with('-') {
                        vec![w.to_owned(), format!("-{w}")]
                    } else {
                        vec![w.to_owned()]
                    }
                })
                .filter(|w| w.starts_with(current))
                .collect(),
        };
        got.sort();
        want.sort_unstable();
        assert_eq!(got, want, "{words:?}");
    }
}
