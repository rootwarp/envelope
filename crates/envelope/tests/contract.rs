//! Source gates for the exit code contract and the parser state.
//!
//! - Exit code 2 is made in one function only: `exit_code` in `error.rs`.
//! - The library has no global mutable state.
//! - Only `main.rs` names a crate of signal handlers.
//! - No production code gives a child its own process group or session.
//!
//! The gates read the production code of `crates/envelope/src`: each file
//! without its unit test module, its comments and its string literals. Each
//! file must end in one `#[cfg(test)] mod tests { ... }`, as rustfmt formats
//! it. Thus, a test module cannot hide production code.

use std::fs;
use std::path::{Path, PathBuf};

/// The constant of exit code 2 and the one function that can use it.
const EXIT_USAGE: &str = "EXIT_USAGE";
const EXIT_USAGE_DEFINITION: &str = "const EXIT_USAGE: i32 = 2;";
const EXIT_CODE_FN: &str = "pub(crate) fn exit_code(";

/// The error for exit code 2 holds a `UsageFailed`. Only `usage_fail` can make
/// one, and only `main` can end the process, with the code of `run`.
const USAGE_FAIL_FN: &str = "pub(crate) fn usage_fail(";
const USAGE_FAILED_TYPE: &str = "pub struct UsageFailed {";
const PROCESS_EXIT: &str = "process::exit(";
const PROCESS_EXIT_ARGUMENT: &str = "envelope::run(";

/// The other constants that can have the value 2, and the one file that can
/// use each of them. Thus, none of them can become an exit code.
const OTHER_TWOS: &[(&str, &str)] = &[
    ("MAX_DISTANCE", "suggest.rs"),
    ("BASE_BINARY", "strconv.rs"),
];

/// One file of production code. `lines` keeps the line numbers of the file.
struct Source {
    name: String,
    lines: Vec<String>,
}

fn src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn rust_files(dir: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read the source directory") {
        let path = entry.expect("read a directory entry").path();
        if path.is_dir() {
            rust_files(&path, files);
        } else if path.extension().is_some_and(|e| e == "rs") {
            files.push(path);
        }
    }
}

/// Replaces each comment, string literal and character literal with spaces,
/// and keeps each newline. Thus, the line numbers stay the same.
fn strip_literals(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let blank = |c: char| if c == '\n' { '\n' } else { ' ' };
    let is_ident = |c: char| c.is_alphanumeric() || c == '_';
    while i < chars.len() {
        let c = chars[i];
        let prev_ident = i > 0 && is_ident(chars[i - 1]);
        if c == '/' && chars.get(i + 1) == Some(&'/') {
            while i < chars.len() && chars[i] != '\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        if c == '/' && chars.get(i + 1) == Some(&'*') {
            while i < chars.len() && !(chars[i] == '*' && chars.get(i + 1) == Some(&'/')) {
                out.push(blank(chars[i]));
                i += 1;
            }
            out.push_str("  ");
            i += 2;
            continue;
        }
        // A raw string: r"..", r#".."#, br"..".
        if (c == 'r' || (c == 'b' && chars.get(i + 1) == Some(&'r'))) && !prev_ident {
            let start = if c == 'b' { i + 2 } else { i + 1 };
            let hashes = chars[start..].iter().take_while(|&&h| h == '#').count();
            if chars.get(start + hashes) == Some(&'"') {
                let close: String = std::iter::once('"')
                    .chain(std::iter::repeat_n('#', hashes))
                    .collect();
                let body_start = start + hashes + 1;
                let rest: String = chars[body_start..].iter().collect();
                let end = rest.find(&close).map_or(chars.len(), |at| {
                    body_start + rest[..at].chars().count() + close.chars().count()
                });
                for &ch in &chars[i..end] {
                    out.push(blank(ch));
                }
                i = end;
                continue;
            }
        }
        if c == '"' {
            out.push(' ');
            i += 1;
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' {
                    out.push(' ');
                    i += 1;
                }
                if i < chars.len() {
                    out.push(blank(chars[i]));
                    i += 1;
                }
            }
            out.push(' ');
            i += 1;
            continue;
        }
        if c == '\'' {
            // A character literal: 'x' or an escape. Else a lifetime.
            let end = if chars.get(i + 1) == Some(&'\\') {
                chars[i + 2..]
                    .iter()
                    .position(|&ch| ch == '\'')
                    .map(|at| i + 2 + at + 1)
            } else if chars.get(i + 2) == Some(&'\'') {
                Some(i + 3)
            } else {
                None
            };
            if let Some(end) = end {
                for _ in i..end {
                    out.push(' ');
                }
                i = end;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Gives the production lines of a file: the lines before the test module,
/// with no comment and no literal.
fn production(name: &str, text: &str) -> Vec<String> {
    let stripped = strip_literals(text);
    let raw: Vec<&str> = text.lines().collect();
    let mut lines: Vec<String> = stripped.lines().map(str::to_owned).collect();
    let mut end = lines.len();
    for (i, line) in raw.iter().enumerate() {
        if *line != "#[cfg(test)]" {
            continue;
        }
        let next = raw.get(i + 1).copied().unwrap_or("");
        if next.starts_with("mod ") && next.ends_with(';') {
            // A module that only the tests build, for example `mod lockfile;`.
            continue;
        }
        assert_eq!(
            next,
            "mod tests {",
            "{name}:{}: #[cfg(test)] must start the test module",
            i + 1
        );
        let tail = &raw[i + 2..];
        let last = tail
            .iter()
            .rposition(|l| !l.is_empty())
            .expect("the test module ends");
        assert_eq!(tail[last], "}", "{name}: the test module is the last item");
        for (j, l) in tail[..last].iter().enumerate() {
            assert!(
                l.is_empty() || l.starts_with(' '),
                "{name}:{}: an item after the test module",
                i + 3 + j
            );
        }
        end = i;
        break;
    }
    lines.truncate(end);
    lines
}

fn sources() -> Vec<Source> {
    let mut files = Vec::new();
    rust_files(&src_dir(), &mut files);
    files.sort();
    assert!(files.len() > 1, "the gate finds the source files");
    files
        .iter()
        .map(|path| {
            let name = path
                .strip_prefix(src_dir())
                .expect("a file under src")
                .display()
                .to_string();
            let text = fs::read_to_string(path).expect("read a source file");
            Source {
                lines: production(&name, &text),
                name,
            }
        })
        .collect()
}

/// The identifier and number tokens of a line.
fn tokens(line: &str) -> Vec<&str> {
    line.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|t| !t.is_empty())
        .collect()
}

/// The value of an integer literal token, for example `2`, `2_i32`, `0x2` or
/// `0b10`. `None` if the token is not an integer literal.
fn integer_value(token: &str) -> Option<u128> {
    if !token.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let mut digits = token.replace('_', "");
    for suffix in [
        "i128", "u128", "isize", "usize", "i64", "u64", "i32", "u32", "i16", "u16", "i8", "u8",
    ] {
        if let Some(stripped) = digits.strip_suffix(suffix) {
            digits = stripped.to_owned();
            break;
        }
    }
    let (radix, body) = match digits.get(..2) {
        Some("0x") => (16, &digits[2..]),
        Some("0o") => (8, &digits[2..]),
        Some("0b") => (2, &digits[2..]),
        _ => (10, digits.as_str()),
    };
    u128::from_str_radix(body, radix).ok()
}

/// The line range of the body of `exit_code` in `error.rs`.
fn exit_code_body(error_rs: &Source) -> std::ops::Range<usize> {
    fn_body(error_rs, EXIT_CODE_FN)
}

/// The line range of the function of `error.rs` whose first line starts
/// with `signature`, through its closing brace at column 0.
fn fn_body(error_rs: &Source, signature: &str) -> std::ops::Range<usize> {
    let start = error_rs
        .lines
        .iter()
        .position(|l| l.starts_with(signature))
        .unwrap_or_else(|| panic!("error.rs defines {signature}"));
    let end = error_rs.lines[start..]
        .iter()
        .position(|l| l == "}")
        .map(|at| start + at)
        .expect("exit_code ends");
    start..end + 1
}

/// Gives each violation of the exit code rule in `sources`.
fn exit_code_violations(sources: &[Source]) -> Vec<String> {
    let mut violations = Vec::new();
    let error_rs = sources
        .iter()
        .find(|s| s.name == "error.rs")
        .expect("src/error.rs exists");
    let body = exit_code_body(error_rs);
    let usage_fail_body = fn_body(error_rs, USAGE_FAIL_FN);
    let mut definitions = 0;
    for source in sources {
        for (i, line) in source.lines.iter().enumerate() {
            let at = format!("{}:{}", source.name, i + 1);
            let trimmed = line.trim();
            let is_definition = |name: &str| trimmed.starts_with(&format!("const {name}:"));
            if line.contains("UsageFailed {")
                && trimmed != USAGE_FAILED_TYPE
                && !(source.name == "error.rs" && usage_fail_body.contains(&i))
            {
                violations.push(format!(
                    "{at}: UsageFailed made outside usage_fail: {trimmed}"
                ));
            }
            if tokens(line).contains(&"ExitCode") {
                violations.push(format!("{at}: ExitCode outside exit_code: {trimmed}"));
            }
            let mut rest = line.as_str();
            while let Some(at_exit) = rest.find(PROCESS_EXIT) {
                rest = &rest[at_exit + PROCESS_EXIT.len()..];
                if source.name != "main.rs" || !rest.trim_start().starts_with(PROCESS_EXIT_ARGUMENT)
                {
                    violations.push(format!(
                        "{at}: process::exit without the code of run: {trimmed}"
                    ));
                }
            }
            for token in tokens(line) {
                if token == EXIT_USAGE {
                    if source.name == "error.rs" && trimmed == EXIT_USAGE_DEFINITION {
                        definitions += 1;
                    } else if !(source.name == "error.rs" && body.contains(&i)) {
                        violations.push(format!("{at}: {EXIT_USAGE} outside exit_code: {trimmed}"));
                    }
                }
                for (name, file) in OTHER_TWOS {
                    if token == *name && source.name != *file {
                        violations.push(format!("{at}: {name} outside {file}: {trimmed}"));
                    }
                }
                if integer_value(token) == Some(2) {
                    let allowed = (source.name == "error.rs" && trimmed == EXIT_USAGE_DEFINITION)
                        || OTHER_TWOS
                            .iter()
                            .any(|(name, file)| source.name == *file && is_definition(name));
                    if !allowed {
                        violations.push(format!("{at}: the literal 2: {trimmed}"));
                    }
                }
            }
        }
    }
    if definitions != 1 {
        violations.push(format!(
            "error.rs defines {EXIT_USAGE} {definitions} times, want 1"
        ));
    }
    violations
}

/// Gives each global mutable state in `sources`: a `static` item or a
/// thread-local value.
fn global_state_violations(sources: &[Source]) -> Vec<String> {
    let mut violations = Vec::new();
    for source in sources {
        for (i, line) in source.lines.iter().enumerate() {
            let trimmed = line.trim_start();
            let item = trimmed
                .strip_prefix("pub(crate) ")
                .or_else(|| trimmed.strip_prefix("pub "))
                .unwrap_or(trimmed);
            if item.starts_with("static ") || tokens(line).contains(&"thread_local") {
                violations.push(format!("{}:{}: {}", source.name, i + 1, line.trim()));
            }
        }
    }
    violations
}

/// The crates that register a signal handler.
const SIGNAL_CRATES: &[&str] = &["signal_hook", "signal_hook_registry"];

/// Gives each production line outside `main.rs` that names a crate of
/// [`SIGNAL_CRATES`]. Only `main` registers the signal handlers of the
/// binary. A handler that the library registered stays for the full process
/// and changes the signals of each caller, for example a test.
fn signal_handler_violations(sources: &[Source]) -> Vec<String> {
    let mut violations = Vec::new();
    for source in sources {
        if source.name == "main.rs" {
            continue;
        }
        for (i, line) in source.lines.iter().enumerate() {
            if tokens(line).iter().any(|t| SIGNAL_CRATES.contains(t)) {
                violations.push(format!("{}:{}: {}", source.name, i + 1, line.trim()));
            }
        }
    }
    violations
}

/// The calls that give a child its own process group or session.
const DETACH_CALLS: &[&str] = &["process_group", "setsid", "setpgid", "setpgrp", "pre_exec"];

/// Gives each production line that names a call of [`DETACH_CALLS`]. A
/// plugin stays in the process group of Envelope, so a Ctrl-C of the
/// terminal reaches it (I-17). Go `TestNoDetachedPluginProcessGroup`.
fn detach_violations(sources: &[Source]) -> Vec<String> {
    let mut violations = Vec::new();
    for source in sources {
        for (i, line) in source.lines.iter().enumerate() {
            if tokens(line).iter().any(|t| DETACH_CALLS.contains(t)) {
                violations.push(format!("{}:{}: {}", source.name, i + 1, line.trim()));
            }
        }
    }
    violations
}

fn source(name: &str, text: &str) -> Source {
    Source {
        name: name.to_owned(),
        lines: production(name, text),
    }
}

const ERROR_RS: &str = "const EXIT_USAGE: i32 = 2;\n\npub struct UsageFailed {\n    reason: Option<R>,\n}\n\npub(crate) fn usage_fail(reason: Option<R>) -> Error {\n    Error::Usage(UsageFailed { reason })\n}\n\npub(crate) fn exit_code(r: R) -> i32 {\n    match r {\n        Usage => EXIT_USAGE,\n    }\n}\n";

const MAIN_RS: &str =
    "fn main() {\n    std::process::exit(envelope::run(\n        &args,\n    ));\n}\n";

#[test]
fn test_exit_code_two_is_made_in_exit_code_only() {
    let violations = exit_code_violations(&sources());
    assert!(violations.is_empty(), "{violations:#?}");
}

#[test]
fn test_library_has_no_global_mutable_state() {
    let violations = global_state_violations(&sources());
    assert!(violations.is_empty(), "{violations:#?}");
}

#[test]
fn test_exit_code_gate_passes_the_planned_shape() {
    let violations =
        exit_code_violations(&[source("error.rs", ERROR_RS), source("main.rs", MAIN_RS)]);
    assert!(violations.is_empty(), "{violations:#?}");
}

#[test]
fn test_exit_code_gate_finds_each_planted_path() {
    let planted = [
        ("app.rs", "fn f() -> i32 {\n    EXIT_USAGE\n}\n"),
        ("lib.rs", "fn f() -> i32 {\n    return 2;\n}\n"),
        (
            "main.rs",
            "fn main() {\n    std::process::exit(2_i32);\n}\n",
        ),
        ("lib.rs", "fn f() -> i32 {\n    0x2\n}\n"),
        ("lib.rs", "fn f() -> usize {\n    MAX_DISTANCE\n}\n"),
        ("error.rs", "fn other() -> i32 {\n    EXIT_USAGE\n}\n"),
        (
            "main.rs",
            "fn main() {\n    std::process::exit(1 + 1);\n}\n",
        ),
        (
            "lib.rs",
            "fn f() {\n    std::process::exit(envelope::run(&a));\n}\n",
        ),
        (
            "main.rs",
            "fn main() -> ExitCode {\n    ExitCode::from(3)\n}\n",
        ),
        (
            "error.rs",
            "fn other() -> Error {\n    Error::Usage(UsageFailed { reason: None })\n}\n",
        ),
        (
            "app.rs",
            "fn f() -> Error {\n    Error::Usage(UsageFailed { reason: None })\n}\n",
        ),
    ];
    for (name, text) in planted {
        let mut sources = vec![source("error.rs", ERROR_RS)];
        if name == "error.rs" {
            sources[0] = source("error.rs", &format!("{ERROR_RS}\n{text}"));
        } else {
            sources.push(source(name, text));
        }
        assert!(!exit_code_violations(&sources).is_empty(), "{name}: {text}");
    }
}

#[test]
fn test_exit_code_gate_ignores_comments_strings_and_tests() {
    let text = "// exit code 2\nconst A: &str = \"-k 2\";\nconst B: char = '2';\nconst C: &str = r#\"2\"#;\nconst D: u32 = 25519;\n\n#[cfg(test)]\nmod tests {\n    const X: i32 = 2;\n}\n";
    assert!(
        exit_code_violations(&[source("error.rs", ERROR_RS), source("lib.rs", text)]).is_empty()
    );
}

#[test]
#[should_panic(expected = "an item after the test module")]
fn test_production_refuses_code_after_the_test_module() {
    production(
        "lib.rs",
        "#[cfg(test)]\nmod tests {\n}\nfn hidden() {}\n}\n",
    );
}

#[test]
fn test_global_state_gate_finds_each_planted_state() {
    for text in [
        "static CALLS: AtomicUsize = AtomicUsize::new(0);\n",
        "pub(crate) static mut SEEN: bool = false;\n",
        "pub static TABLE: Mutex<Vec<u8>> = Mutex::new(Vec::new());\n",
        "thread_local! {\n    static X: Cell<u8> = Cell::new(0);\n}\n",
        "fn f() {\n    static INNER: u8 = 0;\n}\n",
    ] {
        assert!(
            !global_state_violations(&[source("parser.rs", text)]).is_empty(),
            "{text}"
        );
    }
    assert!(
        global_state_violations(&[source(
            "parser.rs",
            "fn f(s: &'static str) {}\nconst A: &str = \"static \";\n"
        )])
        .is_empty()
    );
}

// Only main registers the signal handlers. The terminal of a run gets the
// wakeup and the arming from main, so each session of a library caller
// adds no handler and no thread.
#[test]
fn test_only_main_registers_signal_handlers() {
    let violations = signal_handler_violations(&sources());
    assert!(violations.is_empty(), "{violations:#?}");
}

#[test]
fn test_signal_handler_gate_finds_each_planted_registration() {
    for text in [
        "use signal_hook::low_level::pipe;\n",
        "fn f() {\n    let _ = signal_hook::flag::register(SIGINT, flag);\n}\n",
        "use signal_hook as hook;\n",
        "use {signal_hook::consts::SIGINT};\n",
        "fn f() {\n    signal_hook_registry::unregister(id);\n}\n",
    ] {
        assert!(
            !signal_handler_violations(&[source("terminal.rs", text)]).is_empty(),
            "{text}"
        );
    }
    let allowed = [
        source("main.rs", "use signal_hook::flag;\n"),
        source(
            "terminal.rs",
            "// signal_hook\nconst A: &str = \"signal_hook\";\n\n#[cfg(test)]\nmod tests {\n    use signal_hook::low_level::raise;\n}\n",
        ),
    ];
    assert!(signal_handler_violations(&allowed).is_empty());
}

// Go TestNoDetachedPluginProcessGroup: no production code gives a child its
// own process group or session. A test can call setsid for its helper.
#[test]
fn test_no_plugin_gets_its_own_process_group() {
    let violations = detach_violations(&sources());
    assert!(violations.is_empty(), "{violations:#?}");
}

#[test]
fn test_detach_gate_finds_each_planted_call() {
    for text in [
        "fn f(c: &mut C) {\n    c.process_group(0);\n}\n",
        "fn f() {\n    let _ = rustix::process::setsid();\n}\n",
        "use rustix::process::setpgid;\n",
        "fn f(c: &mut C) {\n    unsafe { c.pre_exec(|| Ok(())) };\n}\n",
        "fn f() {\n    nix::unistd::setpgrp();\n}\n",
    ] {
        assert!(
            !detach_violations(&[source("plugin_process.rs", text)]).is_empty(),
            "{text}"
        );
    }
    let allowed = source(
        "plugin_process.rs",
        "// process_group\nconst A: &str = \"setsid\";\n\n#[cfg(test)]\nmod tests {\n    fn f() {\n        let _ = rustix::process::setsid();\n    }\n}\n",
    );
    assert!(detach_violations(&[allowed]).is_empty());
}
