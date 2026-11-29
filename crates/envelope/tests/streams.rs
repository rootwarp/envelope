//! The streams of the built binary for each command. The Go sources are
//! `cmd/envelope/streams_test.go` and `cmd/envelope/stdout_test.go`.
//!
//! stdout carries only the output that the operator asked for: nothing for
//! `keygen`, `split`, `restore` and `bind`, and only the report for `verify`
//! and `recipient`. A stdout that cannot take the report gives exit code 1,
//! and no line of the report goes to stderr.

#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod common;

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
use std::process::{Output, Stdio};

use common::ScratchDir;

/// The exit codes of the binary.
const EXIT_OK: i32 = 0;
const EXIT_FAILURE: i32 = 1;

/// The stderr of a report that cannot go to a read-only fd 1.
const BAD_STDOUT: &str = "write /dev/stdout: bad file descriptor\n";

/// The text of Go `io.ErrClosedPipe`.
const CLOSED_PIPE: &str = "io: read/write on closed pipe";

/// The last line of the error of a damaged set.
const DAMAGED: &str = "shard set is damaged: at least one shard failed its digest";

/// The HRP of a native identity string. No stream may hold it.
const IDENTITY_HRP: &str = "AGE-SECRET-KEY-";

/// The length of the input of the split.
const INPUT_LEN: usize = 5000;

/// A scratch directory with identities, a bundle and a shard set, all made
/// by the binary.
struct Workspace {
    dir: ScratchDir,
}

impl Workspace {
    /// Makes `id.txt` and `other.txt`, the bundle `bundle.txt` of both
    /// recipients, and the shard set `shards` of an input of
    /// [`INPUT_LEN`] bytes.
    fn new() -> Workspace {
        let ws = Workspace {
            dir: ScratchDir::new("envelope-streams"),
        };
        ws.succeed(&["keygen", "-out", &ws.path("id.txt")]);
        ws.succeed(&["keygen", "-out", &ws.path("other.txt")]);
        let (id, other) = (ws.recipient_of("id.txt"), ws.recipient_of("other.txt"));
        ws.succeed(&[
            "bind",
            "-identity",
            &ws.path("id.txt"),
            "-recipient",
            &id,
            "-recipient",
            &other,
            "-out",
            &ws.path("bundle.txt"),
        ]);
        let input: Vec<u8> = (0..INPUT_LEN).map(|i| (i * 7 % 251) as u8).collect();
        fs::write(ws.dir.root().join("secret.bin"), input).expect("write the input");
        ws.succeed(&ws.split_args("shards"));
        ws
    }

    /// The absolute path of `name` in the directory, as text.
    fn path(&self, name: &str) -> String {
        self.dir
            .root()
            .join(name)
            .to_str()
            .expect("a UTF-8 path")
            .to_owned()
    }

    fn split_args(&self, out: &str) -> Vec<String> {
        [
            "split",
            "-identity",
            &self.path("id.txt"),
            "-in",
            &self.path("secret.bin"),
            "-out",
            &self.path(out),
        ]
        .map(str::to_owned)
        .to_vec()
    }

    fn verify_args(&self, shards: &str) -> Vec<String> {
        [
            "verify",
            "-identity",
            &self.path("id.txt"),
            "-in",
            &self.path(shards),
        ]
        .map(str::to_owned)
        .to_vec()
    }

    /// Runs the binary with `args` and a stdout pipe, and asserts that no
    /// stream holds identity text.
    fn run<S: AsRef<str>>(&self, args: &[S]) -> Output {
        self.run_with_stdout(args, Stdio::piped())
    }

    #[expect(
        clippy::disallowed_types,
        reason = "a process test runs the built binary"
    )]
    fn run_with_stdout<S: AsRef<str>>(&self, args: &[S], stdout: Stdio) -> Output {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_envelope"))
            .args(args.iter().map(AsRef::as_ref))
            .current_dir(self.dir.root())
            .stdin(Stdio::null())
            .stdout(stdout)
            .output()
            .expect("run the envelope binary");
        for stream in [&out.stdout, &out.stderr] {
            let upper = String::from_utf8_lossy(stream).to_ascii_uppercase();
            assert!(
                !upper.contains(IDENTITY_HRP),
                "a stream holds identity text"
            );
        }
        out
    }

    /// Runs `args` with fd 1 open read-only, so that each write to stdout
    /// fails with EBADF.
    fn run_read_only_stdout<S: AsRef<str>>(&self, args: &[S]) -> Output {
        let read_only = File::open("/dev/null").expect("open /dev/null");
        self.run_with_stdout(args, Stdio::from(read_only))
    }

    /// Runs `args` and asserts exit code 0 and an empty stdout.
    fn succeed<S: AsRef<str>>(&self, args: &[S]) -> Output {
        let out = self.run(args);
        let name = args[0].as_ref();
        assert_eq!(out.status.code(), Some(EXIT_OK), "{name}: {out:?}");
        assert_stdout_empty(name, &out);
        out
    }

    /// The recipient line of the identity file `name`, without the newline.
    fn recipient_of(&self, name: &str) -> String {
        let out = self.run(&["recipient", "-identity", &self.path(name)]);
        assert_eq!(out.status.code(), Some(EXIT_OK), "{out:?}");
        String::from_utf8(out.stdout)
            .expect("UTF-8")
            .trim_end()
            .to_owned()
    }

    /// Copies the shard set `shards` to `name`, removes `shard-01` and
    /// corrupts `shard-02`. Thus the set is damaged.
    fn damaged_copy(&self, name: &str) {
        let (from, to) = (self.dir.root().join("shards"), self.dir.root().join(name));
        fs::create_dir(&to).expect("make the copy");
        for entry in fs::read_dir(&from).expect("read the set") {
            let entry = entry.expect("an entry");
            fs::copy(entry.path(), to.join(entry.file_name())).expect("copy");
        }
        fs::remove_file(to.join("shard-01")).expect("remove shard-01");
        let shard = to.join("shard-02");
        let mut bytes = fs::read(&shard).expect("read shard-02");
        bytes[0] ^= 0x01;
        fs::write(&shard, bytes).expect("write shard-02");
    }

    fn root(&self) -> &Path {
        self.dir.root()
    }
}

fn assert_stdout_empty(name: &str, out: &Output) {
    assert!(
        out.stdout.is_empty(),
        "{name}: stdout {:?}",
        String::from_utf8_lossy(&out.stdout)
    );
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).expect("UTF-8")
}

/// The report of Go `writeVerifyReport` for the set of the workspace.
/// `states` gives the state of each shard.
fn report(states: &[&str], result: &str) -> String {
    let usable = states.iter().filter(|state| **state == "ok").count();
    let mut text = format!("manifest ok: k=3 n={}\n", states.len());
    for (index, state) in states.iter().enumerate() {
        text.push_str(&format!("shard-{index:02} {state}\n"));
    }
    text.push_str(&format!(
        "usable {usable} of {}, need 3\npayload ok: {INPUT_LEN} bytes\nresult: {result}\n",
        states.len()
    ));
    text
}

/// Asserts that `stderr` holds no line of `report`.
fn assert_no_report_line(name: &str, stderr: &str, report: &str) {
    for line in report.lines() {
        assert!(
            !stderr.lines().any(|got| got == line),
            "{name}: the report line {line:?} is on stderr: {stderr:?}"
        );
    }
}

// keygen, split, restore and bind print nothing on stdout: not on a
// success, and not on a failure.
#[test]
fn test_stdout_is_empty_for_keygen_split_restore_and_bind() {
    let ws = Workspace::new();
    let restore = |out: &str| -> Vec<String> {
        [
            "restore",
            "-identity",
            &ws.path("id.txt"),
            "-in",
            &ws.path("shards"),
            "-out",
            &ws.path(out),
        ]
        .map(str::to_owned)
        .to_vec()
    };
    let id = ws.recipient_of("id.txt");

    let runs: Vec<(&str, Vec<String>, i32)> = vec![
        (
            "keygen",
            vec!["keygen".into(), "-out".into(), ws.path("new.txt")],
            EXIT_OK,
        ),
        (
            "keygen of an existing -out",
            vec!["keygen".into(), "-out".into(), ws.path("id.txt")],
            EXIT_FAILURE,
        ),
        ("split", ws.split_args("more"), EXIT_OK),
        (
            "split to a set that is not empty",
            ws.split_args("more"),
            EXIT_FAILURE,
        ),
        ("restore", restore("restored.bin"), EXIT_OK),
        (
            "restore to an existing -out",
            restore("restored.bin"),
            EXIT_OK,
        ),
        (
            "bind",
            vec![
                "bind".into(),
                "-identity".into(),
                ws.path("id.txt"),
                "-recipient".into(),
                id.clone(),
                "-out".into(),
                ws.path("one.txt"),
            ],
            EXIT_OK,
        ),
        (
            "bind -replace-identity",
            vec![
                "bind".into(),
                "-bundle".into(),
                ws.path("one.txt"),
                "-replace-identity".into(),
                ws.path("id.txt"),
            ],
            EXIT_OK,
        ),
        (
            "bind -add-recipient",
            vec![
                "bind".into(),
                "-bundle".into(),
                ws.path("one.txt"),
                "-add-recipient".into(),
                ws.recipient_of("other.txt"),
            ],
            EXIT_OK,
        ),
        (
            "bind to an existing -out",
            vec![
                "bind".into(),
                "-identity".into(),
                ws.path("id.txt"),
                "-recipient".into(),
                id,
                "-out".into(),
                ws.path("one.txt"),
            ],
            EXIT_FAILURE,
        ),
    ];
    for (name, args, code) in runs {
        let out = ws.run(&args);
        assert_eq!(out.status.code(), Some(code), "{name}: {out:?}");
        assert_stdout_empty(name, &out);
    }
    let restored = fs::read(ws.root().join("restored.bin")).expect("read the file");
    assert_eq!(restored.len(), INPUT_LEN, "the restored length");
}

// The stdout of verify is the report and nothing more, for a healthy set
// and for a damaged set. The error of a damaged set is on stderr only.
#[test]
fn test_stdout_of_verify_holds_only_the_report() {
    let ws = Workspace::new();
    let healthy = report(&["ok"; 5], "healthy");
    let out = ws.run(&ws.verify_args("shards"));
    assert_eq!(out.status.code(), Some(EXIT_OK), "{out:?}");
    assert_eq!(text(&out.stdout), healthy, "verify stdout");
    assert_eq!(text(&out.stderr), "", "verify stderr");

    ws.damaged_copy("damaged");
    let damaged = report(&["ok", "missing", "corrupt", "ok", "ok"], "damaged");
    let out = ws.run(&ws.verify_args("damaged"));
    assert_eq!(out.status.code(), Some(EXIT_FAILURE), "{out:?}");
    assert_eq!(text(&out.stdout), damaged, "damaged verify stdout");
    assert_eq!(
        text(&out.stderr),
        format!("failed digest at index 2\n{DAMAGED}\n"),
        "damaged verify stderr"
    );
}

// The stdout of recipient is the recipient line of a file identity, or the
// recorded recipients of a bundle, and nothing more.
#[test]
fn test_stdout_of_recipient_holds_only_the_report() {
    let ws = Workspace::new();
    let (id, other) = (ws.recipient_of("id.txt"), ws.recipient_of("other.txt"));
    for (name, want) in [
        ("id.txt", format!("{id}\n")),
        ("bundle.txt", format!("{id}\n{other}\n")),
    ] {
        let out = ws.run(&["recipient", "-identity", &ws.path(name)]);
        assert_eq!(out.status.code(), Some(EXIT_OK), "{name}: {out:?}");
        assert_eq!(text(&out.stdout), want, "{name}: stdout");
        assert_eq!(text(&out.stderr), "", "{name}: stderr");
    }
}

// TestStdoutFailureExitsFailure and TestVerifyReportsOperationAndOutputFailure
// through the process: a stdout that cannot take a write gives exit code 1
// and the write error. No line of the report goes to stderr. The diagnosis
// of a damaged set comes before the write error.
#[test]
fn test_closed_stdout_of_verify_and_recipient_exits_1_with_no_report() {
    let ws = Workspace::new();
    ws.damaged_copy("damaged");
    let (id, other) = (ws.recipient_of("id.txt"), ws.recipient_of("other.txt"));
    let cases: [(&str, Vec<String>, String, String); 4] = [
        (
            "verify",
            ws.verify_args("shards"),
            BAD_STDOUT.to_owned(),
            report(&["ok"; 5], "healthy"),
        ),
        (
            "verify of a damaged set",
            ws.verify_args("damaged"),
            format!("failed digest at index 2\n{DAMAGED}\n{BAD_STDOUT}"),
            report(&["ok", "missing", "corrupt", "ok", "ok"], "damaged"),
        ),
        (
            "recipient",
            ["recipient", "-identity", &ws.path("id.txt")]
                .map(str::to_owned)
                .to_vec(),
            BAD_STDOUT.to_owned(),
            format!("{id}\n"),
        ),
        (
            "recipient of a bundle",
            ["recipient", "-identity", &ws.path("bundle.txt")]
                .map(str::to_owned)
                .to_vec(),
            BAD_STDOUT.to_owned(),
            format!("{id}\n{other}\n"),
        ),
    ];
    for (name, args, want, report) in cases {
        let out = ws.run_read_only_stdout(&args);
        assert_eq!(out.status.code(), Some(EXIT_FAILURE), "{name}: {out:?}");
        let stderr = text(&out.stderr);
        assert_eq!(stderr, want, "{name}: stderr");
        assert_no_report_line(name, stderr, &report);
    }
}

/// A stdout that takes the first line of the report and refuses each later
/// write with the text of Go `io.ErrClosedPipe`.
#[derive(Default)]
struct FailsAfterFirstLine {
    taken: Vec<u8>,
}

impl Write for FailsAfterFirstLine {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.taken.contains(&b'\n') {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, CLOSED_PIPE));
        }
        let end = buf
            .iter()
            .position(|&b| b == b'\n')
            .map_or(buf.len(), |at| at + 1);
        self.taken.extend_from_slice(&buf[..end]);
        Ok(end)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Runs `args` in the process with a stdout that fails after its first
/// line. Gives the exit code, the bytes that stdout took and stderr.
fn run_failing_after_first_line(args: &[String]) -> (i32, String, String) {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let (mut stdout, mut stderr) = (FailsAfterFirstLine::default(), Vec::new());
    let code = envelope::run(
        &args,
        &mut stdout,
        &mut stderr,
        envelope::Signals::default(),
    );
    let taken = String::from_utf8(stdout.taken).expect("UTF-8");
    (code, taken, String::from_utf8(stderr).expect("UTF-8"))
}

// A stdout that fails in the middle of the report gives exit code 1 and the
// write error. The rest of the report goes to no stream: stdout keeps the
// first line, and stderr holds only the error.
#[test]
fn test_report_that_fails_after_its_first_line_goes_to_no_other_stream() {
    let ws = Workspace::new();
    let (id, other) = (ws.recipient_of("id.txt"), ws.recipient_of("other.txt"));
    let healthy = report(&["ok"; 5], "healthy");
    let bundle = ["recipient", "-identity", &ws.path("bundle.txt")]
        .map(str::to_owned)
        .to_vec();
    let cases = [
        ("verify", ws.verify_args("shards"), healthy),
        ("recipient of a bundle", bundle, format!("{id}\n{other}\n")),
    ];
    for (name, args, report) in cases {
        let (code, taken, stderr) = run_failing_after_first_line(&args);
        assert_eq!(code, EXIT_FAILURE, "{name}: stderr {stderr:?}");
        let first = report.lines().next().expect("a first line");
        assert_eq!(taken, format!("{first}\n"), "{name}: stdout");
        assert_eq!(stderr, format!("{CLOSED_PIPE}\n"), "{name}: stderr");
        assert_no_report_line(name, &stderr, &report);
    }
}
