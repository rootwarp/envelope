//! Tests of the identity-line gate of `legacy/scripts/check-discipline.sh`.
//!
//! The script changes to `legacy/`, the root of the Go module, for its Go
//! gates. The identity-line gate reads each tracked file of the repository,
//! also the files outside `legacy/`. Each test makes a scratch repository
//! with a copy of the script under `legacy/scripts/`, an empty Go module in
//! `legacy/` and one tracked file. The planted key line is assembled at run
//! time, so this file does not break the rule that the script checks.

#[allow(dead_code, reason = "this file does not use each helper of the module")]
mod common;

use std::fs;
use std::path::Path;
use std::process::Output;

use common::ScratchDir;

/// The prefix of a native identity line, assembled at run time.
fn key_line() -> String {
    format!("{}{}\n", "AGE-SECRET-KEY-", 1)
}

/// A scratch repository with the Go module in `legacy/`.
struct Scratch {
    dir: ScratchDir,
}

impl Scratch {
    fn new() -> Scratch {
        let scratch = Scratch {
            dir: ScratchDir::new("envelope-legacy-discipline"),
        };
        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../legacy/scripts/check-discipline.sh");
        scratch.dir.write(
            "legacy/scripts/check-discipline.sh",
            &fs::read_to_string(script).expect("read the script"),
        );
        scratch.dir.write(
            "legacy/go.mod",
            "module example.com/discipline\n\ngo 1.26\n",
        );
        scratch.dir.write("README.md", "A scratch repository.\n");
        scratch.git(&["init", "-q"]);
        scratch
    }

    /// The environment of each child: no git variable of the caller, and no
    /// network for the go command.
    #[expect(
        clippy::disallowed_types,
        reason = "the test runs git, go and the discipline script"
    )]
    fn command(&self, program: &str) -> std::process::Command {
        let mut command = std::process::Command::new(program);
        command
            .current_dir(self.dir.root())
            .stdin(std::process::Stdio::null())
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_PREFIX")
            .env_remove("GIT_COMMON_DIR")
            .env("GOTOOLCHAIN", "local")
            .env("GOPROXY", "off")
            .env("GOSUMDB", "off")
            .env("GOFLAGS", "-mod=mod");
        command
    }

    fn git(&self, args: &[&str]) {
        let output = self.command("git").args(args).output().expect("git starts");
        assert!(output.status.success(), "git {args:?}: {output:?}");
    }

    /// Tracks each file and runs the script.
    fn run(&self) -> Output {
        self.git(&["add", "-A"]);
        self.command("bash")
            .arg(self.dir.root().join("legacy/scripts/check-discipline.sh"))
            .output()
            .expect("bash starts")
    }
}

#[test]
fn test_legacy_discipline_clean_tree_passes() {
    let output = Scratch::new().run();
    assert!(
        output.status.success(),
        "the script failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_legacy_discipline_key_line_outside_legacy_fails() {
    let scratch = Scratch::new();
    scratch.dir.write("fixtures/notes.txt", &key_line());
    let output = scratch.run();
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "the script passed");
    assert!(
        text.contains("in tracked files") && text.contains("fixtures/notes.txt"),
        "the gate does not name the file: {text}"
    );
}

#[test]
fn test_legacy_discipline_key_line_inside_legacy_fails() {
    let scratch = Scratch::new();
    scratch.dir.write("legacy/notes.txt", &key_line());
    let output = scratch.run();
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "the script passed");
    assert!(
        text.contains("in tracked files") && text.contains("legacy/notes.txt"),
        "the gate does not name the file: {text}"
    );
}
