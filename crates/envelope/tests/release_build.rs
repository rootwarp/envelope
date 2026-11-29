//! Tests of gate G1 of `scripts/check-release-build.sh`.
//!
//! Each test makes a scratch workspace with one package, `app`, and runs a
//! copy of the script there. The script changes to the parent of its own
//! directory, so it builds the scratch workspace and not this tree. The
//! package has no dependencies, so the tests need no network.

mod common;

use std::path::Path;
use std::process::Output;

use common::ScratchDir;

/// A scratch workspace with a copy of the gate.
struct Workspace {
    dir: ScratchDir,
}

impl Workspace {
    /// Makes the workspace. The package `app` has one binary, `bin`.
    fn new(bin: &str) -> Workspace {
        let ws = Workspace {
            dir: ScratchDir::new("envelope-release-build"),
        };
        ws.dir.copy_script("check-release-build.sh");
        ws.dir.write(
            "Cargo.toml",
            "[workspace]\nresolver = \"3\"\nmembers = [\"app\"]\n",
        );
        ws.dir.write(
            "app/Cargo.toml",
            &format!(
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\npublish = false\n\n\
                 [[bin]]\nname = \"{bin}\"\npath = \"src/main.rs\"\n"
            ),
        );
        ws.dir.write("app/src/main.rs", "fn main() {}\n");
        let output = ws
            .command(env!("CARGO"))
            .args(["generate-lockfile", "--offline"])
            .output()
            .expect("cargo starts");
        assert!(output.status.success(), "generate-lockfile: {output:?}");
        ws
    }

    /// Gives a command that runs in the workspace. The cargo that runs this
    /// test is the first cargo in `PATH`, so the script uses it. The target
    /// directory is `target` of the workspace, also if a cargo
    /// configuration of the user names another one.
    #[expect(
        clippy::disallowed_types,
        reason = "the test runs cargo and the release gate"
    )]
    fn command(&self, program: &str) -> std::process::Command {
        let cargo_dir = Path::new(env!("CARGO")).parent().expect("cargo directory");
        let path = std::env::join_paths(std::iter::once(cargo_dir.to_path_buf()).chain(
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
        ))
        .expect("join PATH");
        let mut command = std::process::Command::new(program);
        command
            .current_dir(self.dir.root())
            .env("PATH", path)
            .env("CARGO_NET_OFFLINE", "true")
            .env("CARGO_TARGET_DIR", self.dir.root().join("target"))
            .env_remove("CARGO_BUILD_TARGET");
        command
    }

    fn run(&self) -> Output {
        self.command("bash")
            .arg(self.dir.root().join("scripts/check-release-build.sh"))
            .output()
            .expect("bash starts")
    }

    fn assert_fails(&self, path: &str) {
        let output = self.run();
        let text = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(
            text.contains("G1: an age-plugin-* binary in the release build"),
            "no G1 in: {text}"
        );
        assert!(text.contains(path), "no {path} in: {text}");
    }
}

#[test]
fn test_release_build_with_an_age_plugin_binary_fails() {
    let ws = Workspace::new("age-plugin-x");
    ws.assert_fails("release/age-plugin-x");
}

#[test]
fn test_release_build_with_an_age_plugin_file_of_an_earlier_build_fails() {
    let ws = Workspace::new("app");
    ws.dir
        .write("target/release/age-plugin-x", "an earlier build\n");
    ws.assert_fails("release/age-plugin-x");
}

#[test]
fn test_release_build_with_no_age_plugin_binary_passes() {
    let ws = Workspace::new("app");
    let output = ws.run();
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        text.starts_with("G1: the release build has no age-plugin-* binary:"),
        "{text}"
    );
}
