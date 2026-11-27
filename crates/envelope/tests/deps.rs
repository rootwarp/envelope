//! Tests of `scripts/check-rust-deps.sh`.
//!
//! Each test makes a scratch workspace with one member, `app`, and four local
//! crates outside the members: `age`, `reed-solomon-erasure`, `cc` and `sys`.
//! `sys` has `cc` as a build dependency, as a crate that compiles C has. The
//! test gives `app` its dependency tables and runs a copy of the script there.
//! All dependencies are paths, so the tests need no network.

mod common;

use std::path::Path;
use std::process::Output;

use common::ScratchDir;

/// The local crates that the script must find.
const LOCAL_CRATES: [&str; 3] = ["age", "reed-solomon-erasure", "cc"];

struct Workspace {
    dir: ScratchDir,
}

impl Workspace {
    /// Makes the workspace. `tables` is the TOML after the `[package]` table
    /// of `app`. A path `../../vendor/<name>` names a local crate.
    fn new(tables: &str) -> Workspace {
        let ws = Workspace {
            dir: ScratchDir::new("envelope-rust-deps"),
        };
        ws.dir.copy_script("check-rust-deps.sh");
        ws.dir.write(
            "Cargo.toml",
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/app\"]\nexclude = [\"vendor\"]\n",
        );
        ws.dir.write(
            "crates/app/Cargo.toml",
            &format!(
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\npublish = false\n\n{tables}"
            ),
        );
        ws.dir.write("crates/app/src/lib.rs", "");
        ws.dir.write(
            "vendor/sys/Cargo.toml",
            "[package]\nname = \"sys\"\nversion = \"0.0.1\"\nedition = \"2024\"\n\n[build-dependencies]\ncc = { path = \"../cc\" }\n",
        );
        ws.dir.write("vendor/sys/src/lib.rs", "");
        for name in LOCAL_CRATES {
            ws.dir.write(
                &format!("vendor/{name}/Cargo.toml"),
                &format!("[package]\nname = \"{name}\"\nversion = \"0.0.1\"\nedition = \"2024\"\n"),
            );
            ws.dir.write(&format!("vendor/{name}/src/lib.rs"), "");
        }
        let output = ws
            .command(env!("CARGO"))
            .args(["generate-lockfile", "--offline"])
            .output()
            .expect("cargo starts");
        assert!(output.status.success(), "generate-lockfile: {output:?}");
        ws
    }

    /// Gives a command that runs in the workspace. The cargo that runs this
    /// test is the first cargo in `PATH`, so the script uses it.
    #[expect(
        clippy::disallowed_types,
        reason = "the test runs cargo and the dependency script"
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
            .env("CARGO_NET_OFFLINE", "true");
        command
    }

    fn run(&self) -> Output {
        self.command("bash")
            .arg(self.dir.root().join("scripts/check-rust-deps.sh"))
            .output()
            .expect("bash starts")
    }

    fn assert_passes(&self) {
        let output = self.run();
        assert!(
            output.status.success(),
            "the script failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// Runs the script and asserts that it fails with `rule` and names `name`.
    fn assert_fails(&self, rule: &str, name: &str) {
        let output = self.run();
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "the script passed, want {rule}");
        assert!(text.contains(&format!("{rule}:")), "no {rule} in: {text}");
        assert!(
            text.lines().any(|line| line == name),
            "no line {name} in: {text}"
        );
    }
}

fn dep(name: &str) -> String {
    format!("{name} = {{ path = \"../../vendor/{name}\" }}\n")
}

fn optional_dep(name: &str) -> String {
    format!("{name} = {{ path = \"../../vendor/{name}\", optional = true }}\n")
}

#[test]
fn test_check_rust_deps_dev_dependencies_pass() {
    let tables = format!(
        "[dev-dependencies]\n{}{}{}",
        dep("age"),
        dep("reed-solomon-erasure"),
        dep("cc")
    );
    Workspace::new(&tables).assert_passes();
}

#[test]
fn test_check_rust_deps_age_normal_dependency_fails_t1() {
    Workspace::new(&format!("[dependencies]\n{}", dep("age"))).assert_fails("T1", "age");
}

#[test]
fn test_check_rust_deps_reed_solomon_normal_dependency_fails_t1() {
    let tables = format!("[dependencies]\n{}", dep("reed-solomon-erasure"));
    Workspace::new(&tables).assert_fails("T1", "reed-solomon-erasure");
}

#[test]
fn test_check_rust_deps_target_specific_age_fails_t1() {
    let tables = format!("[target.'cfg(windows)'.dependencies]\n{}", dep("age"));
    Workspace::new(&tables).assert_fails("T1", "age");
}

#[test]
fn test_check_rust_deps_optional_age_behind_feature_fails_t1() {
    let tables = format!(
        "[features]\nextra = [\"dep:age\"]\n\n[dependencies]\n{}",
        optional_dep("age")
    );
    Workspace::new(&tables).assert_fails("T1", "age");
}

#[test]
fn test_check_rust_deps_cc_build_dependency_fails_t2() {
    Workspace::new(&format!("[build-dependencies]\n{}", dep("cc"))).assert_fails("T2", "cc");
}

#[test]
fn test_check_rust_deps_optional_cc_behind_feature_fails_t2() {
    let tables = format!(
        "[features]\nnative = [\"dep:cc\"]\n\n[build-dependencies]\n{}",
        optional_dep("cc")
    );
    Workspace::new(&tables).assert_fails("T2", "cc");
}

#[test]
fn test_check_rust_deps_cc_behind_normal_dependency_fails_t2() {
    Workspace::new(&format!("[dependencies]\n{}", dep("sys"))).assert_fails("T2", "cc");
}

#[test]
fn test_check_rust_deps_cc_on_aarch64_apple_darwin_fails_t2() {
    let tables = format!("[target.aarch64-apple-darwin.dependencies]\n{}", dep("sys"));
    Workspace::new(&tables).assert_fails("T2", "cc");
}

#[test]
fn test_check_rust_deps_cc_on_x86_64_linux_fails_t2() {
    let tables = format!(
        "[target.x86_64-unknown-linux-gnu.dependencies]\n{}",
        dep("sys")
    );
    Workspace::new(&tables).assert_fails("T2", "cc");
}

#[test]
fn test_check_rust_deps_cc_on_windows_only_passes() {
    // Windows is not a release target, so T2 does not apply to it.
    let tables = format!("[target.'cfg(windows)'.dependencies]\n{}", dep("sys"));
    Workspace::new(&tables).assert_passes();
}
