//! Tests of `scripts/check-rust-discipline.sh`.
//!
//! Each test copies the script into a new scratch repository, plants one file
//! and runs the script there. The script changes to the parent of its own
//! directory, so it checks the scratch repository and not this tree.
//!
//! The planted text is assembled at run time. Thus, this file does not break
//! the rules that the script checks.

mod common;

use std::fs;
use std::process::Output;

use common::ScratchDir;

/// A scratch repository with a copy of the script.
struct Scratch {
    dir: ScratchDir,
}

impl Scratch {
    /// Makes a repository that obeys each rule. `main.rs` names the process
    /// streams, and a file under `tests/` starts a process.
    fn new() -> Scratch {
        let scratch = Scratch {
            dir: ScratchDir::new("envelope-rust-discipline"),
        };
        scratch.dir.copy_script("check-rust-discipline.sh");
        scratch.write(
            "crates/envelope/src/main.rs",
            &format!(
                "fn main() {{\n    let _ = (std::io::{}(), std::io::{}());\n}}\n",
                "stdout", "stderr"
            ),
        );
        scratch.write("crates/envelope/src/lib.rs", "//! The library.\n");
        scratch.write(
            "crates/envelope/tests/process.rs",
            "#[test]\nfn t() {\n    let _ = std::process::Command::new(\"true\");\n}\n",
        );
        scratch.git(&["init", "-q"]);
        scratch
    }

    fn write(&self, relative: &str, body: &str) {
        self.dir.write(relative, body);
    }

    #[expect(
        clippy::disallowed_types,
        reason = "the test runs git in the scratch repository"
    )]
    fn git(&self, args: &[&str]) {
        let output = std::process::Command::new("git")
            .args(args)
            .current_dir(self.dir.root())
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .output()
            .expect("git starts");
        assert!(output.status.success(), "git {args:?}: {output:?}");
    }

    #[expect(
        clippy::disallowed_types,
        reason = "the test runs the discipline script"
    )]
    fn run(&self) -> Output {
        // Track each file, as the files of a real checkout are.
        self.git(&["add", "-A"]);
        std::process::Command::new("bash")
            .arg(self.dir.root().join("scripts/check-rust-discipline.sh"))
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .output()
            .expect("bash starts")
    }

    /// Runs the script and asserts that it passes.
    fn assert_passes(&self) {
        let output = self.run();
        assert!(
            output.status.success(),
            "the script failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// Runs the script and asserts that it fails with the message of `rule`.
    fn assert_fails(&self, rule: &str) {
        let output = self.run();
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "the script passed, want {rule}");
        assert!(text.contains(&format!("{rule}:")), "no {rule} in: {text}");
    }
}

/// The name of the hardware plugin that R1 bans, assembled at run time.
fn plugin_name() -> String {
    ["yubi", "key"].concat()
}

#[test]
fn test_check_rust_discipline_clean_tree_passes() {
    Scratch::new().assert_passes();
}

#[test]
fn test_check_rust_discipline_plugin_name_in_src_fails() {
    let scratch = Scratch::new();
    scratch.write(
        "crates/envelope-key/src/lib.rs",
        &format!("//! A {} identity.\n", plugin_name()),
    );
    scratch.assert_fails("R1");
}

#[test]
fn test_check_rust_discipline_plugin_name_in_manifest_fails() {
    let scratch = Scratch::new();
    let name = plugin_name().to_uppercase();
    scratch.write(
        "crates/envelope-key/Cargo.toml",
        &format!("[dependencies]\n{name} = \"0.8\"\n"),
    );
    scratch.assert_fails("R1");
}

#[test]
fn test_check_rust_discipline_native_identity_line_fails() {
    let scratch = Scratch::new();
    scratch.write("notes.txt", &format!("AGE-SECRET-KEY-{}QQQ\n", 1));
    scratch.assert_fails("R2");
}

#[test]
fn test_check_rust_discipline_native_identity_line_in_fixtures_fails() {
    let scratch = Scratch::new();
    scratch.write(
        "fixtures/v1/identity.txt",
        &format!("AGE-SECRET-KEY-{}QQQ\n", 1),
    );
    scratch.assert_fails("R2");
}

/// The 32 characters of bech32, in the order of the bech32 specification.
const BECH32_CHARS: &str = "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L";

/// A hybrid identity line, assembled at run time: the prefix and `len`
/// characters that go through each bech32 character in turn. Thus, the data
/// has digits and letters from each range of the R2 pattern.
fn hybrid_line_of(len: usize) -> String {
    let data: String = BECH32_CHARS.chars().cycle().take(len).collect();
    format!("AGE-SECRET-KEY-PQ-{}{data}", 1)
}

/// A hybrid identity line with the 58 data characters of a real line.
fn hybrid_line() -> String {
    hybrid_line_of(58)
}

#[test]
fn test_check_rust_discipline_hybrid_identity_line_fails() {
    let scratch = Scratch::new();
    scratch.write(
        "crates/envelope-key/tests/hybrid.rs",
        &format!("const LINE: &str = \"{}\";\n", hybrid_line()),
    );
    scratch.assert_fails("R2");
}

#[test]
fn test_hybrid_line_uses_each_bech32_character() {
    let data = &hybrid_line()["AGE-SECRET-KEY-PQ-".len() + 1..];
    assert_eq!(data.len(), 58);
    assert!(BECH32_CHARS.chars().all(|c| data.contains(c)), "{data}");
}

#[test]
fn test_check_rust_discipline_short_hybrid_line_passes() {
    // 57 data characters is one fewer than an identity line has.
    let scratch = Scratch::new();
    scratch.write(
        "crates/envelope-key/tests/hybrid.rs",
        &format!("const LINE: &str = \"{}\";\n", hybrid_line_of(57)),
    );
    scratch.assert_passes();
}

#[test]
fn test_check_rust_discipline_hybrid_identity_line_in_new_fixture_file_fails() {
    let scratch = Scratch::new();
    scratch.write("fixtures/notes.txt", &format!("{}\n", hybrid_line()));
    scratch.assert_fails("R2");
}

#[test]
fn test_check_rust_discipline_hybrid_identity_line_in_hpke_vector_fails() {
    let scratch = Scratch::new();
    scratch.write(
        "fixtures/vectors/hpke/suite.json",
        &format!("{{\"key\": \"{}\"}}\n", hybrid_line()),
    );
    scratch.assert_fails("R2");
}

#[test]
fn test_check_rust_discipline_hybrid_identity_line_in_known_fixtures_passes() {
    let scratch = Scratch::new();
    for path in [
        "fixtures/age/keys/pq.identity.txt",
        "fixtures/v2-hybrid/pq.identity.txt",
        "fixtures/v2-hybrid/bundle.txt",
        "fixtures/malformed/bundle-no-pin/bundle.txt",
        "fixtures/vectors/age/hybrid_grease",
        "fixtures/vectors/age/armor_hybrid",
    ] {
        scratch.write(path, &format!("{}\n", hybrid_line()));
    }
    scratch.assert_passes();
}

#[test]
fn test_check_rust_discipline_hybrid_prefix_in_prose_passes() {
    // A text that names the prefix holds no key. The fixture READMEs and the
    // fixture generator name it.
    let scratch = Scratch::new();
    let prose = format!(
        "A hybrid identity line starts with `AGE-SECRET-KEY-PQ-{}`.\n",
        1
    );
    scratch.write("fixtures/README.md", &prose);
    scratch.write("test/fixturegen_test.go", &prose);
    scratch.assert_passes();
}

#[test]
fn test_check_rust_discipline_stdout_outside_main_fails() {
    let scratch = Scratch::new();
    scratch.write(
        "crates/envelope/src/lib.rs",
        &format!("fn f() {{\n    let _ = std::io::{}();\n}}\n", "stdout"),
    );
    scratch.assert_fails("R3");
}

#[test]
fn test_check_rust_discipline_imported_stderr_call_fails() {
    let scratch = Scratch::new();
    scratch.write(
        "crates/envelope-pipeline/src/lib.rs",
        &format!(
            "use std::io::{{{0}, Write}};\nfn f() {{\n    let _ = {0}().flush();\n}}\n",
            "stderr"
        ),
    );
    scratch.assert_fails("R3");
}

#[test]
fn test_check_rust_discipline_stream_in_test_file_fails() {
    let scratch = Scratch::new();
    scratch.write(
        "crates/envelope/tests/streams.rs",
        &format!("fn f() {{\n    let _ = std::io::{}();\n}}\n", "stderr"),
    );
    scratch.assert_fails("R3");
}

/// The main file of the fake age plugin, the one file other than the main
/// of the binary that can name the process streams.
const FAKE_PLUGIN_MAIN: &str = "crates/envelope/fake-plugin/main.rs";

/// A main function that names both process streams.
fn streams_main() -> String {
    format!(
        "fn main() {{\n    let _ = (std::io::{}(), std::io::{}());\n}}\n",
        "stdout", "stderr"
    )
}

#[test]
fn test_check_rust_discipline_streams_in_the_fake_plugin_main_pass() {
    let scratch = Scratch::new();
    scratch.write(FAKE_PLUGIN_MAIN, &streams_main());
    scratch.assert_passes();
}

#[test]
fn test_check_rust_discipline_streams_in_another_file_of_the_fake_plugin_fail() {
    let scratch = Scratch::new();
    scratch.write("crates/envelope/fake-plugin/fake.rs", &streams_main());
    scratch.assert_fails("R3");
}

#[test]
fn test_check_rust_discipline_streams_in_another_binary_main_fail() {
    let scratch = Scratch::new();
    scratch.write("crates/envelope/src/bin/other/main.rs", &streams_main());
    scratch.assert_fails("R3");
}

#[test]
fn test_check_rust_discipline_secret_in_test_print_fails() {
    let scratch = Scratch::new();
    scratch.write(
        "crates/envelope-key/tests/leak.rs",
        &format!(
            "#[test]\nfn t() {{\n    let {1} = 1;\n    {0}!(\"{{}}\", {1});\n}}\n",
            "println", "scalar"
        ),
    );
    scratch.assert_fails("R4");
}

#[test]
fn test_check_rust_discipline_secret_in_unit_test_print_fails() {
    let scratch = Scratch::new();
    scratch.write(
        "crates/envelope-key/src/lib.rs",
        &format!(
            "#[cfg(test)]\nmod tests {{\n    fn t(mac_key: &[u8]) {{\n        {}!(\"{{{}:?}}\");\n    }}\n}}\n",
            "dbg", "mac_key"
        ),
    );
    scratch.assert_fails("R4");
}

#[test]
fn test_check_rust_discipline_command_new_in_src_fails() {
    let scratch = Scratch::new();
    scratch.write(
        "crates/envelope-pipeline/src/lib.rs",
        "fn f() {\n    let _ = std::process::Command::new(\"sh\");\n}\n",
    );
    scratch.assert_fails("R5");
}

#[test]
fn test_check_rust_discipline_bare_command_new_in_src_fails() {
    let scratch = Scratch::new();
    // The file has no `process::` text. Only the `Command::new` pattern can find it.
    scratch.write(
        "crates/envelope-key/src/plugin.rs",
        "fn f() {\n    let _ = Command::new(\"sh\");\n}\n",
    );
    scratch.assert_fails("R5");
}

#[test]
fn test_check_rust_discipline_command_import_in_src_fails() {
    let scratch = Scratch::new();
    scratch.write(
        "crates/envelope-key/src/plugin.rs",
        "use std::process::{self, Command as Cmd};\n",
    );
    scratch.assert_fails("R5");
}

#[test]
fn test_check_rust_discipline_command_in_build_script_fails() {
    let scratch = Scratch::new();
    scratch.write(
        "crates/envelope/build.rs",
        "fn main() {\n    let _ = std::process::Command::new(\"git\");\n}\n",
    );
    scratch.assert_fails("R5");
}

/// A source file that starts a process.
const SPAWN: &str = "fn f() {\n    let _ = std::process::Command::new(\"age-plugin-x\");\n}\n";

/// The one source file that can start a process (AD-13, FR-RY-03).
const PLUGIN_PROCESS: &str = "crates/envelope/src/plugin_process.rs";

#[test]
fn test_check_rust_discipline_command_in_the_plugin_process_module_passes() {
    let scratch = Scratch::new();
    scratch.write(PLUGIN_PROCESS, SPAWN);
    scratch.assert_passes();
}

#[test]
fn test_check_rust_discipline_command_in_a_second_module_fails() {
    for second in [
        "crates/envelope/src/terminal.rs",
        "crates/envelope/src/plugin_process/spawn.rs",
        // The name of the allowed file is a prefix of this name.
        "crates/envelope/src/plugin_process.rs.orig.rs",
        "crates/envelope-key/src/plugin_process.rs",
        "crates/envelope/src/main.rs",
    ] {
        let scratch = Scratch::new();
        scratch.write(PLUGIN_PROCESS, SPAWN);
        scratch.write(second, SPAWN);
        let output = scratch.run();
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{second}: the script passed");
        assert!(text.contains("R5:"), "{second}: no R5 in: {text}");
        assert!(text.contains(&format!("{second}:")), "{second}: {text}");
        assert!(
            !text.contains(&format!("{PLUGIN_PROCESS}:")),
            "{second}: R5 names the allowed module: {text}"
        );
    }
}

#[test]
fn test_check_rust_discipline_missing_crates_directory_fails() {
    let scratch = Scratch::new();
    fs::remove_dir_all(scratch.dir.root().join("crates")).expect("remove crates/");
    scratch.assert_fails("R0");
}

/// The name of the feature of the signal test binary.
const FEATURE: &str = "signaltest";

#[test]
fn test_check_rust_discipline_signal_test_run_passes() {
    let scratch = Scratch::new();
    scratch.write(
        "Makefile",
        &format!(
            "rust-test:\n\tcargo test --workspace --locked\n\
             \tcargo test -p envelope --locked --features {FEATURE} --test signal\n\
             \tcargo clippy -p envelope --all-targets --features {FEATURE} -- -D warnings\n\
             # Never run cargo test --workspace with the feature {FEATURE}.\n"
        ),
    );
    scratch.write(
        "scripts/stress.sh",
        &format!("cargo test -p envelope --features={FEATURE} --test=signal --no-run\n"),
    );
    scratch.write(
        "crates/envelope/Cargo.toml",
        &format!(
            "[features]\n# Only the signal tests use {FEATURE}.\n\
             {FEATURE} = [\"envelope-pipeline/{FEATURE}\"]\n"
        ),
    );
    scratch.assert_passes();
}

#[test]
fn test_check_rust_discipline_workspace_tests_with_the_feature_fail() {
    let scratch = Scratch::new();
    scratch.write(
        "Makefile",
        &format!("rust-test:\n\tcargo test --workspace --locked --features {FEATURE}\n"),
    );
    scratch.assert_fails("R6");
}

#[test]
fn test_check_rust_discipline_other_test_target_with_the_feature_fails() {
    let scratch = Scratch::new();
    scratch.write(
        ".github/workflows/ci.yml",
        &format!("      - run: cargo test -p envelope --features {FEATURE} --test signals\n"),
    );
    scratch.assert_fails("R6");
}

#[test]
fn test_check_rust_discipline_tests_with_all_features_fail() {
    let scratch = Scratch::new();
    scratch.write(
        "scripts/coverage.sh",
        "cargo llvm-cov --workspace --all-features --summary-only\n",
    );
    scratch.assert_fails("R6");
}

#[test]
fn test_check_rust_discipline_feature_in_a_default_set_fails() {
    let scratch = Scratch::new();
    scratch.write(
        "crates/envelope-pipeline/Cargo.toml",
        &format!("[features]\ndefault = [\"{FEATURE}\"]\n{FEATURE} = []\n"),
    );
    scratch.assert_fails("R6");
}

#[test]
fn test_check_rust_discipline_feature_on_a_dependency_fails() {
    let scratch = Scratch::new();
    scratch.write(
        "crates/envelope/Cargo.toml",
        &format!(
            "[dev-dependencies]\nenvelope-pipeline = {{ path = \"../envelope-pipeline\", features = [\"{FEATURE}\"] }}\n"
        ),
    );
    scratch.assert_fails("R6");
}

#[test]
fn test_check_rust_discipline_joined_signal_test_run_passes() {
    let scratch = Scratch::new();
    scratch.write(
        "scripts/stress.sh",
        &format!(
            "cargo test -p envelope --locked \\\n\t--features {FEATURE} \\\n\t--test signal --no-run\n"
        ),
    );
    scratch.assert_passes();
}

#[test]
fn test_check_rust_discipline_feature_on_a_continued_line_fails() {
    let scratch = Scratch::new();
    scratch.write(
        "Makefile",
        &format!("rust-test:\n\tcargo test -p envelope \\\n\t\t--features {FEATURE}\n"),
    );
    scratch.assert_fails("R6");
}

#[test]
fn test_check_rust_discipline_second_test_target_fails() {
    let scratch = Scratch::new();
    scratch.write(
        "Makefile",
        &format!(
            "rust-test:\n\tcargo test -p envelope --features {FEATURE} --test signal --test acceptance\n"
        ),
    );
    scratch.assert_fails("R6");
}

#[test]
fn test_check_rust_discipline_signal_target_in_a_comment_fails() {
    let scratch = Scratch::new();
    scratch.write(
        ".github/workflows/ci.yml",
        &format!("      - run: cargo test -p envelope --features {FEATURE} # --test signal\n"),
    );
    scratch.assert_fails("R6");
}

#[test]
fn test_check_rust_discipline_signal_target_with_the_workspace_fails() {
    for selection in ["--workspace", "--tests", "--all-targets", "--lib"] {
        let scratch = Scratch::new();
        scratch.write(
            "scripts/run.sh",
            &format!("cargo test {selection} --features {FEATURE} --test signal\n"),
        );
        scratch.assert_fails("R6");
    }
}

/// The name of the feature of the fake age plugin.
const FAKE_FEATURE: &str = "fakeplugin";

#[test]
fn test_check_rust_discipline_fake_plugin_runs_that_build_no_release_pass() {
    let scratch = Scratch::new();
    scratch.write(
        "Makefile",
        &format!(
            "test:\n\tcargo test -p envelope --locked --features {FAKE_FEATURE}\n\
             \tcargo clippy -p envelope --all-targets --features {FAKE_FEATURE} -- -D warnings\n\
             \tcargo build -p envelope --locked --features {FAKE_FEATURE} --bin age-plugin-envtest\n\
             \tcargo build -p envelope -F {FAKE_FEATURE} --message-format=json-render-diagnostics\n\
             # Never build the release with the feature {FAKE_FEATURE}: cargo build --release\n"
        ),
    );
    scratch.write(
        "scripts/deps.sh",
        "cargo tree --workspace --all-features --locked\n",
    );
    scratch.write(
        "crates/envelope/Cargo.toml",
        &format!(
            "[features]\n# The feature {FAKE_FEATURE} builds the fake plugin.\n\
             {FAKE_FEATURE} = [\"dep:envelope-age\"]\n\n\
             [[bin]]\nname = \"age-plugin-envtest\"\nrequired-features = [\"{FAKE_FEATURE}\"]\n"
        ),
    );
    scratch.assert_passes();
}

#[test]
fn test_check_rust_discipline_release_builds_with_the_fake_plugin_fail() {
    for line in [
        format!("cargo build --release --locked --features {FAKE_FEATURE}"),
        format!("cargo build -r --features={FAKE_FEATURE}"),
        format!("cargo build --profile dist --features {FAKE_FEATURE}"),
        format!("cargo build --profile=release --features {FAKE_FEATURE}"),
        format!("cargo install --path crates/envelope --features {FAKE_FEATURE}"),
        "cargo build --workspace --release --all-features".to_owned(),
        format!("cargo build --release \\\n\t--features {FAKE_FEATURE}"),
        format!("cargo build -rF {FAKE_FEATURE}"),
        format!("cargo build -vr --features {FAKE_FEATURE}"),
        format!("cargo build -rj4 --features {FAKE_FEATURE}"),
        format!("cargo build --features {FAKE_FEATURE} --release;"),
        format!("cargo build --features {FAKE_FEATURE} --release>/dev/null"),
        format!("out=$(cargo build --features {FAKE_FEATURE} --release)"),
    ] {
        let scratch = Scratch::new();
        scratch.write("scripts/release.sh", &format!("{line}\n"));
        scratch.assert_fails("R6");
    }
}

#[test]
fn test_check_rust_discipline_fake_plugin_feature_in_a_default_set_fails() {
    let scratch = Scratch::new();
    scratch.write(
        "crates/envelope/Cargo.toml",
        &format!("[features]\ndefault = [\"{FAKE_FEATURE}\"]\n{FAKE_FEATURE} = []\n"),
    );
    scratch.assert_fails("R6");
}

#[test]
fn test_check_rust_discipline_fake_plugin_feature_on_a_dependency_fails() {
    let scratch = Scratch::new();
    scratch.write(
        "crates/envelope-key/Cargo.toml",
        &format!(
            "[dependencies]\nenvelope = {{ path = \"../envelope\", features = [\"{FAKE_FEATURE}\"] }}\n"
        ),
    );
    scratch.assert_fails("R6");
}

#[test]
fn test_check_rust_discipline_fake_plugin_feature_in_another_feature_fails() {
    let scratch = Scratch::new();
    scratch.write(
        "crates/envelope/Cargo.toml",
        &format!("[features]\nsignaltest = [\"{FAKE_FEATURE}\"]\n{FAKE_FEATURE} = []\n"),
    );
    scratch.assert_fails("R6");
}

/// The name of the wrapper type of the zeroize crate that R7 bans,
/// assembled at run time.
fn wrapper_name() -> String {
    ["Zeroiz", "ing"].concat()
}

#[test]
fn test_check_rust_discipline_zeroize_wrapper_fails() {
    let name = wrapper_name();
    for (path, body) in [
        (
            "crates/envelope-age/src/plugin/encode.rs",
            format!("pub fn f() -> zeroize::{name}<String> {{\n    todo!()\n}}\n"),
        ),
        (
            "crates/envelope-key/src/lib.rs",
            format!("use zeroize::{{{name} as Clear, Zeroize}};\n"),
        ),
        (
            "crates/envelope-key/src/bundle/tests.rs",
            format!("fn t() {{\n    let _ = zeroize::{name}::new(vec![1u8]);\n}}\n"),
        ),
        (
            "crates/envelope/fake-plugin/fake.rs",
            format!("// The data is in a {name}.\n"),
        ),
    ] {
        let scratch = Scratch::new();
        scratch.write(path, &body);
        let output = scratch.run();
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{path}: the script passed");
        assert!(text.contains("R7:"), "{path}: no R7 in: {text}");
        assert!(text.contains(&format!("{path}:")), "{path}: {text}");
    }
}

#[test]
fn test_check_rust_discipline_secret_type_and_zeroize_trait_pass() {
    let scratch = Scratch::new();
    scratch.write(
        "crates/envelope-age/src/secret.rs",
        "use zeroize::{Zeroize, ZeroizeOnDrop};\npub struct Secret<T: Zeroize>(T);\n",
    );
    scratch.assert_passes();
}

#[test]
fn test_check_rust_discipline_zeroize_wrapper_outside_crates_passes() {
    // clippy.toml names the type in its rule, and the script names it in
    // its search.
    let scratch = Scratch::new();
    scratch.write(
        "clippy.toml",
        &format!(
            "disallowed-types = [{{ path = \"zeroize::{}\" }}]\n",
            wrapper_name()
        ),
    );
    scratch.assert_passes();
}

/// The name of the Go binary that R8 bans in a text under `crates/`,
/// assembled at run time. The join puts the dash between the two parts, so
/// this file has no part that R8 finds.
fn go_binary_name() -> String {
    ["envelope", "legacy"].join("-")
}

/// Runs the script on one planted file for each `(path, body)`, and asserts
/// that R8 fails and names the path.
#[track_caller]
fn assert_r8_fails_for_each(cases: &[(&str, String)]) {
    for (path, body) in cases {
        let scratch = Scratch::new();
        scratch.write(path, body);
        let output = scratch.run();
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success(),
            "{path}: the script passed: {body}"
        );
        assert!(text.contains("R8:"), "{path}: no R8 in: {text}");
        assert!(text.contains(&format!("{path}:")), "{path}: {text}");
    }
}

/// Runs the script on one planted file for each `(path, body)`, and asserts
/// that it passes.
#[track_caller]
fn assert_passes_for_each(cases: &[(&str, String)]) {
    for (path, body) in cases {
        let scratch = Scratch::new();
        scratch.write(path, body);
        let output = scratch.run();
        assert!(
            output.status.success(),
            "{path}: {body}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn test_check_rust_discipline_go_binary_name_in_a_text_fails() {
    let name = go_binary_name();
    assert_r8_fails_for_each(&[
        (
            "crates/envelope-key/src/error.rs",
            format!("const TEXT: &str = \"no plugin support (use {name})\";\n"),
        ),
        (
            "crates/envelope/src/usage.rs",
            format!("pub(crate) const HELP: &str = \"see {name}\"; // the help\n"),
        ),
        (
            "crates/envelope/tests/cli.rs",
            format!("#[test]\nfn t() {{\n    let _ = \"{name}\";\n}}\n"),
        ),
        (
            "crates/envelope/fake-plugin/fake.rs",
            format!("pub const NOTE: &str = \"{}\";\n", name.to_uppercase()),
        ),
        (
            "crates/envelope/Cargo.toml",
            format!("[package]\ndescription = \"Use {name} for a plugin\"\n"),
        ),
    ]);
}

#[test]
fn test_check_rust_discipline_go_binary_name_in_code_that_looks_like_a_comment_fails() {
    let name = go_binary_name();
    assert_r8_fails_for_each(&[
        // A line of code that starts with *, outside a block comment.
        (
            "crates/envelope/src/usage.rs",
            format!("fn f(out: &mut &str) {{\n    *out = \"use {name}\";\n}}\n"),
        ),
        // A line of a string of more than one line that starts with //.
        (
            "crates/envelope/src/usage.rs",
            format!("pub const HELP: &str = \"usage:\n// see {name}\n\";\n"),
        ),
        // The same in a raw string with a quote in it, and lines that
        // start with // and /*.
        (
            "crates/envelope/src/usage.rs",
            format!("pub const HELP: &str = r#\"a \"b\n// see {name}\n\"#;\n"),
        ),
        (
            "crates/envelope/src/usage.rs",
            format!("pub const HELP: &str = r\"a\n/* see {name} */\n\";\n"),
        ),
        // Code after the end of a block comment.
        (
            "crates/envelope/src/usage.rs",
            format!("/* the help\n */ pub const HELP: &str = \"{name}\";\n"),
        ),
        // A string after the char literal of a quote.
        (
            "crates/envelope/src/usage.rs",
            format!("const Q: char = '\"';\nconst HELP: &str = \"\n// {name}\n\";\n"),
        ),
    ]);
}

#[test]
fn test_check_rust_discipline_go_binary_name_in_parts_fails() {
    assert_r8_fails_for_each(&[
        (
            "crates/envelope/src/usage.rs",
            format!(
                "pub const NAME: &str = concat!(\"envelope\", \"-{}\");\n",
                "legacy"
            ),
        ),
        (
            "crates/envelope-key/src/error.rs",
            format!(
                "fn name() -> String {{\n    format!(\"envelope{{}}\", \"-{}\")\n}}\n",
                "LEGACY"
            ),
        ),
    ]);
}

#[test]
fn test_check_rust_discipline_other_names_with_envelope_or_legacy_pass() {
    // The prefix of the bundle header, the Go module directory and the
    // name of a test file are not the name of the Go binary.
    assert_passes_for_each(&[(
        "crates/envelope-key/src/bundle.rs",
        "const FIELD_PREFIX: &str = \"# envelope-\";\n\
         const GO: &str = \"../../legacy\";\n\
         const TEST: &str = \"legacy_discipline.rs\";\n"
            .to_owned(),
    )]);
}

#[test]
fn test_check_rust_discipline_go_binary_name_in_a_shipped_doc_fails() {
    let name = go_binary_name();
    assert_r8_fails_for_each(&[
        // A Markdown heading is text of the doc, not a comment.
        ("crates/envelope/README.md", format!("# {name}\n")),
        (
            "crates/envelope-key/docs/plugin.md",
            format!("Use `{name}`.\n"),
        ),
        // A TOML file with a string of more than one line: no # line is a
        // comment, because the line can be in the string.
        (
            "crates/envelope/Cargo.toml",
            format!("[package]\ndescription = \"\"\"\n# {name}\n\"\"\"\n"),
        ),
    ]);
}

#[test]
fn test_check_rust_discipline_go_binary_name_in_a_file_with_an_unclosed_string_fails() {
    // The scan does not find the end of the string, so it treats each line
    // of the file as code.
    let name = go_binary_name();
    assert_r8_fails_for_each(&[(
        "crates/envelope/src/usage.rs",
        format!("// {name}\nconst A: &str = \"no end;\n"),
    )]);
}

#[test]
fn test_check_rust_discipline_go_binary_name_in_a_comment_passes() {
    let name = go_binary_name();
    assert_passes_for_each(&[
        (
            "crates/envelope-key/src/error.rs",
            format!("//! The Go binary {name} gives the same text.\n"),
        ),
        (
            "crates/envelope-key/src/set.rs",
            format!("fn f() {{\n    // As {name} does.\n    /* {name} */\n}}\n"),
        ),
        (
            "crates/envelope-key/src/bundle.rs",
            format!("/**\n * The text of {name}.\n */\nfn f() {{}}\n"),
        ),
        (
            "crates/envelope/Cargo.toml",
            format!("# {name} is the Go binary.\n[package]\nname = \"envelope\"\n"),
        ),
        // Block comments nest in Rust, and a quote in a comment starts no
        // string.
        (
            "crates/envelope-key/src/pin.rs",
            format!("/* a /* nested */\n   comment: {name}\n*/\nfn f() {{}}\n"),
        ),
        (
            "crates/envelope-key/src/pin.rs",
            format!("// The \"quote of {name}\nfn f() {{}}\n// {name}\n"),
        ),
        // A char literal, a lifetime and a string with // and an escaped
        // quote do not change the state of the next line.
        (
            "crates/envelope-key/src/pin.rs",
            format!(
                "fn f<'a>(s: &'a str) -> (char, &'a str) {{\n    ('\"', \"// \\\" \")\n}}\n// {name}\n"
            ),
        ),
        // The quote of a char literal and the quote in a raw string start
        // no string.
        (
            "crates/envelope-key/src/pin.rs",
            format!("const Q: char = '\"';\n// {name}\n"),
        ),
        (
            "crates/envelope-key/src/pin.rs",
            format!("const R: &str = r#\"a \"b\"#;\n// {name}\n"),
        ),
        (
            "crates/envelope-key/src/pin.rs",
            format!("const E: char = '\\'';\nconst B: &[u8] = br\"\\\";\n// {name}\n"),
        ),
    ]);
}

#[test]
fn test_check_rust_discipline_go_binary_name_in_a_comment_after_code_needs_its_own_line() {
    // R8 checks each line that has code, also its comment. The work-around
    // of this false positive: put the comment on its own line.
    let name = go_binary_name();
    assert_r8_fails_for_each(&[(
        "crates/envelope-key/src/set.rs",
        format!("fn f() {{}} // As {name} does.\n"),
    )]);
    assert_passes_for_each(&[(
        "crates/envelope-key/src/set.rs",
        format!("// As {name} does.\nfn f() {{}}\n"),
    )]);
}

#[test]
fn test_check_rust_discipline_go_binary_name_outside_crates_passes() {
    let scratch = Scratch::new();
    let name = go_binary_name();
    scratch.write("README.md", &format!("Build `{name}` from `legacy/`.\n"));
    scratch.write(
        "Makefile",
        &format!("# make -C legacy build writes {name}.\n"),
    );
    scratch.assert_passes();
}
