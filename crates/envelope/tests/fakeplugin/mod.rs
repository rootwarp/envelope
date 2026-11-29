//! The install of the fake age plugin for the tests.
//!
//! The Go source is `Install` and the log readers of
//! `legacy/test/fakeplugin`. Only a test binary with the feature
//! `fakeplugin` can include this module, because it names the binary
//! `age-plugin-envtest`.
//!
//! [`install_fake_plugin`] puts a copy of the fake into a new directory
//! under each name of [`NAMES`]. A command that [`FakePlugins::apply`]
//! changes gets that directory as its full `PATH`, no `AGEDEBUG`, and the
//! three log files of the fake. The test process keeps its own environment, because
//! a change of the environment of the process is not safe in Rust 2024.

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use envelope_age::plugin::{encode_identity, encode_recipient};

use crate::common::ScratchDir;

/// The fake plugin binary of this build.
pub const BINARY: &str = env!("CARGO_BIN_EXE_age-plugin-envtest");

/// The names of the fake plugin: a plugin, the plugin that does not speak
/// the protocol, and the plugin of the committed fixture.
pub const NAMES: [&str; 3] = ["envtest", "envgarbage", "envfixture"];

/// The PIN that the mode [`Mode::Pin`] accepts.
pub const PIN: &[u8] = b"424242";

/// The variables of the three logs, as the Go fake names them.
const INVOCATIONS_ENV: &str = "ENVELOPE_FAKEPLUGIN_INVOCATIONS";
const PROTOCOL_ENV: &str = "ENVELOPE_FAKEPLUGIN_PROTOCOL";
const PIDS_ENV: &str = "ENVELOPE_FAKEPLUGIN_PIDS";

/// The variable of the file that counts the unwraps of [`Mode::LateTouch`].
pub const UNWRAPS_ENV: &str = "ENVELOPE_FAKEPLUGIN_UNWRAPS";

/// The mode of a fake recipient or identity: the first byte of its data.
/// The values are the values of Go `fakeplugin.Mode`, and one more mode,
/// [`Mode::LongFileKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Ok = 1,
    IncorrectIdentity = 2,
    Fatal = 3,
    Pin = 4,
    WrongPin = 5,
    InsertForever = 6,
    SlowTouch = 7,
    Labels = 8,
    DebugFooter = 9,
    /// A file key of 17 bytes. The Go fake has no such mode.
    LongFileKey = 10,
    /// The first two unwraps that the file of [`UNWRAPS_ENV`] counts
    /// unwrap at once. Each later unwrap waits 6 s for the touch. With a
    /// bundle, the wait is in the unwrap of the payload of a `restore` or a
    /// `verify`. The Go fake has no such mode.
    LateTouch = 11,
}

/// Gives the identity string `AGE-PLUGIN-<NAME>-1…` of a fake identity.
/// Go `fakeplugin.Identity`.
pub fn identity(name: &str, mode: Mode) -> String {
    encode_identity(name, &[mode as u8])
        .expect("a valid plugin name")
        .expose()
        .to_string()
}

/// Gives the recipient string `age1<name>1…` of a fake recipient. Go
/// `fakeplugin.Recipient`.
pub fn recipient(name: &str, mode: Mode) -> String {
    encode_recipient(name, &[mode as u8]).expect("a valid plugin name")
}

/// The directory of the installed fake plugins and of their logs. Drop
/// removes it.
pub struct FakePlugins {
    dir: ScratchDir,
}

/// Installs the fake plugin under each name of [`NAMES`] in a new directory.
///
/// Each name is a copy of the binary, not a hard link. With hard links,
/// parallel tests on macOS saw plugins stop with SIGKILL before their first
/// stanza. A copy has its own inode, and the failure did not occur.
pub fn install_fake_plugin() -> FakePlugins {
    let dir = ScratchDir::new("envelope-fake-plugin");
    let root = dir.root();
    assert!(
        root.is_absolute(),
        "the plugin directory is relative: {root:?}"
    );
    for name in NAMES {
        let to = root.join(format!("age-plugin-{name}"));
        fs::copy(BINARY, &to).expect("copy the fake plugin");
        fs::set_permissions(&to, fs::Permissions::from_mode(0o755))
            .expect("make the fake plugin executable");
    }
    for log in ["invocations.log", "protocol.log", "pids.log"] {
        let path = root.join(log);
        fs::write(&path, b"").expect("create a log");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("set the log mode");
    }
    FakePlugins { dir }
}

impl FakePlugins {
    /// The absolute directory of the plugins.
    pub fn dir(&self) -> &Path {
        self.dir.root()
    }

    /// The path of the plugin `age-plugin-<name>`.
    pub fn path(&self, name: &str) -> PathBuf {
        self.dir().join(format!("age-plugin-{name}"))
    }

    /// The environment of [`FakePlugins::env`], and the count file
    /// `counter` of [`Mode::LateTouch`].
    pub fn env_with_unwraps(&self, counter: &Path) -> Vec<(&'static str, OsString)> {
        let mut env = self.env();
        env.push((UNWRAPS_ENV, counter.as_os_str().to_owned()));
        env
    }

    /// The environment that [`FakePlugins::apply`] sets.
    pub fn env(&self) -> Vec<(&'static str, OsString)> {
        vec![
            ("PATH", self.dir().as_os_str().to_owned()),
            (INVOCATIONS_ENV, self.log_path("invocations.log").into()),
            (PROTOCOL_ENV, self.log_path("protocol.log").into()),
            (PIDS_ENV, self.log_path("pids.log").into()),
        ]
    }

    /// Gives `command` the plugin directory as its full `PATH` and the log
    /// files of the fake, and removes `AGEDEBUG`. With `AGEDEBUG=plugin`, a
    /// Go client copies each protocol line to stderr, also the PIN and the
    /// file key.
    #[expect(
        clippy::disallowed_types,
        reason = "the tests start the fake plugin and the binaries"
    )]
    pub fn apply<'a>(
        &self,
        command: &'a mut std::process::Command,
    ) -> &'a mut std::process::Command {
        command.envs(self.env()).env_remove("AGEDEBUG")
    }

    /// The paths of the plugin starts, in order. Go
    /// `fakeplugin.Invocations`.
    pub fn invocations(&self) -> Vec<String> {
        self.log("invocations.log")
    }

    /// The commands that the plugins accepted, as `<phase> <command>`. Go
    /// `fakeplugin.ProtocolLog`.
    pub fn protocol_log(&self) -> Vec<String> {
        self.log("protocol.log")
    }

    /// The process IDs of the plugin starts. Go `fakeplugin.PIDs`.
    pub fn pids(&self) -> Vec<u32> {
        self.log("pids.log")
            .iter()
            .filter_map(|line| line.parse().ok())
            .filter(|&pid| pid > 0)
            .collect()
    }

    fn log_path(&self, file: &str) -> PathBuf {
        self.dir().join(file)
    }

    fn log(&self, file: &str) -> Vec<String> {
        let text = fs::read_to_string(self.log_path(file)).expect("read a log");
        text.lines()
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()
    }
}
