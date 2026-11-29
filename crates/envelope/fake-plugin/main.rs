//! The fake age plugin of the tests.
//!
//! The Go reference is `legacy/test/fakeplugin`. This binary is the plugin
//! side of the age plugin protocol, as `plugin.Plugin` of `filippo.io/age`
//! v1.3.1 runs it for the Go fake. The tests install the binary as
//! `age-plugin-<name>`, and the name of the plugin comes from the file name:
//!
//! - `age-plugin-envgarbage` does not speak the protocol. In `identity-v1`
//!   it reads the stanzas of the client until `done`, and then stops with
//!   exit code 9. In each other phase it writes one line of
//!   text that is not a stanza.
//! - Each other name, for example `envtest` and `envfixture`, is a plugin
//!   with that name.
//!
//! The first byte of the data of the recipient or the identity selects the
//! mode (see [`fake::Mode`]). The wrap is the file key XOR 0x5a, in a stanza
//! with the type of the plugin name. Thus a file that one fake wraps opens
//! with the other fake.
//!
//! The binary appends to three log files if the environment names them:
//! `ENVELOPE_FAKEPLUGIN_INVOCATIONS` gets the path of each start,
//! `ENVELOPE_FAKEPLUGIN_PIDS` gets the process ID of each start, and
//! `ENVELOPE_FAKEPLUGIN_PROTOCOL` gets each recipient and identity that the
//! client adds. `ENVELOPE_FAKEPLUGIN_UNWRAPS` names the file that counts the
//! unwraps of the mode `LateTouch`.
//!
//! Only a build with the feature `fakeplugin` has this binary. It is test
//! material: the wrap is not a cipher.

mod fake;

use std::process::ExitCode;

#[expect(
    clippy::disallowed_methods,
    reason = "the main function of the fake plugin owns its process streams"
)]
fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().collect();
    let env = fake::Env::from_process();
    let code = fake::run(
        &args,
        &env,
        std::io::stdin().lock(),
        std::io::stdout(),
        std::io::stderr(),
    );
    ExitCode::from(code)
}
