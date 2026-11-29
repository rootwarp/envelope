//! The protocol side of the fake plugin.
//!
//! The Go sources are `legacy/test/fakeplugin/fakeplugin.go` (the names,
//! the modes, the wrap and the logs) and `plugin/plugin.go` of
//! `filippo.io/age` v1.3.1 (the state machines `recipient-v1` and
//! `identity-v1`). Each stanza that the client can see, each exit code and
//! each log line is the same as for the Go fake. The texts on stderr are
//! the Go texts, but the quoted parts can differ for bytes that are not
//! printable ASCII. No client reads the stderr of a plugin.

use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::{BufRead, Write};
use std::num::IntErrorKind;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use envelope_age::Stanza;
use envelope_age::plugin::{StanzaReader, StanzaWriter, parse_identity, parse_recipient};

/// The start of the file name of each plugin binary.
const PREFIX: &str = "age-plugin-";

/// The name of the plugin that does not speak the protocol.
const GARBAGE_NAME: &str = "envgarbage";

/// The exit code of `envgarbage` in `identity-v1`.
const GARBAGE_EXIT: u8 = 9;

/// The output of `envgarbage` in each other phase.
const GARBAGE_LINE: &[u8] = b"this is not the age plugin protocol\n";

/// The PIN that [`Mode::Pin`] accepts. Go `fakeplugin.PIN`.
pub(crate) const PIN: &[u8] = b"424242";

/// The label of [`Mode::Labels`].
const LABEL_EXCLUSIVE: &str = "envelope-exclusive";

/// The token that looks like a secret at the end of the error of
/// [`Mode::DebugFooter`]. Go `fakeplugin.DebugSecret`.
const DEBUG_TOKEN: &str = "file-key=00envelope-secret-body";

/// The byte that the wrap XORs with each byte of the file key.
const WRAP_MASK: u8 = 0x5a;

/// The wait of [`Mode::SlowTouch`]. The wait notice of the client comes
/// after 5 seconds.
pub(crate) const SLOW_TOUCH: Duration = Duration::from_secs(6);

/// The environment variable of the invocation log.
pub(crate) const INVOCATIONS_ENV: &str = "ENVELOPE_FAKEPLUGIN_INVOCATIONS";

/// The environment variable of the protocol log.
pub(crate) const PROTOCOL_ENV: &str = "ENVELOPE_FAKEPLUGIN_PROTOCOL";

/// The environment variable of the PID log.
pub(crate) const PIDS_ENV: &str = "ENVELOPE_FAKEPLUGIN_PIDS";

/// The environment variable of the file that counts the unwraps of
/// [`Mode::LateTouch`].
pub(crate) const UNWRAPS_ENV: &str = "ENVELOPE_FAKEPLUGIN_UNWRAPS";

/// The number of unwraps of [`Mode::LateTouch`] that do not wait.
const LATE_TOUCH_AFTER: usize = 2;

/// The texts of [`Mode::InsertForever`]. The two choices go as base64 with
/// no padding.
const INSERT_PROMPT: &str = "insert the card";
const INSERT_YES_B64: &str = "cGx1Z2dlZCBpbg"; // "plugged in"
const INSERT_NO_B64: &str = "c2tpcA"; // "skip"

/// The prompt of [`Mode::Pin`] and [`Mode::WrongPin`].
const PIN_PROMPT: &str = "enter PIN";

/// The mode of a fake recipient or identity: the first byte of its data.
/// Go `fakeplugin.Mode`, and one more mode, [`Mode::LongFileKey`]. No data,
/// and a byte with no mode, give [`Mode::Ok`], because the Go fake has no
/// special case for them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Wraps and unwraps.
    Ok = 1,
    /// Unwraps nothing: the client tries the next identity.
    IncorrectIdentity = 2,
    /// Fails with an error stanza.
    Fatal = 3,
    /// Asks for a secret value, then unwraps if the value is [`PIN`].
    Pin = 4,
    /// Asks for a secret value, then fails with an error of two lines.
    WrongPin = 5,
    /// Asks for a confirmation until the client answers no.
    InsertForever = 6,
    /// Waits for [`SLOW_TOUCH`], then unwraps.
    SlowTouch = 7,
    /// Wraps with the label `envelope-exclusive`.
    Labels = 8,
    /// Fails with an error that has a bug-report footer and a token.
    DebugFooter = 9,
    /// Unwraps, then sends a file key of 17 bytes: the key and one more
    /// byte. The Go fake has no such mode.
    LongFileKey = 10,
    /// Counts each unwrap in the file of `ENVELOPE_FAKEPLUGIN_UNWRAPS`. The
    /// first two unwraps that the file counts unwrap at once. Each later
    /// unwrap waits for [`SLOW_TOUCH`], then unwraps. A `restore` or a
    /// `verify` with a bundle unwraps the pin, then `manifest.age`, then
    /// the payload. Thus the wait is in the unwrap of the payload. With no
    /// file, no unwrap waits. The Go fake has no such mode.
    LateTouch = 11,
}

impl Mode {
    /// Gives the mode of the data of a recipient or an identity.
    pub(crate) fn of(data: &[u8]) -> Mode {
        match data.first() {
            Some(2) => Mode::IncorrectIdentity,
            Some(3) => Mode::Fatal,
            Some(4) => Mode::Pin,
            Some(5) => Mode::WrongPin,
            Some(6) => Mode::InsertForever,
            Some(7) => Mode::SlowTouch,
            Some(8) => Mode::Labels,
            Some(9) => Mode::DebugFooter,
            Some(10) => Mode::LongFileKey,
            Some(11) => Mode::LateTouch,
            _ => Mode::Ok,
        }
    }
}

/// The parts of the process environment that the fake uses.
#[derive(Debug, Clone, Default)]
pub(crate) struct Env {
    /// The invocation log.
    pub(crate) invocations: Option<PathBuf>,
    /// The protocol log.
    pub(crate) protocol: Option<PathBuf>,
    /// The PID log.
    pub(crate) pids: Option<PathBuf>,
    /// The file that counts the unwraps of [`Mode::LateTouch`].
    pub(crate) unwraps: Option<PathBuf>,
    /// The process ID of this plugin.
    pub(crate) pid: u32,
}

impl Env {
    /// Reads the environment of the process. An empty variable is not set,
    /// as for Go `os.Getenv`.
    pub(crate) fn from_process() -> Env {
        let path = |key: &str| {
            std::env::var_os(key)
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        };
        Env {
            invocations: path(INVOCATIONS_ENV),
            protocol: path(PROTOCOL_ENV),
            pids: path(PIDS_ENV),
            unwraps: path(UNWRAPS_ENV),
            pid: std::process::id(),
        }
    }
}

/// Runs the fake plugin with the arguments `args` (the first one is the
/// path of the binary). Gives the exit code.
pub(crate) fn run(
    args: &[OsString],
    env: &Env,
    input: impl BufRead,
    output: impl Write,
    errors: impl Write,
) -> u8 {
    run_with(
        args,
        env,
        input,
        output,
        errors,
        &mut RandomGrease::new(),
        &std::thread::sleep,
    )
}

/// [`run`] with the grease source and the sleep function of the caller.
pub(crate) fn run_with(
    args: &[OsString],
    env: &Env,
    input: impl BufRead,
    mut output: impl Write,
    mut errors: impl Write,
    grease: &mut dyn Grease,
    pause: &dyn Fn(Duration),
) -> u8 {
    let Some((argv0, rest)) = args.split_first() else {
        return not_a_plugin(&mut errors);
    };
    let base = Path::new(argv0).file_name().and_then(OsStr::to_str);
    let Some(name) = base.and_then(|base| base.strip_prefix(PREFIX)) else {
        return not_a_plugin(&mut errors);
    };
    // Go records the start before it checks the name.
    record_invocation(env, argv0);
    if name.is_empty() {
        return not_a_plugin(&mut errors);
    }
    if name == GARBAGE_NAME {
        return run_garbage(rest, input, &mut output);
    }
    let machine = match state_machine(rest) {
        Ok(machine) => machine,
        Err((code, text)) => {
            let _ = errors.write_all(text.as_bytes());
            return code;
        }
    };
    let mut plugin = Plugin {
        name,
        reader: StanzaReader::new(input),
        writer: StanzaWriter::new(output),
        log: ProtocolLog {
            path: env.protocol.clone(),
            state: log_state(rest),
        },
        grease,
        pause,
        unwraps: env.unwraps.clone(),
        broken: false,
    };
    let result = match machine.as_str() {
        "recipient-v1" => plugin.recipient_v1(),
        "identity-v1" => plugin.identity_v1(),
        other => Err(Stop {
            code: 4,
            text: format!("unknown state machine {}", quote(other)),
        }),
    };
    match result {
        Ok(code) => code,
        Err(Stop { code, text }) => {
            let _ = errors.write_all(text.as_bytes());
            code
        }
    }
}

/// The exit of a binary with a name that is not `age-plugin-<name>`. The Go
/// test binary runs its tests in this case. This binary has no tests to run.
fn not_a_plugin(errors: &mut impl Write) -> u8 {
    let _ = errors.write_all(b"the file name of the fake plugin must be age-plugin-<name>\n");
    1
}

/// Runs `envgarbage`: exit code 9 in `identity-v1`, and a line that is not
/// a stanza in each other phase.
///
/// In `identity-v1`, the plugin first reads the stanzas of the client until
/// `done` or the end of the input. The Go fake stops at once, but the client
/// writes its first phase before it reads. Thus, a slow client of this
/// fake sees no broken pipe, only the end of the output and the exit code.
fn run_garbage(args: &[OsString], input: impl BufRead, output: &mut impl Write) -> u8 {
    if args.iter().any(|arg| arg == "--age-plugin=identity-v1") {
        let mut reader = StanzaReader::new(input);
        while let Ok(stanza) = reader.read_stanza() {
            if stanza.tag == "done" {
                break;
            }
        }
        return GARBAGE_EXIT;
    }
    let _ = output.write_all(GARBAGE_LINE);
    let _ = output.flush();
    0
}

/// Appends the path of the binary to the invocation log, and then the
/// process ID to the PID log. Go writes the PID only after a write to the
/// invocation log. A log error is not an error of the plugin.
fn record_invocation(env: &Env, argv0: &OsStr) {
    let Some(mut file) = env.invocations.as_deref().and_then(open_log) else {
        return;
    };
    let mut line = argv0.as_encoded_bytes().to_vec();
    line.push(b'\n');
    let _ = file.write_all(&line);
    drop(file);
    if let Some(mut file) = env.pids.as_deref().and_then(open_log) {
        let _ = writeln!(file, "{}", env.pid);
    }
}

/// Appends one line to the count file `path` of [`Mode::LateTouch`], and
/// gives the number of lines before the append. No file gives 0. Each start
/// of the fake makes at most one unwrap of a file, and the client starts
/// one plugin at a time, so no two appends run at the same time.
fn count_unwrap(path: Option<&Path>) -> usize {
    let Some(path) = path else {
        return 0;
    };
    let before = std::fs::read_to_string(path).map_or(0, |text| text.lines().count());
    if let Some(mut file) = open_log(path) {
        let _ = writeln!(file, "unwrap");
    }
    before
}

/// Opens a log file to append, with mode 0600 for a new file.
fn open_log(path: &Path) -> Option<std::fs::File> {
    OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(path)
        .ok()
}

/// Gives the value of the flag `-age-plugin`, as the Go `flag` package
/// parses it. The parse stops at the first argument that is not a flag. The
/// error has the exit code of Go `flag.ExitOnError` and a short text.
fn state_machine(args: &[OsString]) -> Result<String, (u8, String)> {
    let mut machine = String::new();
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        i += 1;
        let bytes = arg.as_encoded_bytes();
        if bytes.len() < 2 || bytes[0] != b'-' {
            break;
        }
        if bytes == b"--" {
            break;
        }
        let flag = &bytes[1..];
        let flag = flag.strip_prefix(b"-").unwrap_or(flag);
        if flag.is_empty() || flag[0] == b'-' || flag[0] == b'=' {
            return Err((2, format!("bad flag syntax: {}", arg.to_string_lossy())));
        }
        let (name, value) = match flag.iter().position(|&b| b == b'=') {
            Some(at) => (&flag[..at], Some(&flag[at + 1..])),
            None => (flag, None),
        };
        match name {
            b"age-plugin" => {
                let value = match value {
                    Some(value) => value,
                    None => match args.get(i) {
                        Some(next) => {
                            i += 1;
                            next.as_encoded_bytes()
                        }
                        None => {
                            return Err((2, "flag needs an argument: -age-plugin".to_owned()));
                        }
                    },
                };
                machine = String::from_utf8_lossy(value).into_owned();
            }
            b"h" | b"help" => {
                return Err((
                    0,
                    "usage: age-plugin-<name> -age-plugin <state machine>\n".to_owned(),
                ));
            }
            _ => {
                return Err((
                    2,
                    format!(
                        "flag provided but not defined: -{}",
                        String::from_utf8_lossy(name)
                    ),
                ));
            }
        }
    }
    Ok(machine)
}

/// Gives the state machine of the protocol log: the value of the first
/// argument that starts with `--age-plugin=`. Go `pluginState`.
fn log_state(args: &[OsString]) -> String {
    args.iter()
        .find_map(|arg| arg.to_str()?.strip_prefix("--age-plugin="))
        .unwrap_or_default()
        .to_owned()
}

/// The protocol log: one line for each recipient and identity that the
/// client adds and that the plugin accepts.
struct ProtocolLog {
    path: Option<PathBuf>,
    /// The state machine. The line has no state machine if it is empty.
    state: String,
}

impl ProtocolLog {
    /// Appends `<state> <command>` to the log. Go `recordProtocol`.
    fn record(&self, command: &str) {
        let Some(mut file) = self.path.as_deref().and_then(open_log) else {
            return;
        };
        let _ = if self.state.is_empty() {
            writeln!(file, "{command}")
        } else {
            writeln!(file, "{} {command}", self.state)
        };
    }
}

/// A source of grease stanzas. The plugin sends one grease stanza at each
/// place where Go `writeGrease` can send one.
pub(crate) trait Grease {
    /// Gives the next grease stanza, or `None` for no grease at this place.
    fn next(&mut self) -> Option<Stanza>;
}

/// The grease of Go `writeGrease`: no grease one time in three. Otherwise
/// a type `grease-<hex>`, zero to two arguments, and a random body one time
/// in two. The numbers are not secret, so a small generator is enough.
struct RandomGrease {
    state: u64,
}

impl RandomGrease {
    /// Makes a generator with a seed from the random keys of
    /// [`RandomState`].
    fn new() -> RandomGrease {
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u32(std::process::id());
        RandomGrease {
            state: hasher.finish() | 1,
        }
    }

    /// The next number of xorshift64*.
    fn next_u64(&mut self) -> u64 {
        self.state ^= self.state >> 12;
        self.state ^= self.state << 25;
        self.state ^= self.state >> 27;
        self.state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A number from 0 to `n - 1`.
    fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }
}

impl Grease for RandomGrease {
    fn next(&mut self) -> Option<Stanza> {
        if self.below(3) == 0 {
            return None;
        }
        let tag = format!("grease-{:x}", self.next_u64() >> 1);
        let mut args = Vec::new();
        // Go draws the limit again before each argument.
        while (args.len() as u64) < self.below(3) {
            args.push(self.below(100).to_string());
        }
        let mut body = Vec::new();
        if self.below(2) == 0 {
            let len = self.below(100);
            body = (0..len).map(|_| self.next_u64().to_le_bytes()[0]).collect();
        }
        Some(Stanza { tag, args, body })
    }
}

/// The end of a state machine before its normal end: the exit code and the
/// text for stderr.
#[derive(Debug)]
struct Stop {
    code: u8,
    text: String,
}

/// A failed step of the protocol, as Go `p.fatalf`: exit code 1.
fn fatal(text: impl Into<String>) -> Stop {
    Stop {
        code: 1,
        text: text.into(),
    }
}

/// The result of a step of a state machine.
type Step<T> = Result<T, Stop>;

/// The failure of an unwrap.
#[derive(Debug, PartialEq, Eq)]
enum UnwrapFailure {
    /// Go `age.ErrIncorrectIdentity`: the plugin tries the next identity.
    Incorrect,
    /// Another error. The plugin sends it in an error stanza.
    Failed(String),
}

/// One run of the plugin protocol.
struct Plugin<'a, R, W> {
    /// The plugin name: the type of each stanza of the wrap.
    name: &'a str,
    reader: StanzaReader<R>,
    writer: StanzaWriter<W>,
    log: ProtocolLog,
    grease: &'a mut dyn Grease,
    pause: &'a dyn Fn(Duration),
    /// The file that counts the unwraps of [`Mode::LateTouch`], or `None`.
    unwraps: Option<PathBuf>,
    /// Set if the protocol broke in an interaction with the client. Go
    /// `Plugin.broken`.
    broken: bool,
}

impl<R: BufRead, W: Write> Plugin<'_, R, W> {
    /// The state machine `recipient-v1`. Go `Plugin.RecipientV1`.
    fn recipient_v1(&mut self) -> Step<u8> {
        let mut recipients = Vec::new();
        let mut identities = Vec::new();
        let mut file_keys = Vec::new();
        let mut supports_labels = false;
        loop {
            let mut stanza = self
                .reader
                .read_stanza()
                .map_err(|e| fatal(format!("failed to read stanza: {e}")))?;
            match stanza.tag.as_str() {
                "add-recipient" => {
                    no_body(&stanza, 1).map_err(fatal)?;
                    recipients.push(stanza.args[0].clone());
                }
                "add-identity" => {
                    no_body(&stanza, 1).map_err(fatal)?;
                    identities.push(stanza.args[0].clone());
                }
                "extension-labels" => {
                    no_body(&stanza, 0).map_err(fatal)?;
                    supports_labels = true;
                }
                "wrap-file-key" => {
                    with_body(&stanza, 0).map_err(fatal)?;
                    file_keys.push(std::mem::take(&mut stanza.body));
                }
                "done" => {
                    no_body(&stanza, 0).map_err(fatal)?;
                    break;
                }
                // Go ignores a command that it does not know in a phase in
                // one direction.
                _ => {}
            }
        }
        if recipients.is_empty() && identities.is_empty() {
            return Err(fatal("no recipients or identities provided"));
        }
        if file_keys.is_empty() {
            return Err(fatal("no file keys provided"));
        }

        let mut recipient_modes = Vec::new();
        for (i, recipient) in recipients.iter().enumerate() {
            let (name, data) = match parse_recipient(recipient) {
                Ok(parsed) => parsed,
                Err(error) => return self.key_error("recipient", i, &error.to_string()),
            };
            if name != self.name {
                return self.key_error("recipient", i, &unsupported_name(&name));
            }
            self.log.record("add-recipient");
            recipient_modes.push(Mode::of(&data));
        }
        let mut identity_modes = Vec::new();
        for (i, identity) in identities.iter().enumerate() {
            let (name, data) = match parse_identity(identity) {
                Ok(parsed) => parsed,
                Err(error) => return self.key_error("identity", i, &error.to_string()),
            };
            if name != self.name {
                return self.key_error("identity", i, &unsupported_name(&name));
            }
            self.log.record("add-identity");
            identity_modes.push(Mode::of(data.expose()));
        }

        // Go keeps the labels of the first wrap, and each later wrap must
        // give the same labels.
        let mut labels: Vec<&str> = Vec::new();
        let mut stanzas: Vec<Vec<Stanza>> = Vec::with_capacity(file_keys.len());
        for (i, file_key) in file_keys.iter().enumerate() {
            let mut wrapped = Vec::new();
            for (j, &mode) in recipient_modes.iter().enumerate() {
                let (stanza, these) = self.wrap(mode, file_key);
                if i == 0 && j == 0 {
                    labels = these;
                } else if let Err(text) = check_labels(&these, &labels) {
                    return self.key_error("recipient", j, &text);
                }
                wrapped.push(stanza);
            }
            for (j, &mode) in identity_modes.iter().enumerate() {
                let (stanza, these) = self.wrap(mode, file_key);
                if i == 0 && j == 0 && recipient_modes.is_empty() {
                    labels = these;
                } else if let Err(text) = check_labels(&these, &labels) {
                    return self.key_error("identity", j, &text);
                }
                wrapped.push(stanza);
            }
            stanzas.push(wrapped);
        }

        self.grease()?;
        if supports_labels {
            self.writer
                .write_command("labels", &labels, &[])
                .map_err(|e| fatal(format!("failed to write labels stanza: {e}")))?;
            self.expect_ok().map_err(fatal)?;
        }
        for (i, wrapped) in stanzas.iter().enumerate() {
            let index = i.to_string();
            for stanza in wrapped {
                let mut args = vec![index.as_str(), stanza.tag.as_str()];
                args.extend(stanza.args.iter().map(String::as_str));
                self.writer
                    .write_command("recipient-stanza", &args, &stanza.body)
                    .map_err(|e| fatal(format!("failed to write recipient-stanza: {e}")))?;
                self.expect_ok().map_err(fatal)?;
            }
            self.grease()?;
        }
        self.writer
            .write_command("done", &[], &[])
            .map_err(|e| fatal(format!("failed to write done stanza: {e}")))?;
        Ok(0)
    }

    /// The state machine `identity-v1`. Go `Plugin.IdentityV1`.
    fn identity_v1(&mut self) -> Step<u8> {
        let mut files: Vec<Vec<Stanza>> = Vec::new();
        let mut identities = Vec::new();
        loop {
            let stanza = self
                .reader
                .read_stanza()
                .map_err(|e| fatal(format!("failed to read stanza: {e}")))?;
            match stanza.tag.as_str() {
                "add-identity" => {
                    no_body(&stanza, 1).map_err(fatal)?;
                    identities.push(stanza.args[0].clone());
                }
                "recipient-stanza" => add_file_stanza(&mut files, stanza)?,
                "done" => {
                    no_body(&stanza, 0).map_err(fatal)?;
                    break;
                }
                _ => {}
            }
        }
        if identities.is_empty() {
            return Err(fatal("no identities provided"));
        }
        if files.is_empty() {
            return Err(fatal("no stanzas provided"));
        }

        let mut modes = Vec::new();
        for (i, identity) in identities.iter().enumerate() {
            let (name, data) = match parse_identity(identity) {
                Ok(parsed) => parsed,
                Err(error) => return self.key_error("identity", i, &error.to_string()),
            };
            if name != self.name {
                return self.key_error("identity", i, &unsupported_name(&name));
            }
            self.log.record("add-identity");
            modes.push(Mode::of(data.expose()));
        }

        for (i, file) in files.iter().enumerate() {
            self.grease()?;
            let index = i.to_string();
            for &mode in &modes {
                let result = self.unwrap(mode, file);
                if self.broken {
                    return Ok(2);
                }
                match result {
                    Err(UnwrapFailure::Incorrect) => continue,
                    Err(UnwrapFailure::Failed(text)) => {
                        // Go goes on with the next file after an error.
                        self.write_error(&["stanza", &index, "0"], &text)
                            .map_err(fatal)?;
                    }
                    Ok(file_key) => {
                        self.writer
                            .write_command("file-key", &[&index], &file_key)
                            .map_err(|e| fatal(format!("failed to write file-key: {e}")))?;
                        self.expect_ok().map_err(fatal)?;
                    }
                }
                break;
            }
        }
        self.writer
            .write_command("done", &[], &[])
            .map_err(|e| fatal(format!("failed to write done stanza: {e}")))?;
        Ok(0)
    }

    /// Wraps `file_key` for a fake recipient of `mode`. Gives the stanza and
    /// the labels.
    fn wrap(&self, mode: Mode, file_key: &[u8]) -> (Stanza, Vec<&'static str>) {
        let stanza = Stanza {
            tag: self.name.to_owned(),
            args: Vec::new(),
            body: xor(file_key),
        };
        let labels = if mode == Mode::Labels {
            vec![LABEL_EXCLUSIVE]
        } else {
            Vec::new()
        };
        (stanza, labels)
    }

    /// Unwraps the stanzas of one file for a fake identity of `mode`. Go
    /// `fakeIdentity.Unwrap`.
    fn unwrap(&mut self, mode: Mode, stanzas: &[Stanza]) -> Result<Vec<u8>, UnwrapFailure> {
        match mode {
            Mode::IncorrectIdentity => return Err(UnwrapFailure::Incorrect),
            Mode::Fatal => return Err(UnwrapFailure::Failed("no card present".to_owned())),
            Mode::Pin => {
                let value = self.request_secret(PIN_PROMPT)?;
                if value != PIN {
                    return Err(UnwrapFailure::Failed("invalid PIN".to_owned()));
                }
            }
            Mode::WrongPin => {
                self.request_secret(PIN_PROMPT)?;
                return Err(UnwrapFailure::Failed(
                    "incorrect PIN for this identity\n2 tries remaining".to_owned(),
                ));
            }
            Mode::DebugFooter => {
                return Err(UnwrapFailure::Failed(format!(
                    "incorrect PIN for this identity\n\n\
                     [please report this bug at https://example.invalid/issues]\n{DEBUG_TOKEN}"
                )));
            }
            Mode::InsertForever => loop {
                if !self.confirm_insert()? {
                    return Err(UnwrapFailure::Incorrect);
                }
            },
            Mode::SlowTouch => (self.pause)(SLOW_TOUCH),
            Mode::LateTouch => {
                if count_unwrap(self.unwraps.as_deref()) >= LATE_TOUCH_AFTER {
                    (self.pause)(SLOW_TOUCH);
                }
            }
            Mode::Ok | Mode::Labels | Mode::LongFileKey => {}
        }
        let mut file_key = stanzas
            .iter()
            .find(|stanza| stanza.tag == self.name)
            .map(|stanza| xor(&stanza.body))
            .ok_or(UnwrapFailure::Incorrect)?;
        if mode == Mode::LongFileKey {
            file_key.push(0);
        }
        Ok(file_key)
    }

    /// Asks the client for a secret value. Go `Plugin.RequestValue` with
    /// `secret` true.
    fn request_secret(&mut self, prompt: &str) -> Result<Vec<u8>, UnwrapFailure> {
        if let Err(e) = self
            .writer
            .write_command("request-secret", &[], prompt.as_bytes())
        {
            return Err(self.interaction_broke(format!("failed to write stanza: {e}")));
        }
        let answer = self
            .read_ok_or_fail()
            .map_err(|text| self.interaction_broke(text))?;
        if answer.tag == "fail" {
            return Err(UnwrapFailure::Failed(
                "client failed to request value".to_owned(),
            ));
        }
        with_body(&answer, 0).map_err(|text| self.interaction_broke(text))?;
        let mut answer = answer;
        Ok(std::mem::take(&mut answer.body))
    }

    /// Asks the client to confirm that the card is in. Go `Plugin.Confirm`
    /// with the texts of [`Mode::InsertForever`]. Gives true for the yes
    /// choice.
    fn confirm_insert(&mut self) -> Result<bool, UnwrapFailure> {
        if let Err(e) = self.writer.write_command(
            "confirm",
            &[INSERT_YES_B64, INSERT_NO_B64],
            INSERT_PROMPT.as_bytes(),
        ) {
            return Err(self.interaction_broke(format!("failed to write confirm stanza: {e}")));
        }
        let answer = self
            .read_ok_or_fail()
            .map_err(|text| self.interaction_broke(text))?;
        if answer.tag == "fail" {
            return Err(UnwrapFailure::Failed(
                "client failed to request confirmation".to_owned(),
            ));
        }
        no_body(&answer, 1).map_err(|text| self.interaction_broke(text))?;
        Ok(answer.args[0] == "yes")
    }

    /// Records a broken interaction. Go `Plugin.fatalInteractf`: the state
    /// machine then stops with exit code 2. Go writes the text to stderr,
    /// and no client reads it, so this fake drops it.
    fn interaction_broke(&mut self, text: String) -> UnwrapFailure {
        self.broken = true;
        UnwrapFailure::Failed(text)
    }

    /// Sends a grease stanza if the source gives one, and reads the
    /// `unsupported` answer.
    fn grease(&mut self) -> Step<()> {
        let Some(stanza) = self.grease.next() else {
            return Ok(());
        };
        self.writer
            .write_stanza(&stanza)
            .map_err(|e| fatal(format!("failed to write grease: {e}")))?;
        let answer = self
            .reader
            .read_stanza()
            .map_err(|e| fatal(format!("failed to read unsupported stanza: {e}")))?;
        if answer.tag != "unsupported" {
            return Err(fatal(format!(
                "expected unsupported stanza, got {}",
                quote(&answer.tag)
            )));
        }
        no_body(&answer, 0).map_err(fatal)
    }

    /// Sends the error of the recipient or identity `index`, and stops with
    /// exit code 3. Go `recipientError` and `identityError`.
    fn key_error(&mut self, kind: &str, index: usize, text: &str) -> Step<u8> {
        self.write_error(&[kind, &index.to_string()], text)
            .map_err(fatal)?;
        Ok(3)
    }

    /// Sends an error stanza and reads the `ok` answer. Go `writeError`.
    fn write_error(&mut self, args: &[&str], text: &str) -> Result<(), String> {
        self.writer
            .write_command("error", args, text.as_bytes())
            .map_err(|e| format!("failed to write error stanza: {e}"))?;
        self.expect_ok()
    }

    /// Reads an `ok` stanza with no argument and no body. Go `expectOk`.
    fn expect_ok(&mut self) -> Result<(), String> {
        let answer = self
            .reader
            .read_stanza()
            .map_err(|e| format!("failed to read OK stanza: {e}"))?;
        if answer.tag != "ok" {
            return Err(format!("expected OK stanza, got {}", quote(&answer.tag)));
        }
        no_body(&answer, 0)
    }

    /// Reads an `ok` or a `fail` stanza. Go `readOkOrFail`.
    fn read_ok_or_fail(&mut self) -> Result<Stanza, String> {
        let answer = self
            .reader
            .read_stanza()
            .map_err(|e| format!("failed to read response stanza: {e}"))?;
        match answer.tag.as_str() {
            "fail" => {
                no_body(&answer, 0)?;
                Ok(answer)
            }
            "ok" => Ok(answer),
            other => Err(format!("expected ok or fail stanza, got {}", quote(other))),
        }
    }
}

/// Adds a `recipient-stanza` of the client to the files. Go starts a new
/// file for the next index, and adds to the last file for its index.
fn add_file_stanza(files: &mut Vec<Vec<Stanza>>, mut stanza: Stanza) -> Step<()> {
    let args = std::mem::take(&mut stanza.args);
    let body = std::mem::take(&mut stanza.body);
    if args.len() < 2 {
        return Err(fatal(format!(
            "recipient-stanza stanza has {} arguments, want >=2",
            args.len()
        )));
    }
    let index = atoi(&args[0]).map_err(|e| {
        fatal(format!(
            "failed to parse recipient-stanza stanza argument: {e}"
        ))
    })?;
    let mut args = args.into_iter().skip(1);
    let tag = args.next().unwrap_or_default();
    let file_stanza = Stanza {
        tag,
        args: args.collect(),
        body,
    };
    let count = i64::try_from(files.len()).unwrap_or(i64::MAX);
    if index == count {
        files.push(vec![file_stanza]);
    } else if index == count - 1 {
        // Go reads files[-1] for the index -1 before the first file, and
        // panics with exit code 2.
        let Some(last) = files.last_mut() else {
            return Err(Stop {
                code: 2,
                text: "panic: runtime error: index out of range [-1]".to_owned(),
            });
        };
        last.push(file_stanza);
    } else {
        return Err(fatal(format!(
            "unexpected file index {index}, previous was {}",
            count - 1
        )));
    }
    Ok(())
}

/// Checks that a stanza has `want` arguments and no body. Go
/// `expectStanzaWithNoBody`.
fn no_body(stanza: &Stanza, want: usize) -> Result<(), String> {
    if stanza.args.len() != want {
        return Err(format!(
            "{} stanza has {} arguments, want {want}",
            stanza.tag,
            stanza.args.len()
        ));
    }
    if !stanza.body.is_empty() {
        return Err(format!(
            "{} stanza has {} bytes of body, want 0",
            stanza.tag,
            stanza.body.len()
        ));
    }
    Ok(())
}

/// Checks that a stanza has `want` arguments and a body. Go
/// `expectStanzaWithBody`.
fn with_body(stanza: &Stanza, want: usize) -> Result<(), String> {
    if stanza.args.len() != want {
        return Err(format!(
            "{} stanza has {} arguments, want {want}",
            stanza.tag,
            stanza.args.len()
        ));
    }
    if stanza.body.is_empty() {
        return Err(format!(
            "{} stanza has 0 bytes of body, want >0",
            stanza.tag
        ));
    }
    Ok(())
}

/// Checks that the labels of a wrap equal the labels of the first wrap. Go
/// `checkLabels`.
fn check_labels(these: &[&str], first: &[&str]) -> Result<(), String> {
    if these == first {
        return Ok(());
    }
    Err(format!(
        "labels {} do not match previous recipients {}",
        quote_list(these),
        quote_list(first)
    ))
}

/// The error of a key with the name of another plugin.
fn unsupported_name(name: &str) -> String {
    format!("unsupported plugin name: {}", quote(name))
}

/// The wrap of the fake: each byte XOR 0x5a. The unwrap is the same
/// function.
pub(crate) fn xor(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|b| b ^ WRAP_MASK).collect()
}

/// Parses a decimal index as Go `strconv.Atoi` does, with the Go text of
/// the error.
fn atoi(text: &str) -> Result<i64, String> {
    text.parse::<i64>().map_err(|error| {
        let reason = match error.kind() {
            IntErrorKind::PosOverflow | IntErrorKind::NegOverflow => "value out of range",
            _ => "invalid syntax",
        };
        format!("strconv.Atoi: parsing {}: {reason}", quote(text))
    })
}

/// Quotes a text as Go `%q` does for printable ASCII. Each stanza type and
/// each plugin name is printable ASCII. Another character is escaped in a
/// short form, which can differ from Go.
fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_ascii_control() => {
                let _ = write!(out, "\\x{:02x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Quotes a list as Go `%q` does for a `[]string`: `["a" "b"]`.
fn quote_list(items: &[&str]) -> String {
    let quoted: Vec<String> = items.iter().map(|item| quote(item)).collect();
    format!("[{}]", quoted.join(" "))
}

#[cfg(test)]
mod tests;
