//! The tests of the protocol side of the fake plugin.
//!
//! Each test gives the plugin the full input of a client at the start, and
//! reads the stanzas that the plugin writes. The plugin reads its input in
//! sequence, so an answer of the client can come before the question of the
//! plugin. The grease source and the sleep function are fakes.

use std::cell::Cell;
use std::collections::VecDeque;
use std::fs;
use std::io::Cursor;
use std::sync::atomic::{AtomicUsize, Ordering};

use envelope_age::plugin::{encode_identity, encode_recipient};

use super::*;

const FILE_KEY: [u8; 16] = *b"0123456789abcdef";

/// A grease source that gives the stanzas of a list, then no grease.
struct ListGrease(VecDeque<Option<Stanza>>);

impl ListGrease {
    fn none() -> ListGrease {
        ListGrease(VecDeque::new())
    }
}

impl Grease for ListGrease {
    fn next(&mut self) -> Option<Stanza> {
        self.0.pop_front().flatten()
    }
}

fn grease_stanza() -> Stanza {
    Stanza {
        tag: "grease-5a".to_owned(),
        args: vec!["7".to_owned()],
        body: vec![1, 2, 3],
    }
}

fn stanza(tag: &str, args: &[&str], body: &[u8]) -> Stanza {
    Stanza {
        tag: tag.to_owned(),
        args: args.iter().map(|a| (*a).to_owned()).collect(),
        body: body.to_vec(),
    }
}

fn ok() -> Stanza {
    stanza("ok", &[], &[])
}

fn recipient(name: &str, mode: u8) -> String {
    encode_recipient(name, &[mode]).expect("a valid name")
}

fn identity(name: &str, mode: u8) -> String {
    encode_identity(name, &[mode])
        .expect("a valid name")
        .expose()
        .to_string()
}

/// The encoded input of a client.
fn script(stanzas: &[Stanza]) -> Vec<u8> {
    let mut writer = StanzaWriter::new(Vec::new());
    for s in stanzas {
        writer.write_stanza(s).expect("write a stanza");
    }
    writer.into_inner()
}

/// The result of one run of the plugin.
#[derive(Debug)]
struct Outcome {
    code: u8,
    stanzas: Vec<Stanza>,
    output: Vec<u8>,
    errors: String,
}

/// Runs the plugin binary `age-plugin-<name>` with the arguments `args`
/// and the client input `input`.
fn run_args(
    name: &str,
    args: &[&str],
    input: &[Stanza],
    grease: &mut dyn Grease,
    env: &Env,
    pause: &dyn Fn(Duration),
) -> Outcome {
    let mut argv = vec![OsString::from(format!("/plugins/age-plugin-{name}"))];
    argv.extend(args.iter().map(OsString::from));
    let mut output = Vec::new();
    let mut errors = Vec::new();
    let code = run_with(
        &argv,
        env,
        Cursor::new(script(input)),
        &mut output,
        &mut errors,
        grease,
        pause,
    );
    let mut reader = StanzaReader::new(Cursor::new(output.clone()));
    let mut stanzas = Vec::new();
    while let Ok(s) = reader.read_stanza() {
        stanzas.push(s);
    }
    Outcome {
        code,
        stanzas,
        output,
        errors: String::from_utf8(errors).expect("UTF-8 errors"),
    }
}

/// Runs the plugin `name` in `phase` with no grease and no logs.
fn run_phase(name: &str, phase: &str, input: &[Stanza]) -> Outcome {
    run_args(
        name,
        &[&format!("--age-plugin={phase}")],
        input,
        &mut ListGrease::none(),
        &Env::default(),
        &|_| {},
    )
}

/// Runs the plugin `name` in `phase` with no grease and the logs of `logs`.
fn run_logged(name: &str, phase: &str, input: &[Stanza], logs: &LogDir) -> Outcome {
    run_args(
        name,
        &[&format!("--age-plugin={phase}")],
        input,
        &mut ListGrease::none(),
        &logs.env(),
        &|_| {},
    )
}

/// The client input of a wrap of [`FILE_KEY`] to `recipients`.
fn wrap_input(recipients: &[String], answers: usize) -> Vec<Stanza> {
    let mut input: Vec<Stanza> = recipients
        .iter()
        .map(|r| stanza("add-recipient", &[r], &[]))
        .collect();
    input.push(stanza("wrap-file-key", &[], &FILE_KEY));
    input.push(stanza("extension-labels", &[], &[]));
    input.push(stanza("done", &[], &[]));
    input.extend((0..answers).map(|_| ok()));
    input
}

/// The client input of an unwrap with `identity` of one stanza of the
/// type `tag` with the wrapped [`FILE_KEY`], then the `answers`.
fn unwrap_input(identity: &str, tag: &str, answers: &[Stanza]) -> Vec<Stanza> {
    let mut input = vec![
        stanza("add-identity", &[identity], &[]),
        stanza("recipient-stanza", &["0", tag], &xor(&FILE_KEY)),
        stanza("done", &[], &[]),
    ];
    input.extend_from_slice(answers);
    input
}

fn done() -> Stanza {
    stanza("done", &[], &[])
}

/// A new empty directory under the temporary directory.
struct LogDir(PathBuf);

impl LogDir {
    fn new() -> LogDir {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "envelope-fake-unit-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create the log directory");
        LogDir(dir)
    }

    fn env(&self) -> Env {
        Env {
            invocations: Some(self.0.join("invocations.log")),
            protocol: Some(self.0.join("protocol.log")),
            pids: Some(self.0.join("pids.log")),
            unwraps: None,
            pid: 4242,
        }
    }

    fn read(&self, file: &str) -> String {
        fs::read_to_string(self.0.join(file)).unwrap_or_default()
    }
}

impl Drop for LogDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn test_mode_of_gives_ok_for_no_data_and_unknown_bytes() {
    assert_eq!(Mode::of(&[]), Mode::Ok);
    for byte in [0, 1, 12, 255] {
        assert_eq!(Mode::of(&[byte]), Mode::Ok, "byte {byte}");
    }
    let modes = [
        Mode::IncorrectIdentity,
        Mode::Fatal,
        Mode::Pin,
        Mode::WrongPin,
        Mode::InsertForever,
        Mode::SlowTouch,
        Mode::Labels,
        Mode::DebugFooter,
        Mode::LongFileKey,
        Mode::LateTouch,
    ];
    for (byte, mode) in (2u8..).zip(modes) {
        assert_eq!(Mode::of(&[byte, 0xff]), mode);
    }
}

#[test]
fn test_recipient_v1_wraps_the_file_key_with_xor_in_a_stanza_of_the_plugin_name() {
    let out = run_phase(
        "envtest",
        "recipient-v1",
        &wrap_input(&[recipient("envtest", 1)], 2),
    );
    assert_eq!(out.code, 0, "{}", out.errors);
    let wrapped: Vec<u8> = FILE_KEY.iter().map(|b| b ^ 0x5a).collect();
    assert_eq!(
        out.stanzas,
        [
            stanza("labels", &[], &[]),
            stanza("recipient-stanza", &["0", "envtest"], &wrapped),
            done(),
        ]
    );
}

#[test]
fn test_recipient_v1_with_no_label_extension_sends_no_labels() {
    let input = [
        stanza("add-recipient", &[&recipient("envtest", 1)], &[]),
        stanza("wrap-file-key", &[], &FILE_KEY),
        done(),
        ok(),
    ];
    let out = run_phase("envtest", "recipient-v1", &input);
    assert_eq!(out.code, 0, "{}", out.errors);
    assert_eq!(
        out.stanzas,
        [
            stanza("recipient-stanza", &["0", "envtest"], &xor(&FILE_KEY)),
            done()
        ]
    );
}

#[test]
fn test_recipient_v1_labels_mode_sends_the_exclusive_label() {
    let out = run_phase(
        "envtest",
        "recipient-v1",
        &wrap_input(&[recipient("envtest", 8)], 2),
    );
    assert_eq!(out.code, 0, "{}", out.errors);
    assert_eq!(
        out.stanzas[0],
        stanza("labels", &["envelope-exclusive"], &[])
    );
}

#[test]
fn test_recipient_v1_labels_that_differ_give_the_go_error_of_the_recipient() {
    let recipients = [recipient("envtest", 1), recipient("envtest", 8)];
    let out = run_phase("envtest", "recipient-v1", &wrap_input(&recipients, 1));
    assert_eq!(out.code, 3);
    assert_eq!(
        out.stanzas,
        [stanza(
            "error",
            &["recipient", "1"],
            b"labels [\"envelope-exclusive\"] do not match previous recipients []"
        )]
    );
}

#[test]
fn test_recipient_v1_identity_labels_that_differ_give_the_error_of_the_identity() {
    let input = [
        stanza("add-recipient", &[&recipient("envtest", 8)], &[]),
        stanza("add-identity", &[&identity("envtest", 1)], &[]),
        stanza("wrap-file-key", &[], &FILE_KEY),
        done(),
        ok(),
    ];
    let out = run_phase("envtest", "recipient-v1", &input);
    assert_eq!(out.code, 3);
    assert_eq!(
        out.stanzas,
        [stanza(
            "error",
            &["identity", "0"],
            b"labels [] do not match previous recipients [\"envelope-exclusive\"]"
        )]
    );
}

#[test]
fn test_recipient_v1_wraps_to_an_identity_and_logs_add_identity() {
    let logs = LogDir::new();
    let input = [
        stanza("add-identity", &[&identity("envtest", 8)], &[]),
        stanza("wrap-file-key", &[], &FILE_KEY),
        stanza("extension-labels", &[], &[]),
        done(),
        ok(),
        ok(),
    ];
    let out = run_args(
        "envtest",
        &["--age-plugin=recipient-v1"],
        &input,
        &mut ListGrease::none(),
        &logs.env(),
        &|_| {},
    );
    assert_eq!(out.code, 0, "{}", out.errors);
    assert_eq!(
        out.stanzas[0],
        stanza("labels", &["envelope-exclusive"], &[])
    );
    assert_eq!(
        out.stanzas[1],
        stanza("recipient-stanza", &["0", "envtest"], &xor(&FILE_KEY))
    );
    assert_eq!(logs.read("protocol.log"), "recipient-v1 add-identity\n");
}

#[test]
fn test_recipient_v1_wraps_each_file_key_with_its_index() {
    let input = [
        stanza("add-recipient", &[&recipient("envtest", 1)], &[]),
        stanza("wrap-file-key", &[], &FILE_KEY),
        stanza("wrap-file-key", &[], b"second"),
        done(),
        ok(),
        ok(),
    ];
    let out = run_phase("envtest", "recipient-v1", &input);
    assert_eq!(out.code, 0, "{}", out.errors);
    assert_eq!(
        out.stanzas,
        [
            stanza("recipient-stanza", &["0", "envtest"], &xor(&FILE_KEY)),
            stanza("recipient-stanza", &["1", "envtest"], &xor(b"second")),
            done(),
        ]
    );
}

#[test]
fn test_recipient_v1_recipient_of_another_plugin_gives_a_recipient_error() {
    let logs = LogDir::new();
    let out = run_logged(
        "envtest",
        "recipient-v1",
        &wrap_input(&[recipient("other", 1)], 1),
        &logs,
    );
    assert_eq!(out.code, 3);
    assert_eq!(
        out.stanzas,
        [stanza(
            "error",
            &["recipient", "0"],
            b"unsupported plugin name: \"other\""
        )]
    );
    // Go logs a command only after the name matches.
    assert_eq!(logs.read("protocol.log"), "");
}

#[test]
fn test_recipient_v1_identity_of_another_plugin_gives_an_identity_error() {
    let input = [
        stanza("add-identity", &[&identity("other", 1)], &[]),
        stanza("wrap-file-key", &[], &FILE_KEY),
        done(),
        ok(),
    ];
    let logs = LogDir::new();
    let out = run_logged("envtest", "recipient-v1", &input, &logs);
    assert_eq!(out.code, 3);
    assert_eq!(
        out.stanzas,
        [stanza(
            "error",
            &["identity", "0"],
            b"unsupported plugin name: \"other\""
        )]
    );
    // Go logs a command only after the name matches.
    assert_eq!(logs.read("protocol.log"), "");
}

#[test]
fn test_recipient_v1_bad_recipient_string_gives_a_recipient_error() {
    let out = run_phase(
        "envtest",
        "recipient-v1",
        &wrap_input(&["age1bad".to_owned()], 1),
    );
    assert_eq!(out.code, 3);
    assert_eq!(out.stanzas.len(), 1);
    assert_eq!(out.stanzas[0].tag, "error");
    assert_eq!(out.stanzas[0].args, ["recipient", "0"]);
    assert!(!out.stanzas[0].body.is_empty());
}

#[test]
fn test_recipient_v1_fatal_errors_have_exit_code_1_and_no_output() {
    let cases: [(&[Stanza], &str); 5] = [
        (
            &[stanza("wrap-file-key", &[], &FILE_KEY), done()],
            "no recipients or identities provided",
        ),
        (
            &[
                stanza("add-recipient", &[&recipient("envtest", 1)], &[]),
                done(),
            ],
            "no file keys provided",
        ),
        (
            &[stanza("add-recipient", &["a", "b"], &[])],
            "add-recipient stanza has 2 arguments, want 1",
        ),
        (
            &[stanza("wrap-file-key", &[], &[])],
            "wrap-file-key stanza has 0 bytes of body, want >0",
        ),
        (
            &[stanza("done", &[], b"x")],
            "done stanza has 1 bytes of body, want 0",
        ),
    ];
    for (input, text) in cases {
        let out = run_phase("envtest", "recipient-v1", input);
        assert_eq!(out.code, 1, "{text}");
        assert_eq!(out.errors, text);
        assert!(out.output.is_empty(), "{text}");
    }
}

#[test]
fn test_recipient_v1_end_of_input_is_fatal() {
    let out = run_phase("envtest", "recipient-v1", &[]);
    assert_eq!(out.code, 1);
    assert!(
        out.errors.starts_with("failed to read stanza: "),
        "{}",
        out.errors
    );
}

#[test]
fn test_recipient_v1_ignores_an_unknown_command() {
    let mut input = vec![stanza("grease-x", &["1"], b"body")];
    input.extend(wrap_input(&[recipient("envtest", 1)], 2));
    let out = run_phase("envtest", "recipient-v1", &input);
    assert_eq!(out.code, 0, "{}", out.errors);
    assert_eq!(out.stanzas.len(), 3);
}

#[test]
fn test_recipient_v1_answer_that_is_not_ok_is_fatal() {
    let mut input = wrap_input(&[recipient("envtest", 1)], 0);
    input.push(stanza("unsupported", &[], &[]));
    let out = run_phase("envtest", "recipient-v1", &input);
    assert_eq!(out.code, 1);
    assert_eq!(out.errors, "expected OK stanza, got \"unsupported\"");
}

#[test]
fn test_recipient_v1_sends_grease_at_each_place_and_reads_unsupported() {
    let mut input = wrap_input(&[recipient("envtest", 1)], 0);
    let unsupported = stanza("unsupported", &[], &[]);
    input.extend([unsupported.clone(), ok(), ok(), unsupported]);
    let mut grease = ListGrease(VecDeque::from([
        Some(grease_stanza()),
        Some(grease_stanza()),
    ]));
    let out = run_args(
        "envtest",
        &["--age-plugin=recipient-v1"],
        &input,
        &mut grease,
        &Env::default(),
        &|_| {},
    );
    assert_eq!(out.code, 0, "{}", out.errors);
    let tags: Vec<&str> = out.stanzas.iter().map(|s| s.tag.as_str()).collect();
    assert_eq!(
        tags,
        [
            "grease-5a",
            "labels",
            "recipient-stanza",
            "grease-5a",
            "done"
        ]
    );
    assert_eq!(out.stanzas[0], grease_stanza());
}

#[test]
fn test_grease_answer_that_is_not_unsupported_is_fatal() {
    let mut input = wrap_input(&[recipient("envtest", 1)], 0);
    input.push(ok());
    let mut grease = ListGrease(VecDeque::from([Some(grease_stanza())]));
    let out = run_args(
        "envtest",
        &["--age-plugin=recipient-v1"],
        &input,
        &mut grease,
        &Env::default(),
        &|_| {},
    );
    assert_eq!(out.code, 1);
    assert_eq!(out.errors, "expected unsupported stanza, got \"ok\"");
}

#[test]
fn test_identity_v1_ok_gives_the_file_key_and_logs_add_identity() {
    let logs = LogDir::new();
    let input = unwrap_input(&identity("envtest", 1), "envtest", &[ok()]);
    let out = run_args(
        "envtest",
        &["--age-plugin=identity-v1"],
        &input,
        &mut ListGrease::none(),
        &logs.env(),
        &|_| {},
    );
    assert_eq!(out.code, 0, "{}", out.errors);
    assert_eq!(out.stanzas, [stanza("file-key", &["0"], &FILE_KEY), done()]);
    assert_eq!(logs.read("protocol.log"), "identity-v1 add-identity\n");
}

#[test]
fn test_identity_v1_incorrect_identity_gives_no_file_key() {
    let out = run_phase(
        "envtest",
        "identity-v1",
        &unwrap_input(&identity("envtest", 2), "envtest", &[]),
    );
    assert_eq!(out.code, 0, "{}", out.errors);
    assert_eq!(out.stanzas, [done()]);
}

#[test]
fn test_identity_v1_stanza_of_another_type_gives_no_file_key() {
    let out = run_phase(
        "envtest",
        "identity-v1",
        &unwrap_input(&identity("envtest", 1), "X25519", &[]),
    );
    assert_eq!(out.code, 0, "{}", out.errors);
    assert_eq!(out.stanzas, [done()]);
}

#[test]
fn test_identity_v1_fatal_sends_an_error_of_the_stanza() {
    let out = run_phase(
        "envtest",
        "identity-v1",
        &unwrap_input(&identity("envtest", 3), "envtest", &[ok()]),
    );
    assert_eq!(out.code, 0, "{}", out.errors);
    assert_eq!(
        out.stanzas,
        [
            stanza("error", &["stanza", "0", "0"], b"no card present"),
            done()
        ]
    );
}

#[test]
fn test_identity_v1_pin_asks_a_secret_and_unwraps_with_the_right_pin() {
    let answers = [stanza("ok", &[], PIN), ok()];
    let out = run_phase(
        "envtest",
        "identity-v1",
        &unwrap_input(&identity("envtest", 4), "envtest", &answers),
    );
    assert_eq!(out.code, 0, "{}", out.errors);
    assert_eq!(
        out.stanzas,
        [
            stanza("request-secret", &[], b"enter PIN"),
            stanza("file-key", &["0"], &FILE_KEY),
            done(),
        ]
    );
}

#[test]
fn test_identity_v1_pin_with_a_wrong_value_sends_invalid_pin() {
    let answers = [stanza("ok", &[], b"000000"), ok()];
    let out = run_phase(
        "envtest",
        "identity-v1",
        &unwrap_input(&identity("envtest", 4), "envtest", &answers),
    );
    assert_eq!(out.code, 0, "{}", out.errors);
    assert_eq!(
        out.stanzas[1],
        stanza("error", &["stanza", "0", "0"], b"invalid PIN")
    );
}

#[test]
fn test_identity_v1_pin_that_the_client_fails_sends_the_go_error() {
    let answers = [stanza("fail", &[], &[]), ok()];
    let out = run_phase(
        "envtest",
        "identity-v1",
        &unwrap_input(&identity("envtest", 4), "envtest", &answers),
    );
    assert_eq!(out.code, 0, "{}", out.errors);
    assert_eq!(
        out.stanzas[1],
        stanza(
            "error",
            &["stanza", "0", "0"],
            b"client failed to request value"
        )
    );
}

#[test]
fn test_identity_v1_pin_answer_with_no_body_breaks_with_exit_code_2() {
    let out = run_phase(
        "envtest",
        "identity-v1",
        &unwrap_input(&identity("envtest", 4), "envtest", &[ok()]),
    );
    assert_eq!(out.code, 2);
    assert_eq!(out.stanzas, [stanza("request-secret", &[], b"enter PIN")]);
}

#[test]
fn test_identity_v1_pin_answer_of_another_type_breaks_with_exit_code_2() {
    let answers = [stanza("unsupported", &[], &[])];
    let out = run_phase(
        "envtest",
        "identity-v1",
        &unwrap_input(&identity("envtest", 4), "envtest", &answers),
    );
    assert_eq!(out.code, 2);
}

#[test]
fn test_identity_v1_wrong_pin_asks_a_secret_then_sends_two_lines() {
    let answers = [stanza("ok", &[], PIN), ok()];
    let out = run_phase(
        "envtest",
        "identity-v1",
        &unwrap_input(&identity("envtest", 5), "envtest", &answers),
    );
    assert_eq!(out.code, 0, "{}", out.errors);
    assert_eq!(
        out.stanzas,
        [
            stanza("request-secret", &[], b"enter PIN"),
            stanza(
                "error",
                &["stanza", "0", "0"],
                b"incorrect PIN for this identity\n2 tries remaining"
            ),
            done(),
        ]
    );
}

#[test]
fn test_identity_v1_insert_forever_confirms_until_the_client_answers_no() {
    let answers = [
        stanza("ok", &["yes"], &[]),
        stanza("ok", &["yes"], &[]),
        stanza("ok", &["no"], &[]),
    ];
    let out = run_phase(
        "envtest",
        "identity-v1",
        &unwrap_input(&identity("envtest", 6), "envtest", &answers),
    );
    assert_eq!(out.code, 0, "{}", out.errors);
    let confirm = stanza("confirm", &["cGx1Z2dlZCBpbg", "c2tpcA"], b"insert the card");
    assert_eq!(
        out.stanzas,
        [confirm.clone(), confirm.clone(), confirm, done()]
    );
}

#[test]
fn test_identity_v1_insert_that_the_client_fails_sends_the_go_error() {
    let answers = [stanza("fail", &[], &[]), ok()];
    let out = run_phase(
        "envtest",
        "identity-v1",
        &unwrap_input(&identity("envtest", 6), "envtest", &answers),
    );
    assert_eq!(out.code, 0, "{}", out.errors);
    assert_eq!(
        out.stanzas[1],
        stanza(
            "error",
            &["stanza", "0", "0"],
            b"client failed to request confirmation"
        )
    );
}

#[test]
fn test_identity_v1_insert_answer_with_no_choice_breaks_with_exit_code_2() {
    let out = run_phase(
        "envtest",
        "identity-v1",
        &unwrap_input(&identity("envtest", 6), "envtest", &[ok()]),
    );
    assert_eq!(out.code, 2);
}

#[test]
fn test_identity_v1_slow_touch_waits_six_seconds_then_unwraps() {
    let waited = Cell::new(Duration::ZERO);
    let input = unwrap_input(&identity("envtest", 7), "envtest", &[ok()]);
    let out = run_args(
        "envtest",
        &["--age-plugin=identity-v1"],
        &input,
        &mut ListGrease::none(),
        &Env::default(),
        &|d| waited.set(waited.get() + d),
    );
    assert_eq!(out.code, 0, "{}", out.errors);
    assert_eq!(waited.get(), Duration::from_secs(6));
    assert_eq!(out.stanzas, [stanza("file-key", &["0"], &FILE_KEY), done()]);
}

// LateTouch: the first two unwraps that the count file counts give the
// file key at once. Each later unwrap waits six seconds, then gives it.
// With no count file, no unwrap waits.
#[test]
fn test_identity_v1_late_touch_waits_from_the_third_unwrap() {
    let logs = LogDir::new();
    let mut env = logs.env();
    env.unwraps = Some(logs.0.join("unwraps.log"));
    let input = unwrap_input(&identity("envtest", 11), "envtest", &[ok()]);
    let unwrap = |env: &Env| {
        let waited = Cell::new(Duration::ZERO);
        let out = run_args(
            "envtest",
            &["--age-plugin=identity-v1"],
            &input,
            &mut ListGrease::none(),
            env,
            &|d| waited.set(waited.get() + d),
        );
        assert_eq!(out.code, 0, "{}", out.errors);
        assert_eq!(out.stanzas, [stanza("file-key", &["0"], &FILE_KEY), done()]);
        waited.get()
    };
    let waits: Vec<Duration> = (0..4).map(|_| unwrap(&env)).collect();
    let six = Duration::from_secs(6);
    assert_eq!(waits, [Duration::ZERO, Duration::ZERO, six, six]);
    for _ in 0..3 {
        assert_eq!(unwrap(&Env::default()), Duration::ZERO);
    }
}

#[test]
fn test_identity_v1_debug_footer_sends_the_footer_and_the_token() {
    let out = run_phase(
        "envtest",
        "identity-v1",
        &unwrap_input(&identity("envtest", 9), "envtest", &[ok()]),
    );
    assert_eq!(out.code, 0, "{}", out.errors);
    let text = "incorrect PIN for this identity\n\n\
                [please report this bug at https://example.invalid/issues]\n\
                file-key=00envelope-secret-body";
    assert_eq!(
        out.stanzas,
        [
            stanza("error", &["stanza", "0", "0"], text.as_bytes()),
            done()
        ]
    );
}

#[test]
fn test_identity_v1_long_file_key_sends_17_bytes() {
    let out = run_phase(
        "envtest",
        "identity-v1",
        &unwrap_input(&identity("envtest", 10), "envtest", &[ok()]),
    );
    assert_eq!(out.code, 0, "{}", out.errors);
    let mut long = FILE_KEY.to_vec();
    long.push(0);
    assert_eq!(out.stanzas, [stanza("file-key", &["0"], &long), done()]);
}

#[test]
fn test_identity_v1_tries_the_next_identity_after_an_incorrect_one() {
    let logs = LogDir::new();
    let input = [
        stanza("add-identity", &[&identity("envtest", 2)], &[]),
        stanza("add-identity", &[&identity("envtest", 1)], &[]),
        stanza("recipient-stanza", &["0", "envtest"], &xor(&FILE_KEY)),
        done(),
        ok(),
    ];
    let out = run_args(
        "envtest",
        &["--age-plugin=identity-v1"],
        &input,
        &mut ListGrease::none(),
        &logs.env(),
        &|_| {},
    );
    assert_eq!(out.code, 0, "{}", out.errors);
    assert_eq!(out.stanzas, [stanza("file-key", &["0"], &FILE_KEY), done()]);
    assert_eq!(
        logs.read("protocol.log"),
        "identity-v1 add-identity\nidentity-v1 add-identity\n"
    );
}

#[test]
fn test_identity_v1_stops_at_the_first_error_of_a_file_and_goes_to_the_next_file() {
    let input = [
        stanza("add-identity", &[&identity("envtest", 3)], &[]),
        stanza("add-identity", &[&identity("envtest", 1)], &[]),
        stanza("recipient-stanza", &["0", "envtest"], &xor(&FILE_KEY)),
        stanza("recipient-stanza", &["1", "envtest"], &xor(b"second")),
        done(),
        ok(),
        ok(),
    ];
    let mut grease = ListGrease(VecDeque::from([None, Some(grease_stanza())]));
    let mut with_answer = input.to_vec();
    with_answer.insert(6, stanza("unsupported", &[], &[]));
    let out = run_args(
        "envtest",
        &["--age-plugin=identity-v1"],
        &with_answer,
        &mut grease,
        &Env::default(),
        &|_| {},
    );
    assert_eq!(out.code, 0, "{}", out.errors);
    let tags: Vec<(&str, Vec<String>)> = out
        .stanzas
        .iter()
        .map(|s| (s.tag.as_str(), s.args.clone()))
        .collect();
    assert_eq!(
        tags,
        [
            ("error", vec!["stanza".into(), "0".into(), "0".into()]),
            ("grease-5a", vec!["7".into()]),
            ("error", vec!["stanza".into(), "1".into(), "0".into()]),
            ("done", vec![]),
        ]
    );
}

#[test]
fn test_identity_v1_groups_the_stanzas_of_one_index_into_one_file() {
    let input = [
        stanza("add-identity", &[&identity("envtest", 1)], &[]),
        stanza("recipient-stanza", &["0", "X25519", "arg"], b"x"),
        stanza("recipient-stanza", &["0", "envtest"], &xor(&FILE_KEY)),
        done(),
        ok(),
    ];
    let out = run_phase("envtest", "identity-v1", &input);
    assert_eq!(out.code, 0, "{}", out.errors);
    assert_eq!(out.stanzas, [stanza("file-key", &["0"], &FILE_KEY), done()]);
}

#[test]
fn test_identity_v1_identity_of_another_plugin_gives_an_identity_error() {
    let logs = LogDir::new();
    let out = run_logged(
        "envtest",
        "identity-v1",
        &unwrap_input(&identity("other", 1), "envtest", &[ok()]),
        &logs,
    );
    assert_eq!(out.code, 3);
    assert_eq!(
        out.stanzas,
        [stanza(
            "error",
            &["identity", "0"],
            b"unsupported plugin name: \"other\""
        )]
    );
    // Go logs a command only after the name matches.
    assert_eq!(logs.read("protocol.log"), "");
}

#[test]
fn test_identity_v1_bad_identity_string_gives_an_identity_error() {
    let out = run_phase(
        "envtest",
        "identity-v1",
        &unwrap_input("AGE-PLUGIN-BAD", "envtest", &[ok()]),
    );
    assert_eq!(out.code, 3);
    assert_eq!(out.stanzas[0].args, ["identity", "0"]);
}

#[test]
fn test_identity_v1_fatal_errors_have_the_go_texts() {
    let id = identity("envtest", 1);
    let add = stanza("add-identity", &[&id], &[]);
    let file = |index: &str| stanza("recipient-stanza", &[index, "envtest"], b"x");
    let cases: Vec<(Vec<Stanza>, u8, &str)> = vec![
        (vec![file("0"), done()], 1, "no identities provided"),
        (vec![add.clone(), done()], 1, "no stanzas provided"),
        (
            vec![stanza("recipient-stanza", &["0"], &[])],
            1,
            "recipient-stanza stanza has 1 arguments, want >=2",
        ),
        (
            vec![file("x")],
            1,
            "failed to parse recipient-stanza stanza argument: strconv.Atoi: parsing \"x\": invalid syntax",
        ),
        (
            vec![file("99999999999999999999")],
            1,
            "failed to parse recipient-stanza stanza argument: strconv.Atoi: parsing \"99999999999999999999\": value out of range",
        ),
        (
            vec![file("2")],
            1,
            "unexpected file index 2, previous was -1",
        ),
        (
            vec![file("0"), file("2")],
            1,
            "unexpected file index 2, previous was 0",
        ),
        (
            vec![file("-1")],
            2,
            "panic: runtime error: index out of range [-1]",
        ),
        (
            vec![stanza("add-identity", &[], &[])],
            1,
            "add-identity stanza has 0 arguments, want 1",
        ),
    ];
    for (input, code, text) in cases {
        let out = run_phase("envtest", "identity-v1", &input);
        assert_eq!((out.code, out.errors.as_str()), (code, text));
        assert!(out.output.is_empty(), "{text}");
    }
}

#[test]
fn test_identity_v1_file_key_answer_that_is_not_ok_is_fatal() {
    let input = unwrap_input(
        &identity("envtest", 1),
        "envtest",
        &[stanza("fail", &[], &[])],
    );
    let out = run_phase("envtest", "identity-v1", &input);
    assert_eq!(out.code, 1);
    assert_eq!(out.errors, "expected OK stanza, got \"fail\"");
}

#[test]
fn test_envgarbage_exits_9_in_identity_v1_and_writes_garbage_otherwise() {
    let out = run_phase("envgarbage", "identity-v1", &[]);
    assert_eq!(out.code, 9);
    assert!(out.output.is_empty());

    let out = run_phase("envgarbage", "recipient-v1", &[]);
    assert_eq!(out.code, 0);
    assert_eq!(out.output, b"this is not the age plugin protocol\n");
}

/// The Go client writes its full first phase before it reads. Thus,
/// `envgarbage` reads the stanzas until `done`, and the client sees the end
/// of the output and no broken pipe.
#[test]
fn test_envgarbage_reads_until_done_then_exits_9_in_identity_v1() {
    let first = script(&[
        stanza("add-identity", &[&identity("envgarbage", 1)], &[]),
        stanza("grease-client", &[], b"grease"),
        done(),
    ]);
    let mut input = first.clone();
    input.extend(script(&[ok()]));
    let mut input = Cursor::new(input);
    let mut output = Vec::new();
    let code = run_with(
        &[
            OsString::from("/plugins/age-plugin-envgarbage"),
            OsString::from("--age-plugin=identity-v1"),
        ],
        &Env::default(),
        &mut input,
        &mut output,
        Vec::new(),
        &mut ListGrease::none(),
        &|_| {},
    );
    assert_eq!(code, 9);
    assert!(output.is_empty());
    assert_eq!(input.position(), first.len() as u64);
}

#[test]
fn test_envgarbage_exits_9_at_the_end_of_the_input_in_identity_v1() {
    let first = script(&[stanza("add-identity", &[&identity("envgarbage", 1)], &[])]);
    let mut input = Cursor::new(first.clone());
    let code = run_with(
        &[
            OsString::from("/plugins/age-plugin-envgarbage"),
            OsString::from("--age-plugin=identity-v1"),
        ],
        &Env::default(),
        &mut input,
        Vec::new(),
        Vec::new(),
        &mut ListGrease::none(),
        &|_| {},
    );
    assert_eq!(code, 9);
    assert_eq!(input.position(), first.len() as u64);
}

#[test]
fn test_unknown_state_machine_exits_4() {
    let out = run_phase("envtest", "nosuch-v1", &[]);
    assert_eq!(out.code, 4);
    assert_eq!(out.errors, "unknown state machine \"nosuch-v1\"");
}

#[test]
fn test_state_machine_parses_the_go_flag_forms() {
    let parse = |args: &[&str]| {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        state_machine(&args).map_err(|(code, _)| code)
    };
    assert_eq!(
        parse(&["--age-plugin=identity-v1"]),
        Ok("identity-v1".into())
    );
    assert_eq!(
        parse(&["-age-plugin=identity-v1"]),
        Ok("identity-v1".into())
    );
    assert_eq!(
        parse(&["-age-plugin", "recipient-v1"]),
        Ok("recipient-v1".into())
    );
    assert_eq!(parse(&["--age-plugin", "x", "rest"]), Ok("x".into()));
    assert_eq!(parse(&["rest", "--age-plugin=x"]), Ok(String::new()));
    assert_eq!(parse(&["--", "--age-plugin=x"]), Ok(String::new()));
    assert_eq!(parse(&[]), Ok(String::new()));
    assert_eq!(parse(&["--age-plugin"]), Err(2));
    assert_eq!(parse(&["--nosuch"]), Err(2));
    assert_eq!(parse(&["---age-plugin=x"]), Err(2));
    assert_eq!(parse(&["-h"]), Err(0));
}

#[test]
fn test_protocol_log_has_no_state_without_the_long_flag() {
    let logs = LogDir::new();
    let input = unwrap_input(&identity("envtest", 1), "envtest", &[ok()]);
    let out = run_args(
        "envtest",
        &["-age-plugin=identity-v1"],
        &input,
        &mut ListGrease::none(),
        &logs.env(),
        &|_| {},
    );
    assert_eq!(out.code, 0, "{}", out.errors);
    assert_eq!(logs.read("protocol.log"), "add-identity\n");
}

#[test]
fn test_start_logs_the_path_and_the_pid() {
    let logs = LogDir::new();
    let out = run_args(
        "envgarbage",
        &["--age-plugin=identity-v1"],
        &[],
        &mut ListGrease::none(),
        &logs.env(),
        &|_| {},
    );
    assert_eq!(out.code, 9);
    assert_eq!(
        logs.read("invocations.log"),
        "/plugins/age-plugin-envgarbage\n"
    );
    assert_eq!(logs.read("pids.log"), "4242\n");
    assert_eq!(logs.read("protocol.log"), "");
}

#[test]
fn test_start_logs_no_pid_without_the_invocation_log() {
    let logs = LogDir::new();
    let mut env = logs.env();
    env.invocations = None;
    run_args(
        "envgarbage",
        &["--age-plugin=identity-v1"],
        &[],
        &mut ListGrease::none(),
        &env,
        &|_| {},
    );
    assert_eq!(logs.read("pids.log"), "");
}

#[test]
fn test_file_name_that_is_not_a_plugin_name_exits_1() {
    let logs = LogDir::new();
    let mut errors = Vec::new();
    for argv0 in ["/bin/envtest", "/plugins/age-plugin-"] {
        let code = run_with(
            &[OsString::from(argv0)],
            &logs.env(),
            Cursor::new(Vec::new()),
            Vec::new(),
            &mut errors,
            &mut ListGrease::none(),
            &|_| {},
        );
        assert_eq!(code, 1, "{argv0}");
    }
    let code = run_with(
        &[],
        &logs.env(),
        Cursor::new(Vec::new()),
        Vec::new(),
        &mut errors,
        &mut ListGrease::none(),
        &|_| {},
    );
    assert_eq!(code, 1);
    // Go records the start of age-plugin- with no name, but not the start
    // of a binary with another name.
    assert_eq!(logs.read("invocations.log"), "/plugins/age-plugin-\n");
}

#[test]
fn test_random_grease_follows_the_go_shape() {
    let mut grease = RandomGrease::new();
    let mut none = 0;
    let mut bodies = 0;
    for _ in 0..600 {
        let Some(s) = grease.next() else {
            none += 1;
            continue;
        };
        let hex = s.tag.strip_prefix("grease-").expect("the grease prefix");
        assert!(u64::from_str_radix(hex, 16).is_ok(), "{}", s.tag);
        assert!(s.args.len() <= 2, "{:?}", s.args);
        for arg in &s.args {
            assert!(arg.parse::<u8>().is_ok_and(|n| n < 100), "{arg}");
        }
        assert!(s.body.len() < 100);
        if !s.body.is_empty() {
            bodies += 1;
        }
    }
    // One time in three gives no grease, and one time in two a body.
    assert!((120..280).contains(&none), "{none}");
    assert!((100..300).contains(&bodies), "{bodies}");
}

#[test]
fn test_quote_escapes_as_go_does_for_ascii() {
    assert_eq!(quote("a\"b\\c"), "\"a\\\"b\\\\c\"");
    assert_eq!(quote("\n\r\t\u{1}"), "\"\\n\\r\\t\\x01\"");
    assert_eq!(quote_list(&[]), "[]");
    assert_eq!(quote_list(&["a", "b"]), "[\"a\" \"b\"]");
}
