//! The ported cases of `clientui_test.go` that answer a confirmation of the
//! plugin, through the set and the UI on the terminal. Each plugin runs in
//! the in-memory fake of `recipients::tests::fake`. The fake asks to insert
//! the card in the modes [`INSERT_FOREVER`] and [`INSERT_THEN_KEY`].
//!
//! Only [`test_insert_forever`] pauses for the real back-off. Each other
//! test gives the set a pause that records the durations.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::*;
use crate::clientui::{INSERT_RETRY_DELAY, INSERT_ROUND_CAP};
use crate::recipients::tests::fake::{
    FakeTransport, INCORRECT, INSERT_FOREVER, INSERT_PROMPT, INSERT_THEN_KEY, OK, PIN, PIN_MODE,
    fake_identity, fake_recipient,
};
use crate::terminal::tests::{Recording, counting_source};

/// The plaintext of each test file. Go `uiPlain`.
const PLAIN: &[u8] = b"client-ui-fixture";

/// The notice of the confirmation when more identities are untried.
const SKIP_LINE: &str = "insert the card (plugged in / skip)";

/// Encrypts [`PLAIN`] to the fake recipient of `envtest`.
fn encrypt() -> Vec<u8> {
    let fake = FakeTransport::default();
    crate::parse_recipients(&[fake_recipient("envtest", OK)], &fake.arc())
        .expect("the recipient")
        .encrypt_bytes(PLAIN)
        .expect("the encrypt")
}

/// A set of the fake plugin `envtest`, one identity file for each mode in
/// order, on `terminal`.
struct Case {
    set: Set,
    fake: FakeTransport,
    terminal: Arc<Recording>,
    paths: Vec<PathBuf>,
    _dir: TempDir,
}

impl Case {
    /// The set of `modes`, whose terminal gives `replies` to the reads.
    /// The back-off of the set is a real sleep.
    fn new(modes: &[u8], replies: &[&str]) -> Case {
        let dir = TempDir::new();
        let paths: Vec<PathBuf> = modes
            .iter()
            .enumerate()
            .map(|(i, &mode)| {
                let body = format!("{}\n", fake_identity("envtest", mode));
                dir.write(&format!("id-{i}.txt"), body.as_bytes())
            })
            .collect();
        let fake = FakeTransport::default();
        let terminal = Arc::new(Recording::with_replies(replies));
        let (source, _) = counting_source(Some(Arc::clone(&terminal)));
        let set = Set::load(&paths, no_cancel())
            .expect("load")
            .with_transport(fake.arc())
            .with_terminal(source);
        Case {
            set,
            fake,
            terminal,
            paths,
            _dir: dir,
        }
    }

    /// [`Case::new`] with a pause that records each duration.
    fn recorded(modes: &[u8], replies: &[&str]) -> (Case, Arc<Mutex<Vec<Duration>>>) {
        let mut case = Case::new(modes, replies);
        let pauses = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&pauses);
        case.set = case.set.with_pause(Arc::new(move |duration| {
            seen.lock().expect("the lock").push(duration);
        }));
        (case, pauses)
    }

    /// The number of answers `ok` of the client for each start of the
    /// plugin: the answers to the confirmations and to a file key.
    fn answers(&self) -> Vec<usize> {
        self.fake
            .log()
            .commands
            .iter()
            .map(|commands| commands.iter().filter(|tag| *tag == "ok").count())
            .collect()
    }
}

fn is_insert_rounds(error: &Error) -> bool {
    matches!(error, Error::InsertRounds { name } if name == "envtest")
}

fn is_no_match(error: &Error) -> bool {
    matches!(error, Error::PluginNoMatch { name } if name == "envtest")
}

/// The text of a plugin that found no stanza and of the insert cap, for
/// the plugin `envtest`.
const NO_MATCH: &str = "envtest plugin: incorrect identity for recipient block";
const GAVE_UP: &str = "gave up waiting for age-plugin-envtest after 3 attempts";

// Go TestClientUIInsertForever: the last identity answers yes three times,
// with a real pause of one second before rounds 2 and 3, and then no. The
// error is the diagnosis of the plugin, which found no file key after the
// no, joined with the insert cap. The terminal shows the prompt three
// times, with no offer to skip, and the plugin gets four answers.
#[test]
fn test_insert_forever() {
    let case = Case::new(&[INSERT_FOREVER], &[]);
    let start = Instant::now();
    let error = case.set.decrypt_bytes(&encrypt()).expect_err("the cap");
    let elapsed = start.elapsed();
    assert!(
        elapsed >= INSERT_RETRY_DELAY * 2,
        "rounds 2 and 3 were immediate: {elapsed:?}"
    );
    assert!(error.any(&is_insert_rounds), "{error:?}");
    assert!(error.any(&is_no_match), "{error:?}");
    assert_eq!(error.to_string(), format!("{NO_MATCH}\n{GAVE_UP}"));
    assert_eq!(case.terminal.lines(), vec![INSERT_PROMPT; INSERT_ROUND_CAP]);
    assert!(
        case.terminal
            .lines()
            .iter()
            .all(|line| !line.to_lowercase().contains("skip"))
    );
    assert_eq!(case.answers(), [INSERT_ROUND_CAP + 1]);
    assert_eq!(case.set.interactions(), 1);
    assert_eq!(case.terminal.reads(), 0);
}

// Go TestClientUIInsertForeverThenOK: the cap of one attempt does not carry
// into the next attempt. Each decrypt of the set is a new attempt, so each
// one answers yes three times again, with the same pauses. A cap answer is
// no, not fail, so the plugin gives no error of its own.
#[test]
fn test_insert_forever_then_ok() {
    let (case, pauses) = Case::recorded(&[INSERT_FOREVER], &[]);
    for _ in 0..2 {
        let error = case.set.decrypt_bytes(&encrypt()).expect_err("the cap");
        assert_eq!(error.to_string(), format!("{NO_MATCH}\n{GAVE_UP}"));
    }
    assert_eq!(case.answers(), [4, 4]);
    assert_eq!(case.terminal.lines(), vec![INSERT_PROMPT; 6]);
    assert_eq!(
        *pauses.lock().expect("the lock"),
        vec![INSERT_RETRY_DELAY; 4]
    );

    // The same set shape with an OK plugin decrypts with no confirmation.
    let (case, pauses) = Case::recorded(&[OK], &[]);
    let (plain, _) = case.set.decrypt_bytes(&encrypt()).expect("decrypt");
    assert_eq!(plain.expose(), PLAIN);
    assert!(case.terminal.lines().is_empty());
    assert!(pauses.lock().expect("the lock").is_empty());
}

// Go TestClientUIMoreUntriedOffersSkip: with an identity after it, the
// first identity offers the skip and gets no at once. Its error is the
// plugin diagnosis with no insert cap, and the next identity is tried.
#[test]
fn test_more_untried_offers_skip() {
    let (case, pauses) = Case::recorded(&[INSERT_FOREVER, INCORRECT], &[]);
    let error = case.set.decrypt_bytes(&encrypt()).expect_err("no match");
    assert!(!error.any(&is_insert_rounds), "skip answered no at the cap");
    assert_eq!(error.to_string(), format!("{NO_MATCH}\n{NO_MATCH}"));
    assert_eq!(case.terminal.lines(), [SKIP_LINE]);
    assert_eq!(case.answers(), [1, 0]);
    assert!(pauses.lock().expect("the lock").is_empty());
}

// The acceptance criterion: an absent key never blocks a present one. The
// first identity is absent (it asks to insert the card forever), and the
// second is OK. The run decrypts with the second identity, the first gets
// one skip, and no value is asked on the terminal.
#[test]
fn test_absent_key_never_blocks_a_present_one() {
    let (case, pauses) = Case::recorded(&[INSERT_FOREVER, OK], &[]);
    let (plain, opener) = case.set.decrypt_bytes(&encrypt()).expect("decrypt");
    assert_eq!(plain.expose(), PLAIN);
    assert_eq!(opener.source(), Some(case.paths[1].as_path()));
    assert_eq!(case.terminal.lines(), [SKIP_LINE]);
    assert_eq!(case.terminal.reads(), 0);
    assert_eq!(case.set.interactions(), 2);
    assert!(pauses.lock().expect("the lock").is_empty());
}

// The absent key asks for no PIN: the PIN of the second identity is the
// only value that the terminal reads.
#[test]
fn test_absent_key_asks_for_no_pin() {
    let (case, _) = Case::recorded(&[INSERT_FOREVER, PIN_MODE], &[PIN]);
    let (plain, _) = case.set.decrypt_bytes(&encrypt()).expect("decrypt");
    assert_eq!(plain.expose(), PLAIN);
    assert_eq!(case.terminal.prompts(), [("enter PIN".to_owned(), true)]);
    assert_eq!(case.terminal.lines(), [SKIP_LINE]);
}

// Each attempt with an identity after it offers the skip, and the last one
// waits. Here the second of three identities also skips, and the third
// reaches the cap.
#[test]
fn test_only_the_last_identity_waits() {
    let (case, pauses) = Case::recorded(&[INSERT_FOREVER, INSERT_FOREVER, INSERT_FOREVER], &[]);
    let error = case.set.decrypt_bytes(&encrypt()).expect_err("the cap");
    assert_eq!(
        error.to_string(),
        format!("{NO_MATCH}\n{NO_MATCH}\n{NO_MATCH}\n{GAVE_UP}")
    );
    let mut want = vec![SKIP_LINE; 2];
    want.extend([INSERT_PROMPT; INSERT_ROUND_CAP]);
    assert_eq!(case.terminal.lines(), want);
    assert_eq!(case.answers(), [1, 1, 4]);
    assert_eq!(pauses.lock().expect("the lock").len(), 2);
}

// Go eachIdentity joins the cap error also into an attempt that gave a
// file key after the cap: the attempt fails with the cap error alone.
#[test]
fn test_file_key_after_the_cap_is_the_cap_error() {
    let (case, _) = Case::recorded(&[INSERT_THEN_KEY], &[]);
    let error = case.set.decrypt_bytes(&encrypt()).expect_err("the cap");
    assert_eq!(error.to_string(), GAVE_UP);
    assert!(error.any(&is_insert_rounds), "{error:?}");
    // Four answers to the confirmations, and the answer to the file key.
    assert_eq!(case.answers(), [5]);

    // With an identity after it, the same plugin gets the skip, and its
    // file key opens the file.
    let (case, _) = Case::recorded(&[INSERT_THEN_KEY, INCORRECT], &[]);
    let (plain, opener) = case.set.decrypt_bytes(&encrypt()).expect("decrypt");
    assert_eq!(plain.expose(), PLAIN);
    assert_eq!(opener.source(), Some(case.paths[0].as_path()));
}
