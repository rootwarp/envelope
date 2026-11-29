//! The ported cases of `set_mac_test.go` with a bundle of plugin
//! identities. Each plugin runs in the in-memory fake of the recipient
//! tests. The interaction counter of the set counts the plugin attempts,
//! and the log of the fake counts the starts of each plugin, as the Go
//! tests count the invocations of the fake plugin.
//!
//! The memo of the pin lives in the set (`Set::pin_mac_key`): the first
//! `key_for` of the pin source unwraps the pin, and each later call of the
//! same set gives the kept key or the kept error.
//!
//! Go `TestZeroDropsMemoizedKey` has no port: the set has no `Zero`. The
//! memo is a field of the set, and it is cleared when the set is dropped.
//! `test_the_memo_of_a_plugin_pin_belongs_to_one_set` shows that a new set
//! unwraps the pin again. Go `TestKeyForClearsSeed` and
//! `TestKeyForClearsSeedOnCorrupt` have no port either: the set has no seed
//! hook, and the seed is a `Seed` that clears on drop on each path.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use super::*;
use crate::bundle::{Bundle, new_bundle};
use crate::mac::derive_pin_mac_key;
use crate::recipients::new_recipient_set;
use crate::recipients::tests::fake::{
    FATAL, FakeTransport, INCORRECT, OK, fake_identity, fake_recipient,
};
use crate::terminal::tests::{Recording, counting_source};

/// A new X25519 identity line, made at run time.
fn native_line() -> String {
    envelope_age::x25519::Identity::generate()
        .expect("generate")
        .to_identity_string()
        .expose()
        .to_string()
}

/// A bundle of one plugin identity line of the fake plugin `envtest` for
/// each mode of `modes`. The pin is wrapped to the recipient of the fake in
/// the mode OK. Go `mustWrittenPluginBundle`.
fn plugin_bundle(modes: &[u8]) -> Bundle {
    let wrap = FakeTransport::default();
    let recipients = crate::parse_recipients(&[fake_recipient_ok()], &wrap.arc()).expect("the set");
    let lines: Vec<String> = modes
        .iter()
        .map(|&mode| fake_identity("envtest", mode))
        .collect();
    new_bundle(&lines, &recipients).expect("the bundle")
}

/// The recipient of the fake plugin `envtest` in the mode OK.
fn fake_recipient_ok() -> String {
    fake_recipient("envtest", OK)
}

/// Writes `bundle` as the file `name` in `dir`.
fn write_bundle(dir: &TempDir, name: &str, bundle: &Bundle) -> PathBuf {
    dir.write(name, bundle.marshal().expose())
}

/// The set of `paths` with the transport `fake` and a recording terminal.
/// Gives the set and the terminal.
fn plugin_set(paths: &[PathBuf], fake: &FakeTransport) -> (Set, Arc<Recording>) {
    let terminal = Arc::new(Recording::default());
    let (source, _) = counting_source(Some(Arc::clone(&terminal)));
    let set = Set::load(paths, no_cancel())
        .expect("load")
        .with_transport(fake.arc())
        .with_terminal(source);
    (set, terminal)
}

/// The lower-case hex text of `bytes`.
fn lower_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Asserts that no secret of `secrets` is in a text of `texts`, as bytes or
/// as hex. Go `assertNoSecrets`.
#[track_caller]
fn assert_no_secrets(texts: &[String], secrets: &[&[u8]]) {
    for secret in secrets {
        let hex = lower_hex(secret);
        for text in texts {
            let bytes = text.as_bytes();
            assert!(
                !bytes.windows(secret.len()).any(|w| w == *secret),
                "a text holds a secret"
            );
            assert!(!text.contains(&hex), "a text holds a secret as hex");
        }
    }
}

// TestKeyIDForStartsNoPlugin: the key id of the pin is the recorded id. The
// load and each key_id_for start no plugin and count no interaction, also
// for a plugin identity that would fail.
#[test]
fn test_key_id_for_starts_no_plugin() {
    let dir = TempDir::new();
    let native = identity(&native_line());
    let recipients = new_recipient_set(&native).expect("the set");
    let line = fake_identity("envtest", FATAL);
    let bundle = new_bundle(&[line.as_str()], &recipients).expect("the bundle");
    let fake = FakeTransport::default();
    let (set, terminal) = plugin_set(&[write_bundle(&dir, "bundle.txt", &bundle)], &fake);
    assert_eq!(set.interactions(), 0, "the load starts no plugin");
    for _ in 0..2 {
        assert_eq!(set.key_id_for(2, 1).expect("v2"), bundle.mac_key_id());
        assert_eq!(set.key_id_for(1, 0).expect("v1"), Vec::<u8>::new());
        let keys = set.manifest_keys();
        assert_eq!(keys.key_id_for(2, 1).expect("v2"), bundle.mac_key_id());
    }
    assert_eq!(set.interactions(), 0);
    assert!(fake.log().spawns.is_empty(), "a plugin started");
    assert!(terminal.out().is_empty(), "the terminal has text");
}

// TestKeyForV1ZeroInteractionsWithBundle: a native identity and a bundle of
// a plugin identity. The v1 key is the key of the native identity, and no
// plugin starts.
#[test]
fn test_key_for_v1_with_a_plugin_bundle_starts_no_plugin() {
    let dir = TempDir::new();
    let native = native_line();
    let native_path = dir.write("native.txt", format!("{native}\n").as_bytes());
    let bundle = plugin_bundle(&[OK]);
    let fake = FakeTransport::default();
    let (set, terminal) = plugin_set(
        &[native_path, write_bundle(&dir, "bundle.txt", &bundle)],
        &fake,
    );
    assert!(set.has_pin());
    let got = set.key_for(1, 0).expect("the v1 key");
    let want = identity(&native).manifest_mac_key().expect("the key");
    assert_eq!(got.as_bytes(), want.as_bytes());
    assert_eq!(set.interactions(), 0);
    assert!(fake.log().spawns.is_empty(), "a plugin started");
    assert_no_secrets(&[terminal.out()], &[want.as_bytes()]);
}

// TestKeyForPinP1Memoized: the first key_for of the pin starts the plugin
// one time. The second call gives the same key and starts no plugin. The
// key is HKDF-SHA256 of the seed in the pin.
#[test]
fn test_key_for_pin_p1_is_memoized() {
    let dir = TempDir::new();
    let bundle = plugin_bundle(&[OK]);
    let fake = FakeTransport::default();
    let (set, terminal) = plugin_set(&[write_bundle(&dir, "bundle.txt", &bundle)], &fake);
    let got = set.key_for(2, 1).expect("the pin key");
    assert_eq!(set.interactions(), 1, "the first call");
    assert_eq!(fake.unwraps(), 1);
    let again = set.manifest_keys().key_for(2, 1).expect("the kept key");
    assert_eq!(set.interactions(), 1, "the repeat starts no plugin");
    assert_eq!(fake.unwraps(), 1);
    assert_eq!(again.as_bytes(), got.as_bytes());

    let (seed, _) = set.decrypt_bytes(bundle.pin()).expect("the pin opens");
    let seed: &[u8; 32] = seed.expose().as_slice().try_into().expect("32 bytes");
    let want = derive_pin_mac_key(seed);
    assert_eq!(got.as_bytes(), want.as_bytes(), "HKDF of the seed");
    assert_eq!(set.interactions(), 2, "the decrypt of the test");
    assert_no_secrets(&[terminal.out()], &[seed, want.as_bytes()]);
}

// TestKeyForPinP2FirstRejectedMemoized: the first identity finds no stanza
// and the second unwraps. The first call costs two interactions. The second
// call gives the same key and costs none.
#[test]
fn test_key_for_pin_p2_first_rejected_is_memoized() {
    let dir = TempDir::new();
    let bundle = plugin_bundle(&[INCORRECT, OK]);
    let fake = FakeTransport::default();
    let (set, terminal) = plugin_set(&[write_bundle(&dir, "bundle.txt", &bundle)], &fake);
    assert_eq!(set.identities().len(), 2);
    let got = set.key_for(2, 1).expect("the pin key");
    assert_eq!(set.interactions(), 2, "the first call");
    let again = set.key_for(2, 1).expect("the kept key");
    assert_eq!(set.interactions(), 2, "the repeat");
    assert_eq!(fake.unwraps(), 2);
    assert_eq!(again.as_bytes(), got.as_bytes());
    assert_no_secrets(&[terminal.out()], &[got.as_bytes()]);
}

// TestSameIDBundlesFirstWins: two copies of one plugin bundle are one pin.
// The pin is unwrapped one time, and the key id is the recorded id.
#[test]
fn test_bundles_of_one_key_id_start_the_plugin_one_time() {
    let dir = TempDir::new();
    let bundle = plugin_bundle(&[OK]);
    let fake = FakeTransport::default();
    let (set, _) = plugin_set(
        &[
            write_bundle(&dir, "1.txt", &bundle),
            write_bundle(&dir, "2.txt", &bundle),
        ],
        &fake,
    );
    assert_eq!(set.identities().len(), 2);
    set.key_for(2, 1).expect("the pin key");
    set.key_for(2, 1).expect("the kept key");
    assert_eq!(set.interactions(), 1);
    assert_eq!(fake.unwraps(), 1);
    assert_eq!(set.key_id_for(2, 1).expect("id"), bundle.mac_key_id());
}

// TestDifferentIDBundlesErrAmbiguousPin and TestNoPinErrNoPin, with plugin
// identities: the refusal comes before the unwrap, so no plugin starts.
#[test]
fn test_ambiguous_and_missing_pins_start_no_plugin() {
    let dir = TempDir::new();
    let fake = FakeTransport::default();
    let (set, _) = plugin_set(
        &[
            write_bundle(&dir, "1.txt", &plugin_bundle(&[OK])),
            write_bundle(&dir, "2.txt", &plugin_bundle(&[OK])),
        ],
        &fake,
    );
    for _ in 0..2 {
        let error = set.key_id_for(2, 1).expect_err("ambiguous");
        assert!(matches!(error, Error::AmbiguousPin), "{error:?}");
        let error = set.key_for(2, 1).expect_err("ambiguous");
        assert!(matches!(error, Error::AmbiguousPin), "{error:?}");
    }
    assert_eq!(set.interactions(), 0);

    let stub = dir.write(
        "stub.txt",
        format!("{}\n", fake_identity("envtest", OK)).as_bytes(),
    );
    let (set, _) = plugin_set(&[stub], &fake);
    assert!(!set.has_pin());
    let error = set.key_id_for(2, 1).expect_err("no pin");
    assert!(matches!(error, Error::NoPin), "{error:?}");
    let error = set.key_for(2, 1).expect_err("no pin");
    assert!(matches!(error, Error::NoPin), "{error:?}");
    assert_eq!(set.interactions(), 0);
    assert!(fake.log().spawns.is_empty(), "a plugin started");
}

// TestTamperedSeedErrPinCorrupt, with a plugin identity: the plugin unwraps
// a seed of another key id. The failure is kept for the set, so the second
// call gives the same error and starts no plugin.
#[test]
fn test_tampered_seed_of_a_plugin_pin_is_kept_for_the_set() {
    let dir = TempDir::new();
    let bundle = plugin_bundle(&[OK]);
    let wrap = FakeTransport::default();
    let pin = crate::parse_recipients(&[fake_recipient_ok()], &wrap.arc())
        .expect("the set")
        .encrypt_bytes(&[0xab; 32])
        .expect("the pin");
    let text = String::from_utf8(bundle.marshal().expose().to_vec()).expect("UTF-8");
    let old = text
        .lines()
        .find(|line| line.starts_with("# envelope-pin: "))
        .expect("a pin line")
        .to_owned();
    let new = format!("# envelope-pin: {}", STANDARD.encode(pin));
    let path = dir.write("bundle.txt", text.replace(&old, &new).as_bytes());
    let fake = FakeTransport::default();
    let (set, _) = plugin_set(&[path], &fake);
    for _ in 0..2 {
        let error = set.key_for(2, 1).expect_err("corrupt");
        assert!(matches!(error, Error::PinCorrupt(None)), "{error:?}");
        assert_eq!(error.to_string(), "identity bundle pin is corrupt");
    }
    assert_eq!(set.interactions(), 1, "the failure is kept");
    assert_eq!(fake.unwraps(), 1);
}

// TestUnknownMACSourceNoPlugin, with a plugin bundle: each other pair is
// unsupported, and no pair starts a plugin.
#[test]
fn test_unknown_pairs_with_a_plugin_bundle_start_no_plugin() {
    let dir = TempDir::new();
    let fake = FakeTransport::default();
    let (set, _) = plugin_set(
        &[write_bundle(&dir, "bundle.txt", &plugin_bundle(&[OK]))],
        &fake,
    );
    for (version, source) in [(2, 0), (1, 1), (3, 0), (2, 2)] {
        let error = set.key_id_for(version, source).expect_err("unsupported");
        assert!(matches!(error, Error::MacSourceUnsupported), "{error:?}");
        let error = set.key_for(version, source).expect_err("unsupported");
        assert!(matches!(error, Error::MacSourceUnsupported), "{error:?}");
    }
    assert_eq!(set.interactions(), 0);
    assert!(fake.log().spawns.is_empty(), "a plugin started");
}

// TestMemoizationIsPerSet and the Rust form of TestZeroDropsMemoizedKey:
// the memo belongs to one set. A second set of the same file unwraps the
// pin again, also after the first set is dropped.
#[test]
fn test_the_memo_of_a_plugin_pin_belongs_to_one_set() {
    let dir = TempDir::new();
    let path = write_bundle(&dir, "bundle.txt", &plugin_bundle(&[OK]));
    let fake = FakeTransport::default();
    let (a, _) = plugin_set(std::slice::from_ref(&path), &fake);
    let (c, _) = plugin_set(std::slice::from_ref(&path), &fake);
    let key_a = a.key_for(2, 1).expect("a");
    assert_eq!((a.interactions(), c.interactions()), (1, 0));
    let key_c = c.key_for(2, 1).expect("c");
    assert_eq!(c.interactions(), 1);
    assert_eq!(key_a.as_bytes(), key_c.as_bytes());
    drop(a);
    let (d, _) = plugin_set(&[path], &fake);
    d.key_for(2, 1).expect("d");
    assert_eq!(d.interactions(), 1, "a new set unwraps again");
    assert_eq!(fake.unwraps(), 3);
}
