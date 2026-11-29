//! The ported cases of `bundle_test.go` that need a plugin. Each plugin
//! runs in the in-memory fake of the recipient tests, with the modes of the
//! Go fake plugin.
//!
//! Go `TestNewBundleNoRecipient` is `test_new_bundle_with_no_recipient_is_refused`
//! of the parent module, with the plugin line of the Go fixture: the check
//! of the empty set starts no plugin.

use envelope_age::plugin::{encode_identity, parse_identity};

use super::*;
use crate::recipients::tests::fake::{
    FakeTransport, INCORRECT, OK, PIN_MODE, fake_identity, fake_recipient,
};
use crate::terminal::tests::{Recording, counting_source};

/// A bundle of the fake plugin `envtest` in the mode OK, wrapped to its
/// recipient. Go `mustPluginBundle`.
fn plugin_bundle() -> Bundle {
    let wrap = FakeTransport::default();
    let recipients =
        crate::parse_recipients(&[fake_recipient("envtest", OK)], &wrap.arc()).expect("the set");
    new_bundle(&[fake_identity("envtest", OK)], &recipients).expect("the bundle")
}

/// The set of one stub file of the fake plugin `envtest` in the mode
/// `mode`, with the transport `fake` and a recording terminal. Go
/// `pluginSet`.
fn stub_set(dir: &TempDir, fake: &FakeTransport, mode: u8) -> Set {
    let path = dir.join(&format!("stub-{mode}.txt"));
    fs::write(&path, format!("{}\n", fake_identity("envtest", mode))).expect("write the stub");
    let (source, _) = counting_source(Some(Arc::new(Recording::default())));
    Set::load(&[path], no_cancel())
        .expect("load")
        .with_transport(fake.arc())
        .with_terminal(source)
}

/// A recipient set of one new native recipient.
fn native_extra() -> RecipientSet {
    let (identity, _) = new_identity();
    parse_recipients(&[recipient(&identity).as_str()]).expect("extra")
}

// TestBundlePluginIdentityRoundTrip: the plugin line of the fake stays the
// same through the bundle and through the parse and the encode of the
// plugin identity.
#[test]
fn test_plugin_identity_line_round_trips() {
    let (identity, _) = new_identity();
    let set = new_recipient_set(&identity).expect("the set");
    let line = fake_identity("envtest", OK);
    let bundle = new_bundle(&[line.as_str()], &set).expect("the bundle");
    assert_eq!(bundle.identity_lines().len(), 1);
    let again = Bundle::parse(bundle.marshal().expose()).expect("parses");
    let kept = again.identity_lines().next().expect("a line");
    let (name, data) = parse_identity(kept).expect("a plugin identity");
    assert_eq!(name, "envtest");
    let encoded = encode_identity(&name, data.expose()).expect("a valid name");
    assert_eq!(encoded.expose().as_str(), line);
}

// TestAddRecipientsOneInteraction: the plugin identity of the set unwraps
// the pin with one interaction. The key id does not change, and the new
// recipient opens the pin to the same seed.
#[test]
fn test_add_recipients_through_a_plugin_is_one_interaction() {
    let dir = TempDir::new();
    let mut bundle = plugin_bundle();
    let before_id = *bundle.mac_key_id();
    let fake = FakeTransport::default();
    let set = stub_set(&dir, &fake, OK);
    assert_eq!(set.interactions(), 0);
    let (extra_identity, _) = new_identity();
    let extra = parse_recipients(&[recipient(&extra_identity).as_str()]).expect("extra");
    bundle.add_recipients(&set, &extra).expect("add");
    assert_eq!(bundle.mac_key_id(), &before_id);
    assert_eq!(set.interactions(), 1);
    assert_eq!(fake.unwraps(), 1);
    let seed = seed_of(&bundle, &extra_identity);
    let seed: &[u8; 32] = seed.expose().as_slice().try_into().expect("32 bytes");
    assert_eq!(&derive_pin_mac_key_id(seed), &before_id);
}

// TestAddRecipientsTamperedPin: a pin with a changed first byte is not an
// age file. The text is `identity bundle pin is corrupt: <the error>`, as
// Go `unwrapPin` gives, and the bundle does not change. The decrypt refuses
// the header, so no plugin starts.
#[test]
fn test_add_recipients_with_a_tampered_plugin_pin_is_pin_corrupt() {
    let dir = TempDir::new();
    let mut bundle = plugin_bundle();
    bundle.pin[0] ^= 0xff;
    let before = bundle.marshal();
    let fake = FakeTransport::default();
    let set = stub_set(&dir, &fake, OK);
    let error = bundle
        .add_recipients(&set, &native_extra())
        .expect_err("tampered");
    assert!(matches!(error, Error::PinCorrupt(Some(_))), "{error:?}");
    assert!(
        error
            .to_string()
            .starts_with("identity bundle pin is corrupt: "),
        "{error}"
    );
    assert!(
        bundle.marshal().expose() == before.expose(),
        "the bundle changed"
    );
    assert_no_identity_prefix(&error);
}

// Go set.go:510 and unwrapPin: a plugin identity that finds no stanza in
// the pin gives `identity bundle pin is corrupt: ` and the diagnosis of the
// plugin. The attempt is one interaction, and the bundle does not change.
#[test]
fn test_add_recipients_with_a_plugin_that_fails_is_pin_corrupt() {
    let dir = TempDir::new();
    let mut bundle = plugin_bundle();
    let before = bundle.marshal();
    let fake = FakeTransport::default();
    let set = stub_set(&dir, &fake, INCORRECT);
    let error = bundle
        .add_recipients(&set, &native_extra())
        .expect_err("no stanza");
    assert!(matches!(error, Error::PinCorrupt(Some(_))), "{error:?}");
    assert!(
        error.any(&|e| matches!(e, Error::PluginNoMatch { .. })),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        "identity bundle pin is corrupt: envtest plugin: incorrect identity for recipient block"
    );
    assert_eq!(set.interactions(), 1);
    assert_eq!(fake.unwraps(), 1);
    assert!(
        bundle.marshal().expose() == before.expose(),
        "the bundle changed"
    );
    assert_no_identity_prefix(&error);
}

// TestReplaceIdentitiesZeroInteractions: the key id and the pin bytes do
// not change, the line is swapped, and no plugin starts.
#[test]
fn test_replace_identities_starts_no_plugin() {
    let dir = TempDir::new();
    let mut bundle = plugin_bundle();
    let before_id = *bundle.mac_key_id();
    let before_pin = bundle.pin().to_vec();
    let fake = FakeTransport::default();
    let set = stub_set(&dir, &fake, OK);
    let replacement = fake_identity("envtest", PIN_MODE);
    bundle
        .replace_identities(&[replacement.as_str()])
        .expect("replace");
    assert_eq!(bundle.mac_key_id(), &before_id);
    assert_eq!(bundle.pin(), before_pin);
    assert!(bundle.identity_lines().eq([replacement.as_str()]));
    assert_eq!(set.interactions(), 0);
    assert!(fake.log().spawns.is_empty(), "a plugin started");
}
