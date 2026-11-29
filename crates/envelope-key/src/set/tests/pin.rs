//! The ported cases of `set_mac_test.go`, and the bundle and plugin cases of
//! `set_test.go`. A plugin runs in the in-memory fake of the recipient tests.
//! The decrypt counter of the set counts the pin unwraps, and the
//! interaction counter counts the plugin attempts, as in Go.
//!
//! Each native identity line is made at run time or assembled from the split
//! form of a fixture (R2). The plugin identity lines are made at run time
//! with the bech32 helper of the recipient tests, or read from the Go-written
//! bundle of `fixtures/v2-plugin-and-native`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use super::*;
use crate::bundle::{Bundle, new_bundle};
use crate::mac::{derive_pin_mac_key, derive_pin_mac_key_id};
use crate::recipients::new_recipient_set;
use crate::recipients::tests::bech32;
use crate::recipients::tests::fake::{FATAL, FakeTransport, OK, fake_identity, fake_recipient};
use crate::{Kind, MAC_KEY_ID_LEN};

/// A new X25519 identity line, made at run time.
fn new_line() -> String {
    envelope_age::x25519::Identity::generate()
        .expect("generate")
        .to_identity_string()
        .expose()
        .to_string()
}

/// A new bundle of one new X25519 identity, wrapped to its own recipient, and
/// the identity line. Go `mustNativeBundle`.
fn native_bundle() -> (Bundle, String) {
    let line = new_line();
    let recipients = new_recipient_set(&identity(&line)).expect("the set");
    (
        new_bundle(&[line.as_str()], &recipients).expect("the bundle"),
        line,
    )
}

/// Writes `bundle` as the file `name` in `dir`.
fn write_bundle(dir: &TempDir, name: &str, bundle: &Bundle) -> PathBuf {
    dir.write(name, bundle.marshal().expose())
}

/// The bytes of `bundle` with the pin `pin`. The key id does not change.
fn with_pin(bundle: &Bundle, pin: &[u8]) -> Vec<u8> {
    let text = String::from_utf8(bundle.marshal().expose().to_vec()).expect("UTF-8");
    let mut out = String::new();
    for line in text.lines() {
        if line.starts_with("# envelope-pin: ") {
            out.push_str("# envelope-pin: ");
            out.push_str(&STANDARD.encode(pin));
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out.into_bytes()
}

/// The pin of the seed `seed`, wrapped to the identity `line`.
fn pin_of(line: &str, seed: &[u8]) -> Vec<u8> {
    new_recipient_set(&identity(line))
        .expect("the set")
        .encrypt_bytes(seed)
        .expect("the pin")
}

/// The v2 MAC key of the pin of `bundle`, unwrapped with `line`.
fn pin_key(bundle: &Bundle, line: &str) -> [u8; 32] {
    let id = identity(line);
    let plain = envelope_crypt::decrypt_bytes(bundle.pin(), id.age().expect("native"))
        .expect("the pin opens");
    let seed: &[u8; 32] = plain.expose().as_slice().try_into().expect("32 bytes");
    *derive_pin_mac_key(seed).as_bytes()
}

/// A plugin identity line of the plugin `name`, in upper case, as a plugin
/// prints it.
fn plugin_line(name: &str) -> String {
    bech32(
        &format!("AGE-PLUGIN-{}-", name.to_ascii_uppercase()),
        &[7; 20],
    )
}

/// The bundle of `fixtures/v2-native`, assembled from its split form. The
/// digest is the digest in `bundle.sha256`.
fn v2_native_bundle() -> Vec<u8> {
    let dir = fixtures().join("v2-native");
    let mut data = read(&dir.join("bundle.head"));
    let names = String::from_utf8(read(&dir.join("bundle.identities"))).expect("UTF-8");
    for name in names.lines() {
        data.extend_from_slice(identity_line(&dir.join(name)).as_bytes());
        data.push(b'\n');
    }
    data
}

/// The identity line `a` or `b` of `fixtures/v2-native`.
fn v2_native_line(name: &str) -> String {
    identity_line(&fixtures().join(format!("v2-native/{name}.identity.bech32data")))
}

/// The paper identity line of `fixtures/v2-plugin-and-native`.
fn paper_line() -> String {
    identity_line(&fixtures().join("v2-plugin-and-native/paper.identity.bech32data"))
}

fn load(paths: &[PathBuf]) -> Set {
    Set::load(paths, no_cancel())
        .expect("load")
        .with_terminal(test_terminal())
}

fn is_not_installed(error: &Error) -> bool {
    matches!(error, Error::PluginNotInstalled { .. })
}

/// The Go diagnosis of the plugin `name` with no plugin transport: the
/// plugin is not installed.
fn not_installed(name: &str) -> String {
    format!(
        "age plugin binary is not installed: age-plugin-{name} is not installed; install it \
         with Homebrew, Nix, your distro package, or cargo install"
    )
}

/// Asserts that the text and the `Debug` output hold no part of a plugin
/// line after the prefix (I-17). The plugin name is only in the name of the
/// binary `age-plugin-<name>` and in the prefix `<name> plugin:` of the
/// client, as in Go. The data part and the prefix of the line are absent.
#[track_caller]
fn assert_no_plugin_line_part(text: &str, line: &str) {
    let rest = line.strip_prefix("AGE-PLUGIN-").expect("a plugin line");
    let (name, data) = rest.rsplit_once("-1").expect("a separator");
    let name = name.to_ascii_lowercase();
    let other = text
        .replace(&format!("age-plugin-{name}"), "")
        .replace(&format!("{name} plugin:"), "")
        .replace(&format!("name: \"{name}\""), "")
        .to_ascii_uppercase();
    assert!(
        !other.contains(&name.to_ascii_uppercase()),
        "the text holds the plugin name outside the name of the binary"
    );
    assert!(
        !text.to_ascii_uppercase().contains(data),
        "the text holds the data part"
    );
    assert!(!text.contains("AGE-PLUGIN-"), "the text holds the prefix");
}

// TestLoadSetRecordsBundlePin: the load records the key id, the recipients
// and the pin, and unwraps nothing.
#[test]
fn test_load_records_the_pin_of_a_bundle() {
    let dir = TempDir::new();
    let (bundle, _) = native_bundle();
    let path = write_bundle(&dir, "bundle.txt", &bundle);
    let set = load(std::slice::from_ref(&path));
    assert!(set.has_pin());
    assert_eq!(set.entries(), 0, "the load unwrapped the pin");
    assert_eq!(set.recorded_recipients(), bundle.recipients());
    assert!(!set.bare_file_identity(), "a bundle is not a bare identity");
    assert_eq!(set.identities().len(), 1);
    assert_eq!(set.identities()[0].source(), Some(path.as_path()));
    assert_eq!(set.identities()[0].kind(), Kind::Native);
    let id = set.key_id_for(2, 1).expect("the recorded id");
    assert_eq!(id, bundle.mac_key_id());
    assert_eq!(set.entries(), 0, "key_id_for unwrapped the pin");

    let file = IdentityFile::read(&path).expect("read");
    let set = Set::from_files(std::slice::from_ref(&file), no_cancel()).expect("set");
    assert!(set.has_pin());
    assert!(!set.bare_file_identity());
}

// I-11, TestKeyIDForStartsNoPlugin and TestKeyForPinP1Memoized: key_id_for
// decrypts nothing. The pin is unwrapped at the first key_for of the pin
// source, one time for the set.
#[test]
fn test_i11_key_id_for_decrypts_nothing_and_key_for_unwraps_the_pin_one_time() {
    let dir = TempDir::new();
    let (bundle, line) = native_bundle();
    let set = load(&[write_bundle(&dir, "bundle.txt", &bundle)]);
    let keys = set.manifest_keys();
    for _ in 0..2 {
        assert_eq!(set.key_id_for(2, 1).expect("v2"), bundle.mac_key_id());
        assert_eq!(keys.key_id_for(2, 1).expect("v2"), bundle.mac_key_id());
        assert_eq!(set.key_id_for(1, 0).expect("v1"), Vec::<u8>::new());
    }
    assert_eq!(set.entries(), 0, "key_id_for entered the decrypt loop");

    let want = pin_key(&bundle, &line);
    let got = set.key_for(2, 1).expect("the pin key");
    assert_eq!(got.as_bytes(), &want);
    assert_eq!(set.entries(), 1, "one unwrap");
    let again = keys.key_for(2, 1).expect("the cached key");
    assert_eq!(again.as_bytes(), &want);
    assert_eq!(set.entries(), 1, "the key is cached for the set");
    assert_ne!(&want[..MAC_KEY_ID_LEN], bundle.mac_key_id());
}

// I-11: a v1 manifest in a run with a bundle unwraps no pin. The one entry
// to the decrypt loop is the decrypt of the manifest.
#[test]
fn test_i11_a_v1_manifest_in_a_run_with_a_bundle_unwraps_no_pin() {
    let dir = TempDir::new();
    let (bundle, _) = native_bundle();
    let set = load(&[
        write_bundle(&dir, "bundle.txt", &bundle),
        dir.write(
            "id.txt",
            format!("{}\n", set_line("v1-shardset")).as_bytes(),
        ),
    ]);
    assert!(set.has_pin());
    let opened = open_manifest(&set, &manifest_blob("v1-shardset"));
    assert!(opened.is_ok(), "{opened:?}");
    assert_eq!(set.entries(), 1, "the pin was unwrapped for a v1 manifest");
}

// I-10 with a bundle (TestKeyForV1ZeroInteractionsWithBundle): the native
// identity of the bundle is first, and the existence probe gives its key.
// The v1 manifest is verified under the identity that opened it, not under
// the first scalar of the set.
#[test]
fn test_i10_a_v1_manifest_with_a_bundle_is_verified_under_its_opener() {
    let dir = TempDir::new();
    let (bundle, bundle_line) = native_bundle();
    let set = load(&[
        write_bundle(&dir, "bundle.txt", &bundle),
        dir.write(
            "id.txt",
            format!("{}\n", set_line("v1-shardset")).as_bytes(),
        ),
    ]);
    let probe = set.key_for(1, 0).expect("probe");
    let first = identity(&bundle_line).manifest_mac_key().expect("key");
    assert_eq!(probe.as_bytes(), first.as_bytes(), "the first scalar");

    let keys = set.manifest_keys();
    let bridge = Bridge(&keys);
    let opened = envelope_manifest::open(&manifest_blob("v1-shardset"), &bridge, &bridge);
    assert!(opened.is_ok(), "{opened:?}");
    assert_eq!(keys.opener.get(), Some(1));
    let want = identity(&set_line("v1-shardset"))
        .manifest_mac_key()
        .expect("key");
    let got = keys.key_for(1, 0).expect("key");
    assert_eq!(got.as_bytes(), want.as_bytes());
}

// The manifest of fixtures/v2-native opens with its bundle, and with a copy
// of the bundle that holds one of its identities only.
#[test]
fn test_v2_native_manifest_opens_with_its_bundle() {
    let dir = TempDir::new();
    let data = v2_native_bundle();
    let mut paths = vec![dir.write("bundle.txt", &data)];
    for name in ["a", "b"] {
        let mut copy = Bundle::parse(&data).expect("parse");
        copy.replace_identities(&[v2_native_line(name)])
            .expect("replace");
        paths.push(write_bundle(&dir, &format!("{name}.txt"), &copy));
    }
    let blob = read(&fixtures().join("v2-native/manifest.age"));
    for path in paths {
        let set = load(std::slice::from_ref(&path));
        let manifest = open_manifest(&set, &blob).expect("open");
        let fields = manifest.fields();
        assert_eq!((fields.version, fields.k, fields.n), (2, 3, 5));
        assert_eq!(fields.mac_key_id, set.key_id_for(2, 1).expect("id"));
        assert_eq!(set.entries(), 2, "the manifest and the pin");
    }
}

// Architecture section 8 and FR-RS-11: the Go bundle with a plugin stub and
// the paper identity. The native identity unwraps the pin, and the manifest
// opens. No process starts: the crate has no process code.
#[test]
fn test_plugin_and_native_manifest_opens_with_the_paper_identity() {
    let dir = TempDir::new();
    let bundle = fixtures().join("v2-plugin-and-native/bundle.txt");
    let paper = dir.write("paper.txt", format!("{}\n", paper_line()).as_bytes());
    let blob = read(&fixtures().join("v2-plugin-and-native/manifest.age"));
    for paths in [
        vec![bundle.clone(), paper.clone()],
        vec![paper.clone(), bundle.clone()],
    ] {
        let set = load(&paths);
        let kinds: Vec<Kind> = set.identities().iter().map(Identity::kind).collect();
        assert_eq!(kinds, [Kind::Native, Kind::Plugin], "natives first");
        assert_eq!(set.identities()[1].plugin_name(), Some("envfixture"));
        assert_eq!(set.identities()[1].source(), Some(bundle.as_path()));
        let manifest = open_manifest(&set, &blob).expect("open");
        assert_eq!(manifest.fields().version, 2);
    }

    // The plugin stub alone, with no plugin transport: the manifest decrypt
    // fails with the diagnosis of a plugin that is not installed.
    let set = load(std::slice::from_ref(&bundle));
    assert!(set.has_pin());
    let error = open_manifest(&set, &blob).expect_err("no plugin");
    let error = key_error(&error);
    assert!(error.any(&is_not_installed), "{error:?}");
    assert_eq!(error.to_string(), not_installed("envfixture"));
    assert_no_identity_prefix(error);
    let error = set.key_for(2, 1).expect_err("no plugin");
    assert!(error.any(&is_not_installed), "{error:?}");
    assert_eq!(set.interactions(), 2);

    // The plugin stub alone, with the fake plugin: the plugin unwraps the
    // manifest and the pin, one interaction each (budget rule D2).
    let fake = FakeTransport::default();
    let set = load(std::slice::from_ref(&bundle)).with_transport(fake.arc());
    let manifest = open_manifest(&set, &blob).expect("the plugin opens");
    assert_eq!(manifest.fields().version, 2);
    assert_eq!(set.interactions(), 2);
    assert_eq!(fake.unwraps(), 2);
    assert_eq!(
        fake.log().identities,
        [fixture_stub_line(), fixture_stub_line()]
    );
}

/// The plugin identity line of the bundle of `fixtures/v2-plugin-and-native`.
fn fixture_stub_line() -> String {
    let bundle = String::from_utf8(read(&fixtures().join("v2-plugin-and-native/bundle.txt")))
        .expect("UTF-8");
    bundle
        .lines()
        .find(|line| line.starts_with("AGE-PLUGIN-"))
        .expect("a plugin line")
        .to_owned()
}

// TestLoadSetPluginOnly and TestLoadSetNOSUCHLoads: a plugin line loads as
// a plugin identity, also for a plugin that is not installed, and the load
// starts no plugin. With no plugin transport, its one attempt fails with
// the diagnosis of a plugin that is not installed.
#[test]
fn test_plugin_identity_alone_gets_one_attempt() {
    let dir = TempDir::new();
    for name in ["envtest", "envtest2", "nosuch"] {
        let line = plugin_line(name);
        let path = dir.write("plugin.txt", format!("{line}\r\n").as_bytes());
        let set = load(std::slice::from_ref(&path));
        let [id] = set.identities() else {
            panic!("one identity");
        };
        assert_eq!(id.kind(), Kind::Plugin);
        assert_eq!(id.plugin_name(), Some(name), "the Go name is lower case");
        assert_eq!(id.source(), Some(path.as_path()));
        assert!(!id.has_scalar());
        assert!(!set.has_pin());
        assert!(!set.bare_file_identity());
        assert!(set.recorded_recipients().is_empty());
        assert!(matches!(id.manifest_mac_key(), Err(Error::NoScalar)));
        assert!(matches!(set.key_for(1, 0), Err(Error::NoScalar)));
        let error = id.recipient_string().expect_err("no recipient");
        assert!(matches!(error, Error::NoLocalRecipient), "{error:?}");
        assert_eq!(
            error.to_string(),
            "plugin identity has no local recipient string"
        );

        assert_eq!(set.interactions(), 0, "the load starts no plugin");
        let error = set
            .decrypt_bytes(&age_file("x25519-1"))
            .expect_err("plugin");
        assert!(
            matches!(&error, Error::Joined(errors) if matches!(errors.as_slice(), [Error::PluginNotInstalled { .. }])),
            "{error:?}"
        );
        assert_eq!(error.to_string(), not_installed(name));
        assert_eq!(set.interactions(), 1);
        let mut out = Vec::new();
        let file = age_file("x25519-1");
        let error = set
            .decrypt_to(&mut out, || file.as_slice())
            .expect_err("plugin");
        assert!(error.any(&is_not_installed), "{error:?}");
        assert!(out.is_empty());
        assert_eq!(set.interactions(), 2);
    }
}

// TestLoadSetNativesFirst and TestLoadSetMixedNativeAndPlugin: the natives
// come first, then the plugins, each group in -identity order. A plugin
// identity before a native identity that matches gives no error. A plugin
// failure does not stop the loop.
#[test]
fn test_natives_come_first_and_a_plugin_failure_does_not_stop_the_loop() {
    let dir = TempDir::new();
    let (one, two) = (plugin_line("envtest"), plugin_line("envtest2"));
    let first = dir.write("p.txt", format!("{one}\n").as_bytes());
    let mixed = dir.write(
        "m.txt",
        format!("# operator comment\n\n{two}\n{}\n", age_key_line("a")).as_bytes(),
    );
    let set = load(&[first.clone(), mixed.clone()]);
    let got: Vec<(Kind, Option<&str>, Option<&Path>)> = set
        .identities()
        .iter()
        .map(|id| (id.kind(), id.plugin_name(), id.source()))
        .collect();
    assert_eq!(
        got,
        [
            (Kind::Native, None, Some(mixed.as_path())),
            (Kind::Plugin, Some("envtest"), Some(first.as_path())),
            (Kind::Plugin, Some("envtest2"), Some(mixed.as_path())),
        ]
    );
    let (_, opener) = set.decrypt_bytes(&age_file("x25519-1")).expect("decrypt");
    assert_eq!(opener.kind(), Kind::Native);

    // A native identity that does not match: each plugin is still tried.
    let wrong = dir.write(
        "b.txt",
        format!("{two}\n{}\n", age_key_line("b")).as_bytes(),
    );
    let set = load(&[first, wrong]);
    let error = set
        .decrypt_bytes(&age_file("x25519-1"))
        .expect_err("no match");
    assert_eq!(
        error.to_string(),
        format!(
            "no identity matched the file\n{}\n{}",
            not_installed("envtest"),
            not_installed("envtest2")
        )
    );
    assert_eq!(set.interactions(), 2, "each plugin is tried");
}

// The cancel check comes before a plugin attempt too.
#[test]
fn test_cancel_before_a_plugin_attempt_stops_the_loop() {
    let dir = TempDir::new();
    let path = dir.write("p.txt", format!("{}\n", plugin_line("envtest")).as_bytes());
    let set = Set::load(&[path], Arc::new(AtomicBool::new(true))).expect("load");
    let error = set
        .decrypt_bytes(&age_file("x25519-1"))
        .expect_err("canceled");
    assert_eq!(error.to_string(), "context canceled");
    assert!(!error.any(&is_not_installed));
    assert_eq!(set.interactions(), 0);
}

// I-17: no error and no Debug output holds a part of a plugin line after the
// prefix.
#[test]
fn test_no_error_and_no_debug_holds_a_part_of_a_plugin_line() {
    let dir = TempDir::new();
    let line = plugin_line("hiddenname");
    let path = dir.write("p.txt", format!("{line}\n").as_bytes());
    let set = load(&[path]);
    let error = set
        .decrypt_bytes(&age_file("x25519-1"))
        .expect_err("plugin");
    for text in [
        format!("{set:?}"),
        format!("{:?}", set.identities()[0]),
        format!("{:?}", set.manifest_keys()),
        error.to_string(),
        format!("{error:?}"),
        set.identities()[0]
            .recipient_string()
            .expect_err("none")
            .to_string(),
    ] {
        assert_no_plugin_line_part(&text, &line);
    }

    // TestLoadSetMalformedNoQuotedLine: each malformed plugin line is
    // InvalidIdentity, with no part of the line.
    let mut bad_checksum = plugin_line("envtest");
    let last = bad_checksum.pop().expect("a character");
    bad_checksum.push(if last == 'Q' { 'P' } else { 'Q' });
    let cases = [
        "AGE-PLUGIN-ENVTEST-1\n".to_owned(),
        format!("{bad_checksum}\n"),
        format!("{}\n", plugin_line("envtest").to_ascii_lowercase()),
        format!("{}\nnot-an-identity\n", plugin_line("envtest")),
        format!("{}\n", bech32("AGE-PLUGIN-ENV:TEST-", &[1; 4])),
        format!("{}\n", bech32("AGE-PLUGIN-", &[1; 4])),
        format!("{}\n", bech32("AGE-PLUGIN-ENVTEST", &[1; 4])),
        "AGE-PLUGIN-\u{ff}\n".to_owned(),
    ];
    for body in cases {
        let path = dir.write("bad.txt", body.as_bytes());
        let error = Set::load(&[path], no_cancel()).expect_err("invalid");
        assert!(matches!(error, Error::InvalidIdentity), "{error:?}");
        assert_no_identity_prefix(&error);
        assert!(!error.to_string().to_ascii_uppercase().contains("ENVTEST"));
    }
}

// known-differences.md: the human-readable part of a plugin line has at most
// 83 characters, so a plugin name has at most 71 characters, also in an
// identity file that is not a bundle. Go has no limit. The refusal fails
// closed.
#[test]
fn test_plugin_name_of_more_than_71_characters_is_refused_in_an_identity_file() {
    let dir = TempDir::new();
    let longest = "n".repeat(71);
    let path = dir.write("71.txt", format!("{}\n", plugin_line(&longest)).as_bytes());
    let set = load(&[path]);
    assert_eq!(set.identities()[0].plugin_name(), Some(longest.as_str()));

    let line = plugin_line(&"n".repeat(72));
    let path = dir.write("72.txt", format!("{line}\n").as_bytes());
    let error = Set::load(&[path], no_cancel()).expect_err("72 characters");
    assert!(matches!(error, Error::InvalidIdentity), "{error:?}");
    assert_no_plugin_line_part(&error.to_string(), &line);
}

// TestLoadSetIncompleteBundle: a bundle with no key id and no pin.
#[test]
fn test_incomplete_bundle_is_bundle_field() {
    let dir = TempDir::new();
    let line = plugin_line("envtest");
    let path = dir.write(
        "bundle.txt",
        format!("# envelope-bundle: v1\n{line}\n").as_bytes(),
    );
    let error = Set::load(&[path], no_cancel()).expect_err("incomplete");
    assert!(matches!(error, Error::BundleField), "{error:?}");
    assert_no_plugin_line_part(&error.to_string(), &line);
}

// TestDifferentIDBundlesErrAmbiguousPin: the refusal is at the point of
// need, not at the load. The v1 key does not need a pin.
#[test]
fn test_two_bundles_with_different_pins_are_ambiguous_at_key_for() {
    let dir = TempDir::new();
    let (first, first_line) = native_bundle();
    let (second, _) = native_bundle();
    let set = load(&[
        write_bundle(&dir, "1.txt", &first),
        write_bundle(&dir, "2.txt", &second),
    ]);
    assert!(set.has_pin());
    let error = set.key_id_for(2, 1).expect_err("ambiguous");
    assert!(matches!(error, Error::AmbiguousPin), "{error:?}");
    assert_eq!(
        error.to_string(),
        "two bundles in one run record different MAC keys; pass one"
    );
    let error = set.key_for(2, 1).expect_err("ambiguous");
    assert!(matches!(error, Error::AmbiguousPin), "{error:?}");
    assert_eq!(set.entries(), 0);
    let got = set.key_for(1, 0).expect("v1");
    let want = identity(&first_line).manifest_mac_key().expect("key");
    assert_eq!(got.as_bytes(), want.as_bytes());
    assert_eq!(set.recorded_recipients(), first.recipients());
}

// TestSameIDBundlesFirstWins and TestSameIDBundlesFirstPinUsed: bundles of
// one key id are one pin, and the pin of the first is used.
#[test]
fn test_bundles_of_one_key_id_use_the_first_pin() {
    let dir = TempDir::new();
    let (bundle, line) = native_bundle();
    let good = write_bundle(&dir, "good.txt", &bundle);
    let copy = write_bundle(&dir, "copy.txt", &bundle);
    let set = load(&[good.clone(), copy]);
    let got = set.key_for(2, 1).expect("one pin");
    assert_eq!(got.as_bytes(), &pin_key(&bundle, &line));
    assert_eq!(set.entries(), 1);
    assert_eq!(set.key_id_for(2, 1).expect("id"), bundle.mac_key_id());

    let bad = dir.write("bad.txt", &with_pin(&bundle, &pin_of(&line, &[0x11; 32])));
    let set = load(&[good.clone(), bad.clone()]);
    set.key_for(2, 1).expect("the first pin is good");
    let set = load(&[bad, good]);
    let error = set.key_for(2, 1).expect_err("the first pin is bad");
    assert!(matches!(error, Error::PinCorrupt(None)), "{error:?}");
}

// The first bundle of one key id also gives the recorded recipients: a
// split encrypts to them. A copy that add_recipients wrapped to a larger set
// has the same key id and other recipients.
#[test]
fn test_bundles_of_one_key_id_record_the_recipients_of_the_first() {
    let dir = TempDir::new();
    let (bundle, line) = native_bundle();
    let mut larger = Bundle::parse(bundle.marshal().expose()).expect("parse");
    let extra = new_recipient_set(&identity(&new_line())).expect("the set");
    larger
        .add_recipients(&Set::of(vec![identity(&line)], no_cancel()), &extra)
        .expect("add a recipient");
    assert_eq!(larger.mac_key_id(), bundle.mac_key_id());
    assert_eq!(larger.recipients().len(), 2);
    let small = write_bundle(&dir, "small.txt", &bundle);
    let large = write_bundle(&dir, "large.txt", &larger);
    let set = load(&[small.clone(), large.clone()]);
    assert_eq!(set.recorded_recipients(), bundle.recipients());
    let set = load(&[large, small]);
    assert_eq!(set.recorded_recipients(), larger.recipients());
    assert_eq!(set.key_id_for(2, 1).expect("one pin"), bundle.mac_key_id());
}

// TestTamperedSeedErrPinCorrupt: a seed of another key id, and a plaintext
// that is not 32 bytes. No key is cached. Go pinMACKey keeps the failure
// for the set (set.go:466-474), so the second call gives the same error and
// does not unwrap the pin again.
#[test]
fn test_tampered_seed_is_pin_corrupt_and_no_key_is_cached() {
    let dir = TempDir::new();
    let (bundle, line) = native_bundle();
    for seed in [&[0xab; 32][..], &[0xab; 31], &[0xab; 33]] {
        let path = dir.write("bundle.txt", &with_pin(&bundle, &pin_of(&line, seed)));
        let set = load(&[path]);
        for _ in 0..2 {
            let error = set.key_for(2, 1).expect_err("corrupt");
            assert!(matches!(error, Error::PinCorrupt(None)), "{error:?}");
            assert_eq!(error.to_string(), "identity bundle pin is corrupt");
            assert_no_identity_prefix(&error);
        }
        assert!(
            matches!(
                *set.pin_mac_key.lock().expect("lock"),
                Some(Err(Error::PinCorrupt(None)))
            ),
            "no key is cached"
        );
        assert_eq!(set.entries(), 1, "the failure is kept for the set");
    }
}

// Go pinMACKey keeps the first result of the unwrap for the set, also a
// failure, and gives that error to each later call (set.go:466-474). A pin
// that the plugin identity of the bundle fails to unwrap starts the plugin
// one time: the other calls, for example one for each manifest copy of a
// run, give the same error and start no plugin. Thus the run stays inside
// the announced bound.
#[test]
fn test_a_failed_pin_unwrap_of_a_plugin_is_kept_for_the_set() {
    let dir = TempDir::new();
    let fake = FakeTransport::default();
    let recipients =
        crate::parse_recipients(&[fake_recipient("envtest", OK)], &fake.arc()).expect("the set");
    let line = fake_identity("envtest", FATAL);
    let bundle = new_bundle(&[line.as_str()], &recipients).expect("the bundle");
    let path = write_bundle(&dir, "bundle.txt", &bundle);
    let set = Set::load(std::slice::from_ref(&path), no_cancel())
        .expect("load")
        .with_transport(fake.arc())
        .with_terminal(test_terminal());
    let first = set.key_for(2, 1).expect_err("the plugin fails");
    assert!(
        matches!(&first, Error::Joined(errors) if matches!(errors.as_slice(), [Error::PluginFailed { .. }])),
        "{first:?}"
    );
    let want = format!(
        "age plugin failed: age-plugin-envtest ({}): envtest plugin: ",
        path.display()
    );
    assert!(first.to_string().starts_with(&want), "{first}");
    for _ in 0..3 {
        let keys = set.manifest_keys();
        let again = keys.key_for(2, 1).expect_err("the kept failure");
        assert_eq!(again.render(), first.render());
        assert_eq!(format!("{again:?}"), format!("{first:?}"));
        assert!(again.any(&|e| matches!(e, Error::PluginFailed { .. })));
    }
    assert_eq!(set.interactions(), 1, "one plugin attempt for the pin");
    assert_eq!(fake.unwraps(), 1, "one start of the plugin for the pin");
    assert_eq!(set.entries(), 1, "one unwrap of the pin");
}

// Go unwrapPinMACKey gives the error of the decrypt unchanged: a pin that no
// identity of the run opens is not ErrPinCorrupt.
#[test]
fn test_pin_that_no_identity_opens_gives_the_decrypt_error() {
    let dir = TempDir::new();
    let (mut bundle, _) = native_bundle();
    bundle.replace_identities(&[new_line()]).expect("replace");
    let set = load(&[write_bundle(&dir, "bundle.txt", &bundle)]);
    let error = set.key_for(2, 1).expect_err("wrong identity");
    assert!(
        matches!(&error, Error::Joined(errors) if matches!(errors.as_slice(), [Error::Crypt(Crypt::WrongIdentity)])),
        "{error:?}"
    );
    assert_eq!(error.to_string(), "no identity matched the file");
}

// A v2 manifest with a key id that the bundle does not have: the manifest
// gives ErrMACKeyIDMismatch, and the pin is not unwrapped.
#[test]
fn test_v2_manifest_with_another_key_id_is_mismatch_and_unwraps_no_pin() {
    let dir = TempDir::new();
    let a = v2_native_line("a");
    let recipients = new_recipient_set(&identity(&a)).expect("the set");
    let other = new_bundle(&[a.as_str()], &recipients).expect("a new seed");
    let set = load(&[write_bundle(&dir, "other.txt", &other)]);
    let blob = read(&fixtures().join("v2-native/manifest.age"));
    let error = open_manifest(&set, &blob).expect_err("another key id");
    assert!(
        matches!(error, envelope_manifest::Error::MacKeyIdMismatch),
        "{error:?}"
    );
    assert_eq!(set.entries(), 1, "the manifest decrypt only");
}

// TestUnknownMACSourceNoPlugin and TestNoPinErrNoPin: each other pair is
// unsupported with a bundle too, and no pair decrypts.
#[test]
fn test_unknown_pairs_with_a_bundle_are_unsupported() {
    let dir = TempDir::new();
    let (bundle, _) = native_bundle();
    let set = load(&[write_bundle(&dir, "bundle.txt", &bundle)]);
    for (version, source) in [(2, 0), (1, 1), (3, 0), (2, 2)] {
        let error = set.key_id_for(version, source).expect_err("unsupported");
        assert!(matches!(error, Error::MacSourceUnsupported), "{error:?}");
        let error = set.key_for(version, source).expect_err("unsupported");
        assert!(matches!(error, Error::MacSourceUnsupported), "{error:?}");
    }
    assert_eq!(set.entries(), 0);

    let bare = load(&[dir.write("id.txt", format!("{}\n", new_line()).as_bytes())]);
    assert!(!bare.has_pin());
    assert!(bare.recorded_recipients().is_empty());
    let error = bare.key_for(2, 1).expect_err("no pin");
    assert!(matches!(error, Error::NoPin), "{error:?}");
    assert!(error.to_string().contains("envelope bind"));
}

// TestMemoizationIsPerSet: the cache belongs to one set.
#[test]
fn test_the_cached_key_belongs_to_one_set() {
    let dir = TempDir::new();
    let (bundle, _) = native_bundle();
    let path = write_bundle(&dir, "bundle.txt", &bundle);
    let (a, c) = (load(std::slice::from_ref(&path)), load(&[path]));
    a.key_for(2, 1).expect("a");
    assert_eq!((a.entries(), c.entries()), (1, 0));
    c.key_for(2, 1).expect("c");
    assert_eq!(c.entries(), 1);
}

// The derived key id of the fixture seed is the recorded id: a check of the
// helpers of this file against the Go bundle.
#[test]
fn test_v2_native_pin_derives_the_recorded_key_id() {
    let bundle = Bundle::parse(&v2_native_bundle()).expect("parse");
    let id = identity(&v2_native_line("b"));
    let plain = envelope_crypt::decrypt_bytes(bundle.pin(), id.age().expect("native"))
        .expect("the pin opens");
    let seed: &[u8; 32] = plain.expose().as_slice().try_into().expect("32 bytes");
    assert_eq!(&derive_pin_mac_key_id(seed), bundle.mac_key_id());
}
