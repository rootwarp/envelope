//! The identity load of `restore`: the not-built features first, the order
//! of the files, and the bridge to `envelope-manifest`.

use std::fs;

use super::*;
use crate::tests::kit::{TempDir, fixture, write_identity};

fn no_cancel() -> Cancel {
    Cancel::default()
}

/// Writes `body` to `name` in `dir`.
fn file(dir: &TempDir, name: &str, body: &[u8]) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).expect("write");
    path
}

/// The text of a native identity line of the fixture `set`.
fn line(dir: &TempDir, set: &str) -> String {
    let path = dir.join("line.txt");
    write_identity(&fixture(set), &path);
    let text = fs::read_to_string(&path).expect("read");
    fs::remove_file(&path).expect("remove");
    text.trim_end().to_owned()
}

fn assert_not_built(result: Result<Set, Error>, want: Feature) {
    match result {
        Err(Error::NotBuilt(feature)) => assert_eq!(feature, want),
        other => panic!("not {want:?}: {other:?}"),
    }
}

// A feature of a later phase gives its not-built text, and never "identity
// file is invalid", also for a malformed line of that feature.
#[test]
fn test_later_features_are_not_built_yet() {
    let dir = TempDir::new();
    let native = line(&dir, "geometry/3-5");
    let bundle = file(
        &dir,
        "bundle.txt",
        format!("# envelope-bundle: v1\n{native}\n").as_bytes(),
    );
    assert_not_built(
        load_set(&[bundle], &no_cancel(), Feature::RestoreBundle),
        Feature::RestoreBundle,
    );
    for (relative, want) in [
        ("v2-hybrid/bundle.txt", Feature::RestoreBundle),
        ("v2-plugin-and-native/bundle.txt", Feature::RestoreBundle),
        ("v2-hybrid/pq.identity.txt", Feature::HybridKeys),
        (
            "malformed/identity-hybrid-corrupt/pq.identity.txt",
            Feature::HybridKeys,
        ),
        (
            "malformed/identity-plugin-malformed/id.txt",
            Feature::PluginIdentities,
        ),
    ] {
        assert_not_built(
            load_set(&[fixture(relative)], &no_cancel(), Feature::RestoreBundle),
            want,
        );
    }
    // A plugin line after a native line of the same file.
    let mixed = file(
        &dir,
        "mixed.txt",
        format!("{native}\nAGE-PLUGIN-X-1QQQQ\n").as_bytes(),
    );
    assert_not_built(
        load_set(&[mixed], &no_cancel(), Feature::RestoreBundle),
        Feature::PluginIdentities,
    );
}

// The bundle text names the command that loads the set. A hybrid line and a
// plugin line give the same text for each command.
#[test]
fn test_bundle_text_names_the_command() {
    for (relative, want) in [
        ("v2-hybrid/bundle.txt", Feature::VerifyBundle),
        ("v2-plugin-and-native/bundle.txt", Feature::VerifyBundle),
        ("v2-hybrid/pq.identity.txt", Feature::HybridKeys),
        (
            "malformed/identity-plugin-malformed/id.txt",
            Feature::PluginIdentities,
        ),
    ] {
        assert_not_built(
            load_set(&[fixture(relative)], &no_cancel(), Feature::VerifyBundle),
            want,
        );
    }
}

// Each file is read and checked before the next path is opened: an earlier
// bad file wins over a later missing file, and an earlier missing file wins
// over a later feature.
#[test]
fn test_files_are_checked_in_path_order() {
    let dir = TempDir::new();
    let garbage = file(&dir, "garbage.txt", b"garbage\n");
    let missing = dir.join("missing.txt");
    let error = load_set(
        &[garbage, missing.clone()],
        &no_cancel(),
        Feature::RestoreBundle,
    )
    .expect_err("garbage");
    assert_eq!(error.to_string(), "identity file is invalid");

    let plugin = fixture("malformed/identity-plugin-malformed/id.txt");
    let error = load_set(
        &[missing.clone(), plugin],
        &no_cancel(),
        Feature::RestoreBundle,
    )
    .expect_err("missing");
    assert_eq!(
        error.to_string(),
        format!("open {}: no such file or directory", missing.display())
    );
}

#[test]
fn test_load_set_keeps_the_order_and_the_sources() {
    let dir = TempDir::new();
    let first = file(
        &dir,
        "a.txt",
        format!("{}\n", line(&dir, "geometry/2-3")).as_bytes(),
    );
    let second = file(
        &dir,
        "b.txt",
        format!("{}\n", line(&dir, "geometry/3-5")).as_bytes(),
    );
    let comment = file(&dir, "c.txt", b"# only a comment\n");
    let set = load_set(
        &[first.clone(), second.clone()],
        &no_cancel(),
        Feature::RestoreBundle,
    )
    .expect("load");
    let sources: Vec<_> = set
        .identities()
        .iter()
        .map(|identity| identity.source().expect("a source").to_path_buf())
        .collect();
    assert_eq!(sources, [first.clone(), second]);
    assert_eq!(identity_source(&set, &[]), first);
    probe_v1_key(&set).expect("a scalar");

    let error =
        load_set(&[comment], &no_cancel(), Feature::RestoreBundle).expect_err("no identity");
    assert_eq!(
        error.to_string(),
        "identity file must contain exactly one identity"
    );
}

#[test]
fn test_wrong_identity_is_found_through_the_join() {
    let wrong = envelope_manifest::Error::other(envelope_key::Error::Joined(vec![
        envelope_key::Error::Crypt(envelope_crypt::Error::MalformedAge),
        envelope_key::Error::Crypt(envelope_crypt::Error::WrongIdentity),
    ]));
    assert!(is_wrong_identity(&wrong));
    let malformed = envelope_manifest::Error::other(envelope_key::Error::Joined(vec![
        envelope_key::Error::Crypt(envelope_crypt::Error::MalformedAge),
    ]));
    assert!(!is_wrong_identity(&malformed));
    assert!(!is_wrong_identity(&envelope_manifest::Error::MacMismatch));
    let other = envelope_manifest::Error::other(std::io::Error::other("x"));
    assert!(!is_wrong_identity(&other));
}

// The bridge opens the golden manifest under the identity that decrypted
// it, and gives the errors of the key source unchanged.
#[test]
fn test_bridge_opens_the_golden_manifest() {
    let dir = TempDir::new();
    let path = dir.join("id.txt");
    write_identity(&fixture("v1-shardset"), &path);
    let set = load_set(&[path], &no_cancel(), Feature::RestoreBundle).expect("load");
    let blob = fs::read(fixture("v1-shardset/manifest.age")).expect("read");
    let keys = set.manifest_keys();
    let bridge = Bridge(&keys);
    let manifest = envelope_manifest::open(&blob, &bridge, &bridge).expect("open");
    assert_eq!((manifest.fields().k, manifest.fields().n), (3, 5));

    let error = bridge.key_id_for(2, 1).expect_err("no pin");
    assert_eq!(
        error.to_string(),
        "no identity bundle in this run; create one with envelope bind"
    );
    let error = bridge.key_for(9, 9).expect_err("unknown");
    assert_eq!(error.to_string(), "manifest MAC source is not supported");
    let error = Bridge(&set.manifest_keys())
        .decrypt_bytes(b"not age")
        .expect_err("not age");
    assert_eq!(error.to_string(), "malformed age file");
}

/// The bundle of `fixtures/v2-native`, assembled from its split form, in
/// `dir`.
fn v2_native_bundle(dir: &TempDir) -> PathBuf {
    let fixture = fixture("v2-native");
    let mut data = fs::read(fixture.join("bundle.head")).expect("read");
    let names = fs::read_to_string(fixture.join("bundle.identities")).expect("read");
    let prefix = format!("{}{}", "AGE-SECRET-KEY-", 1);
    for name in names.lines() {
        let part = fs::read_to_string(fixture.join(name)).expect("read");
        data.extend_from_slice(format!("{prefix}{}\n", part.trim_end()).as_bytes());
    }
    file(dir, "bundle.txt", &data)
}

/// Opens the manifest of the fixture `set` through the bridge, with the set
/// of `paths`. The key layer loads the bundle: the pipeline still refuses a
/// bundle until the commands support it.
fn open_v2(
    paths: &[PathBuf],
    set: &str,
) -> Result<envelope_manifest::Manifest, envelope_manifest::Error> {
    let keys = Set::load(paths, std::sync::Arc::clone(no_cancel().flag())).expect("load");
    let blob = fs::read(fixture(set).join("manifest.age")).expect("read");
    let view = keys.manifest_keys();
    let bridge = Bridge(&view);
    envelope_manifest::open(&blob, &bridge, &bridge)
}

// The bridge gives the recorded key id and the pin key of a v2 manifest to
// envelope-manifest: both Go-written v2 manifests open with their
// identities.
#[test]
fn test_bridge_opens_the_v2_fixture_manifests() {
    let dir = TempDir::new();
    let manifest = open_v2(&[v2_native_bundle(&dir)], "v2-native").expect("v2-native");
    assert_eq!(manifest.fields().version, 2);

    let paper = dir.join("paper.txt");
    let part = fs::read_to_string(fixture("v2-plugin-and-native/paper.identity.bech32data"))
        .expect("read");
    fs::write(
        &paper,
        format!("{}{}{}\n", "AGE-SECRET-KEY-", 1, part.trim_end()),
    )
    .expect("write");
    let bundle = fixture("v2-plugin-and-native/bundle.txt");
    let manifest = open_v2(&[bundle.clone(), paper], "v2-plugin-and-native").expect("paper");
    assert_eq!(manifest.fields().version, 2);

    // The plugin stub alone cannot decrypt the manifest.
    let error = open_v2(&[bundle], "v2-plugin-and-native").expect_err("plugin only");
    assert!(error.to_string().contains("envelope-legacy"), "{error}");
    assert!(!is_wrong_identity(&error));
}

// A bundle of another key id: the bridge gives that key id, and the
// manifest refuses it before the MAC.
#[test]
fn test_bridge_key_id_of_another_pin_is_a_mismatch() {
    let dir = TempDir::new();
    let bundle = v2_native_bundle(&dir);
    let text = fs::read_to_string(&bundle).expect("read");
    let id_line = text
        .lines()
        .find(|line| line.starts_with("# envelope-mac-key-id: "))
        .expect("the key id line");
    let changed = format!("# envelope-mac-key-id: {}", "0".repeat(32));
    let changed = file(
        &dir,
        "changed.txt",
        text.replace(id_line, &changed).as_bytes(),
    );
    let error = open_v2(std::slice::from_ref(&changed), "v2-native").expect_err("another id");
    assert!(
        matches!(error, envelope_manifest::Error::MacKeyIdMismatch),
        "{error:?}"
    );
    // With the bundle of the set first, the pin is ambiguous.
    let error = open_v2(&[bundle, changed], "v2-native").expect_err("ambiguous");
    assert_eq!(
        error.to_string(),
        "two bundles in one run record different MAC keys; pass one"
    );
}
