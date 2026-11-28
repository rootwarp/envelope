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
