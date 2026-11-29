//! The hybrid identities of a set: the Go-written set of
//! `fixtures/v2-hybrid`, a file of an X25519 line and a hybrid line, and a
//! v1 manifest with a hybrid identity only.
//!
//! The hybrid identity lines are the Go-written files of
//! `fixtures/v2-hybrid` and `fixtures/age/keys`, or new identities of this
//! run. No error and no `Debug` output holds a part of a line (I-17).

use envelope_age::hybrid;

use super::*;
use crate::Kind;

/// The Go-written hybrid identity file of `fixtures/v2-hybrid`.
fn pq_file() -> Vec<u8> {
    read(&fixtures().join("v2-hybrid/pq.identity.txt"))
}

/// The recipient string of the identity of `fixtures/v2-hybrid`.
fn pq_recipient() -> String {
    String::from_utf8(read(&fixtures().join("v2-hybrid/pq.recipient.txt")))
        .expect("UTF-8")
        .trim_end()
        .to_owned()
}

/// A new hybrid identity line, made at run time.
fn new_hybrid_line() -> String {
    hybrid::Identity::generate()
        .expect("generate")
        .to_identity_string()
        .expose()
        .to_string()
}

// The acceptance criterion: a file with an X25519 line and a hybrid line
// loads two native identities, in file order. Only the X25519 identity has
// a scalar, and the hybrid identity gives the recipient of the fixture.
#[test]
fn test_file_of_an_x25519_line_and_a_hybrid_line_loads_two_natives() {
    let dir = TempDir::new();
    let x25519 = age_key_line("a");
    let mut body = format!("{x25519}\r\n").into_bytes();
    body.extend_from_slice(&pq_file());
    let path = dir.write("mixed.txt", &body);
    let loaded = Set::load(std::slice::from_ref(&path), no_cancel());
    assert!(
        loaded.is_ok(),
        "the file does not load: {:?}",
        loaded.as_ref().err()
    );
    let set = loaded.expect("the file loads");
    let identities = set.identities();
    assert_eq!(identities.len(), 2);
    for identity in identities {
        assert_eq!(identity.kind(), Kind::Native);
        assert_eq!(identity.source(), Some(path.as_path()));
        assert!(identity.age().is_some(), "a native identity decrypts");
    }
    assert!(identities[0].has_scalar());
    assert!(!identities[1].has_scalar());
    assert_eq!(
        identities[1]
            .recipient_string()
            .expect("a hybrid recipient"),
        pq_recipient()
    );
    assert!(!set.bare_file_identity(), "two identities");

    let natives = IdentityFile::read(&path)
        .expect("read")
        .natives()
        .expect("natives");
    let scalars: Vec<bool> = natives.iter().map(Identity::has_scalar).collect();
    assert_eq!(scalars, [true, false]);
}

// Go: a bare hybrid identity is native with no scalar. It is not a bare
// file identity, so a split of it is v2.
#[test]
fn test_bare_hybrid_identity_is_native_with_no_scalar() {
    let dir = TempDir::new();
    let path = dir.write("pq.txt", &pq_file());
    let set = Set::load(&[path], no_cancel()).expect("load");
    let [identity] = set.identities() else {
        panic!("one identity");
    };
    assert_eq!(identity.kind(), Kind::Native);
    assert!(!identity.has_scalar());
    assert!(!set.bare_file_identity());
    let error = identity.manifest_mac_key().expect_err("no scalar");
    assert!(matches!(error, Error::NoScalar), "{error:?}");
    assert_eq!(error.to_string(), "identity has no X25519 scalar");
    assert!(matches!(set.key_for(1, 0), Err(Error::NoScalar)));
}

// A hybrid line that age does not parse fails closed with no part of the
// line: a bad checksum, lower case, and a seed that is not 32 bytes.
#[test]
fn test_load_refuses_a_hybrid_line_that_age_does_not_parse() {
    let dir = TempDir::new();
    let line = new_hybrid_line();
    let mut corrupt = line.clone();
    let last = corrupt.pop().expect("a character");
    corrupt.push(if last == 'Q' { 'P' } else { 'Q' });
    let short = crate::recipients::tests::bech32("AGE-SECRET-KEY-PQ-", &[7; 31]);
    for body in [corrupt, line.to_ascii_lowercase(), short] {
        let path = dir.write("pq.txt", format!("{body}\n").as_bytes());
        let error = Set::load(&[path], no_cancel()).expect_err("invalid");
        assert!(matches!(error, Error::InvalidIdentity), "{error:?}");
        assert_no_identity_prefix(&error);
    }
}

// The acceptance criterion: the manifest of fixtures/v2-hybrid opens with its
// Go-written bundle. The hybrid identity unwraps the pin, one time.
#[test]
fn test_v2_hybrid_manifest_opens_with_its_bundle() {
    let dir = TempDir::new();
    let path = dir.write(
        "bundle.txt",
        &read(&fixtures().join("v2-hybrid/bundle.txt")),
    );
    let set = Set::load(&[path], no_cancel()).expect("load");
    assert_eq!(set.recorded_recipients(), [pq_recipient()]);
    let blob = read(&fixtures().join("v2-hybrid/manifest.age"));
    let opened = open_manifest(&set, &blob);
    assert!(
        opened.is_ok(),
        "the manifest does not open: {:?}",
        opened.as_ref().err()
    );
    let manifest = opened.expect("the manifest opens");
    let fields = manifest.fields();
    assert_eq!((fields.version, fields.k, fields.n), (2, 3, 5));
    assert_eq!(fields.mac_key_id, set.key_id_for(2, 1).expect("id"));
    assert_eq!(set.entries(), 2, "the manifest and the pin");
}

// A v1 manifest with a hybrid identity only: the identity cannot open the
// X25519 stanza, and the set has no scalar. Go gives ErrNoScalar at the
// probe of the v1 key.
#[test]
fn test_v1_manifest_with_a_hybrid_identity_only_has_no_mac_key() {
    let dir = TempDir::new();
    let path = dir.write("pq.txt", &pq_file());
    let set = Set::load(&[path], no_cancel()).expect("load");
    let error = open_manifest(&set, &manifest_blob("v1-shardset")).expect_err("no match");
    assert!(
        key_error(&error).any_crypt(&is_wrong),
        "{:?}",
        key_error(&error)
    );
}

// A file of two hybrid identities: each one decrypts a file to its own
// recipient, and the set tries each in file order.
#[test]
fn test_set_of_two_hybrid_identities_decrypts_with_each() {
    let dir = TempDir::new();
    let mut body = pq_file();
    body.extend_from_slice(&read(&fixtures().join("age/keys/pq.identity.txt")));
    let path = dir.write("two.txt", &body);
    let set = Set::load(&[path], no_cancel()).expect("load");
    assert_eq!(set.identities().len(), 2);
    for identity in set.identities() {
        let recipient = identity.recipient_string().expect("recipient");
        let blob = crate::recipients::tests::parse_recipients(&[recipient])
            .expect("parse")
            .encrypt_bytes(b"hybrid")
            .expect("encrypt");
        let (plain, opener) = set.decrypt_bytes(&blob).expect("decrypt");
        assert_eq!(plain.expose().as_slice(), b"hybrid");
        assert!(std::ptr::eq(opener, identity), "another identity opened");
    }
}
