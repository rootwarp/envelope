//! The ported cases of `set_test.go`, `decrypt_test.go` and `set_mac_test.go`
//! that need no plugin and no bundle, and the v1 manifests of the Go-written
//! fixtures, opened through `envelope_manifest::open`. The module `pin` has
//! the cases of the bundles and the plugin identities.

use std::cell::{Cell, RefCell};
use std::fs;
use std::io;
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::AtomicUsize;

use envelope_age::{FileKey, PayloadError, Stanza, UnwrapError};
use envelope_crypt::Error as Crypt;
use envelope_manifest::{MacKeySource, Opener};

use super::*;

mod confirm;
mod hybrid;
mod pin;
mod pin_plugin;
mod plugin;

/// The opener and the key source of `envelope_manifest::open` for one view.
/// The pipeline has the same adapter, because D8 does not let this crate
/// depend on `envelope-manifest`.
struct Bridge<'a, 'b>(&'a ManifestKeys<'b>);

impl Opener for Bridge<'_, '_> {
    fn decrypt_bytes(&self, blob: &[u8]) -> Result<Vec<u8>, envelope_manifest::Error> {
        self.0
            .decrypt_bytes(blob)
            .map(|mut plain| std::mem::take(plain.expose_mut()))
            .map_err(envelope_manifest::Error::other)
    }
}

impl MacKeySource for Bridge<'_, '_> {
    fn key_id_for(&self, version: u32, source: u32) -> Result<Vec<u8>, envelope_manifest::Error> {
        self.0
            .key_id_for(version, source)
            .map_err(envelope_manifest::Error::other)
    }

    fn key_for(
        &self,
        version: u32,
        source: u32,
    ) -> Result<envelope_manifest::MacKey, envelope_manifest::Error> {
        self.0
            .key_for(version, source)
            .map(|key| envelope_manifest::MacKey::new(key.as_bytes()))
            .map_err(envelope_manifest::Error::other)
    }
}

/// Opens `blob` with a new view of `set`.
fn open_manifest(
    set: &Set,
    blob: &[u8],
) -> Result<envelope_manifest::Manifest, envelope_manifest::Error> {
    let keys = set.manifest_keys();
    let bridge = Bridge(&keys);
    envelope_manifest::open(blob, &bridge, &bridge)
}

/// The key error inside the error of `envelope_manifest::open`.
fn key_error(error: &envelope_manifest::Error) -> &Error {
    let envelope_manifest::Error::Other(inner) = error else {
        panic!("not a key source error: {error:?}");
    };
    inner.downcast_ref::<Error>().expect("a key error")
}

fn no_cancel() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

/// Writes one identity file for each body and loads them in that order.
fn load_lines(dir: &TempDir, bodies: &[String]) -> Set {
    let paths: Vec<PathBuf> = bodies
        .iter()
        .enumerate()
        .map(|(i, body)| dir.write(&format!("id-{i}.txt"), format!("{body}\n").as_bytes()))
        .collect();
    Set::load(&paths, no_cancel())
        .expect("load")
        .with_terminal(test_terminal())
}

/// A terminal source that gives a new recording terminal, so that each
/// plugin attempt can start its plugin.
fn test_terminal() -> TerminalSource {
    crate::terminal::tests::counting_source(Some(Arc::new(
        crate::terminal::tests::Recording::default(),
    )))
    .0
}

/// The X25519 identity of a fixture line, with no source.
fn identity(line: &str) -> Identity {
    Identity::from_x25519(Box::new(line.parse().expect("the line parses")))
}

fn double(id: usize, answer: Answer, log: &Rc<RefCell<Vec<usize>>>) -> Identity {
    Identity::from_double(Double {
        id,
        answer,
        log: Rc::clone(log),
        on_call: None,
    })
}

fn manifest_blob(set: &str) -> Vec<u8> {
    read(&fixtures().join(set).join("manifest.age"))
}

fn age_file(name: &str) -> Vec<u8> {
    read(&fixtures().join(format!("age/{name}/file.age")))
}

fn is_wrong(e: &Crypt) -> bool {
    matches!(e, Crypt::WrongIdentity)
}

fn is_malformed(e: &Crypt) -> bool {
    matches!(e, Crypt::MalformedAge)
}

fn is_canceled(e: &Crypt) -> bool {
    matches!(e, Crypt::Canceled)
}

const GEOMETRIES: [&str; 10] = [
    "1-2", "1-256", "10-14", "100-101", "128-256", "17-20", "2-3", "255-256", "3-5", "4-5",
];

// The v1 MAC key vector of FR-RS-06.
#[test]
fn test_mac_key_of_the_fixture_identity_is_mackey_hex() {
    let id = identity(&set_line("v1-shardset"));
    let want = hex(&String::from_utf8(read(&fixtures().join("v1-shardset/mackey.hex"))).unwrap());
    assert_eq!(id.manifest_mac_key().expect("a key").as_bytes(), &want[..]);
}

#[test]
fn test_golden_manifest_opens_with_its_identity() {
    let dir = TempDir::new();
    let set = load_lines(&dir, &[set_line("v1-shardset")]);
    let opened = open_manifest(&set, &manifest_blob("v1-shardset"));
    let fields = opened.as_ref().map(|m| (m.fields().k, m.fields().n));
    assert!(matches!(fields, Ok((3, 5))), "{opened:?}");
}

// I-10 for each Go-written v1 set: each manifest opens with its identity.
#[test]
fn test_each_geometry_manifest_opens_with_its_identity() {
    let dir = TempDir::new();
    for geometry in GEOMETRIES {
        let set_dir = format!("geometry/{geometry}");
        let set = load_lines(&dir, &[set_line(&set_dir)]);
        let manifest = open_manifest(&set, &manifest_blob(&set_dir)).expect(geometry);
        let (k, n) = geometry.split_once('-').expect("k-n");
        assert_eq!(manifest.fields().k.to_string(), k, "{geometry}");
        assert_eq!(manifest.fields().n.to_string(), n, "{geometry}");
    }
}

#[test]
fn test_golden_manifest_with_a_different_identity_is_wrong_identity() {
    let dir = TempDir::new();
    let set = load_lines(&dir, &[age_key_line("b")]);
    let error = open_manifest(&set, &manifest_blob("v1-shardset")).expect_err("wrong");
    let error = key_error(&error);
    assert!(error.any_crypt(&is_wrong), "{error:?}");
    assert_eq!(error.to_string(), "no identity matched the file");
    assert_no_identity_prefix(error);
}

// I-10: two file identities in one run, and a manifest for the second. The
// MAC key is the key of the second identity, in each order.
#[test]
fn test_manifest_for_the_second_identity_opens_under_its_key() {
    let dir = TempDir::new();
    let (first, second) = ("v1-shardset", "geometry/3-5");
    for (a, b) in [(first, second), (second, first)] {
        let set = load_lines(&dir, &[set_line(a), set_line(b)]);
        let keys = set.manifest_keys();
        let bridge = Bridge(&keys);
        let opened = envelope_manifest::open(&manifest_blob(b), &bridge, &bridge);
        assert!(opened.is_ok(), "{b}: {opened:?}");
        assert_eq!(keys.opener.get(), Some(1), "{b}");
        let want = identity(&set_line(b)).manifest_mac_key().expect("key");
        let got = keys.key_for(1, 0).expect("key");
        assert_eq!(got.as_bytes(), want.as_bytes(), "{b}");
        // The probe of the set is the first scalar, which is not this key.
        let probe = set.key_for(1, 0).expect("probe");
        assert_ne!(probe.as_bytes(), want.as_bytes(), "{b}");
    }
}

// I-10 for one view: each open records its own opener, and the key after
// each open is the key of that opener.
#[test]
fn test_one_view_follows_the_opener_of_each_manifest() {
    let dir = TempDir::new();
    let sets = ["v1-shardset", "geometry/3-5", "v1-shardset"];
    let set = load_lines(&dir, &[set_line(sets[0]), set_line(sets[1])]);
    let keys = set.manifest_keys();
    let bridge = Bridge(&keys);
    for (want_at, name) in [0, 1, 0].into_iter().zip(sets) {
        let opened = envelope_manifest::open(&manifest_blob(name), &bridge, &bridge);
        assert!(opened.is_ok(), "{name}: {opened:?}");
        assert_eq!(keys.opener.get(), Some(want_at), "{name}");
        let want = identity(&set_line(name)).manifest_mac_key().expect("key");
        let got = keys.key_for(1, 0);
        assert!(
            got.as_ref()
                .is_ok_and(|key| key.as_bytes() == want.as_bytes()),
            "{name}: {got:?}"
        );
    }
}

#[test]
fn test_decrypt_bytes_gives_the_identity_that_opened_the_blob() {
    let dir = TempDir::new();
    let set = load_lines(&dir, &[age_key_line("b"), age_key_line("a")]);
    let (plain, opener) = set.decrypt_bytes(&age_file("x25519-1")).expect("decrypt");
    assert_eq!(plain.expose().len(), 1000);
    assert_eq!(opener.source(), Some(dir.join("id-1.txt").as_path()));
}

// The plaintext of a blob is a secret. The Debug output of each decrypt
// result shows the fixed text of the secret type (I-17).
#[test]
fn test_debug_of_decrypted_bytes_shows_no_plaintext() {
    let dir = TempDir::new();
    let set = load_lines(&dir, &[age_key_line("a")]);
    let (plain, _) = set.decrypt_bytes(&age_file("x25519-1")).expect("decrypt");
    assert_eq!(format!("{plain:?}"), "Secret([REDACTED])");
    assert_eq!(format!("{plain:#?}"), "Secret([REDACTED])");

    let set = load_lines(&dir, &[set_line("v1-shardset")]);
    let body = set
        .manifest_keys()
        .decrypt_bytes(&manifest_blob("v1-shardset"));
    assert_eq!(format!("{body:?}"), "Ok(Secret([REDACTED]))");
}

// TestKeyForV1 with no open: the view has no recorded opener.
#[test]
fn test_view_key_for_before_an_open_is_no_scalar() {
    let dir = TempDir::new();
    let set = load_lines(&dir, &[set_line("v1-shardset")]);
    let keys = set.manifest_keys();
    let result = keys.key_for(1, 0);
    assert!(matches!(result, Err(Error::NoScalar)), "{result:?}");
}

#[test]
fn test_view_failed_decrypt_records_no_opener() {
    let dir = TempDir::new();
    let set = load_lines(&dir, &[set_line("v1-shardset")]);
    let keys = set.manifest_keys();
    keys.decrypt_bytes(&manifest_blob("v1-shardset"))
        .expect("decrypt");
    keys.key_for(1, 0).expect("the opener is recorded");
    keys.decrypt_bytes(b"not an age file")
        .expect_err("malformed");
    let result = keys.key_for(1, 0);
    assert!(matches!(result, Err(Error::NoScalar)), "{result:?}");
}

#[test]
fn test_view_key_for_with_an_opener_with_no_scalar_is_no_scalar() {
    // The double opens nothing, so the recorded index is set by hand.
    let calls = log();
    let set = Set::of(vec![double(0, Answer::NoMatch, &calls)], no_cancel());
    let keys = set.manifest_keys();
    keys.opener.set(Some(0));
    let error = keys.key_for(1, 0).expect_err("no scalar");
    assert!(matches!(error, Error::NoScalar), "{error:?}");
}

// TestKeyIDForStartsNoPlugin, the native half: the key id decrypts nothing.
#[test]
fn test_key_id_for_decrypts_nothing() {
    let calls = log();
    let set = Set::of(vec![double(0, Answer::NoMatch, &calls)], no_cancel());
    let keys = set.manifest_keys();
    assert_eq!(set.key_id_for(1, 0).expect("v1"), Vec::<u8>::new());
    assert_eq!(keys.key_id_for(1, 0).expect("v1"), Vec::<u8>::new());
    assert!(matches!(set.key_id_for(2, 1), Err(Error::NoPin)));
    assert!(matches!(keys.key_id_for(2, 1), Err(Error::NoPin)));
    for (version, source) in [(1, 1), (2, 0), (3, 0), (0, 0)] {
        let error = keys.key_id_for(version, source).expect_err("unsupported");
        assert!(matches!(error, Error::MacSourceUnsupported), "{error:?}");
    }
    assert!(calls.borrow().is_empty(), "key_id_for decrypted");
    assert_eq!(set.entries.get(), 0, "key_id_for entered the decrypt loop");
    assert_eq!(keys.opener.get(), None);
    // The counter counts each entry, also one that fails in the header
    // parser before an identity is called.
    keys.decrypt_bytes(b"not an age file")
        .expect_err("malformed");
    assert_eq!(set.entries.get(), 1);
    assert!(calls.borrow().is_empty());
}

// TestUnknownMACSourceNoPlugin and the existence probe of the set.
#[test]
fn test_set_key_for_is_the_first_scalar() {
    let calls = log();
    let a = age_key_line("a");
    let set = Set::of(
        vec![double(0, Answer::NoMatch, &calls), identity(&a)],
        no_cancel(),
    );
    let want = identity(&a).manifest_mac_key().expect("key");
    let probe = set.key_for(1, 0);
    assert!(
        probe
            .as_ref()
            .is_ok_and(|key| key.as_bytes() == want.as_bytes()),
        "{probe:?}"
    );
    assert!(matches!(set.key_for(2, 1), Err(Error::NoPin)));
    assert!(matches!(
        set.key_for(1, 1),
        Err(Error::MacSourceUnsupported)
    ));
    let keys = set.manifest_keys();
    assert!(matches!(keys.key_for(2, 1), Err(Error::NoPin)));
    assert!(matches!(
        keys.key_for(9, 9),
        Err(Error::MacSourceUnsupported)
    ));

    let only_double = Set::of(vec![double(0, Answer::NoMatch, &calls)], no_cancel());
    assert!(matches!(only_double.key_for(1, 0), Err(Error::NoScalar)));
    assert!(calls.borrow().is_empty(), "key_for decrypted");
}

#[test]
fn test_empty_set_refuses_each_operation() {
    let set = Set::of(Vec::new(), no_cancel());
    let error = set.decrypt_bytes(b"x").expect_err("empty");
    assert!(error.any_crypt(&is_wrong), "{error:?}");
    assert!(
        matches!(error, Error::Crypt(Crypt::WrongIdentity)),
        "{error:?}"
    );
    assert!(matches!(
        set.key_id_for(1, 0),
        Err(Error::NotSingleIdentity)
    ));
    assert!(matches!(set.key_for(1, 0), Err(Error::NotSingleIdentity)));
    let mut out = Vec::new();
    let error = set.decrypt_to(&mut out, || &b""[..]).expect_err("empty");
    assert!(
        matches!(error, Error::Crypt(Crypt::WrongIdentity)),
        "{error:?}"
    );
}

// TestSetDecryptI13OneIdentityPerCall, with a counting double: each identity
// gets one call of envelope_age::decrypt, in decrypt order.
#[test]
fn test_each_identity_gets_one_decrypt_call_in_order() {
    let calls = log();
    let set = Set::of(
        (0..3).map(|i| double(i, Answer::NoMatch, &calls)).collect(),
        no_cancel(),
    );
    let error = set
        .decrypt_bytes(&age_file("x25519-1"))
        .expect_err("no match");
    assert_eq!(*calls.borrow(), [0, 1, 2]);
    assert_eq!(
        error.to_string(),
        "no identity matched the file\nno identity matched the file\nno identity matched the file"
    );

    calls.borrow_mut().clear();
    let mut out = Vec::new();
    let file = age_file("x25519-1");
    set.decrypt_to(&mut out, || file.as_slice())
        .expect_err("no match");
    assert_eq!(*calls.borrow(), [0, 1, 2]);
}

// TestSetNativeSuccessSkipsPlugin, the native half: a success stops the loop.
#[test]
fn test_success_stops_the_loop() {
    let calls = log();
    let set = Set::of(
        vec![
            identity(&age_key_line("a")),
            double(1, Answer::NoMatch, &calls),
        ],
        no_cancel(),
    );
    set.decrypt_bytes(&age_file("x25519-1")).expect("decrypt");
    let mut out = Vec::new();
    let file = age_file("x25519-1");
    set.decrypt_to(&mut out, || file.as_slice())
        .expect("decrypt");
    assert!(
        calls.borrow().is_empty(),
        "the loop went on after a success"
    );
}

// TestSetDecryptJoinedDiagnosisNamesSource, the native half: a malformed
// diagnosis is not hidden by the wrong identity after it.
#[test]
fn test_joined_error_keeps_each_diagnosis() {
    let calls = log();
    let set = Set::of(
        vec![
            double(0, Answer::WrongFileKey, &calls),
            identity(&age_key_line("b")),
        ],
        no_cancel(),
    );
    let error = set
        .decrypt_bytes(&age_file("x25519-1"))
        .expect_err("no open");
    assert_eq!(
        error.to_string(),
        "malformed age file\nno identity matched the file"
    );
    assert!(error.any_crypt(&is_malformed));
    assert!(error.any_crypt(&is_wrong));
    assert!(!error.to_string().contains("\n\n"));
    assert_no_identity_prefix(&error);
}

// TestSetDecryptNativeWrongIdentity.
#[test]
fn test_native_wrong_identity() {
    let dir = TempDir::new();
    let set = load_lines(&dir, &[age_key_line("b")]);
    let error = set.decrypt_bytes(&age_file("x25519-1")).expect_err("wrong");
    assert!(error.any_crypt(&is_wrong), "{error:?}");
    let mut out = Vec::new();
    let file = age_file("x25519-1");
    let error = set
        .decrypt_to(&mut out, || file.as_slice())
        .expect_err("wrong");
    assert!(error.any_crypt(&is_wrong), "{error:?}");
    assert!(out.is_empty());
}

// The payload error of one identity in decrypt_bytes does not stop the loop,
// as in Go: the next identity gives its own diagnosis.
#[test]
fn test_decrypt_bytes_payload_error_is_joined_with_the_next_attempt() {
    let mut file = age_file("x25519-1");
    let last = file.len() - 1;
    file[last] ^= 1;
    let set = Set::of(
        vec![identity(&age_key_line("a")), identity(&age_key_line("b"))],
        no_cancel(),
    );
    let error = set.decrypt_bytes(&file).expect_err("chunk");
    assert_eq!(
        error.to_string(),
        "failed to decrypt and authenticate payload chunk, file may be corrupted or tampered with\n\
         no identity matched the file"
    );
}

#[test]
fn test_decrypt_bytes_refuses_a_blob_over_the_cap_before_an_attempt() {
    let calls = log();
    let set = Set::of(vec![double(0, Answer::NoMatch, &calls)], no_cancel());
    let error = set
        .decrypt_bytes(&vec![0; envelope_crypt::MAX_BYTES + 1])
        .expect_err("too large");
    assert!(
        matches!(error, Error::Crypt(Crypt::BlobTooLarge)),
        "{error:?}"
    );
    assert!(calls.borrow().is_empty());
}

#[test]
fn test_decrypt_bytes_tries_a_blob_at_the_cap() {
    let calls = log();
    let set = Set::of(vec![double(0, Answer::NoMatch, &calls)], no_cancel());
    let mut blob = age_file("x25519-1");
    blob.resize(envelope_crypt::MAX_BYTES, 0);
    let result = set.decrypt_bytes(&blob);
    assert!(
        result.as_ref().is_err_and(|e| e.any_crypt(&is_wrong)),
        "{result:?}"
    );
    assert_eq!(*calls.borrow(), [0], "one attempt");
}

#[test]
fn test_cancel_before_the_first_attempt_tries_no_identity() {
    let calls = log();
    let cancel = Arc::new(AtomicBool::new(true));
    let set = Set::of(vec![double(0, Answer::NoMatch, &calls)], cancel);
    let error = set
        .decrypt_bytes(&age_file("x25519-1"))
        .expect_err("canceled");
    assert_eq!(error.to_string(), "context canceled");
    assert!(error.any_crypt(&is_canceled));
    assert!(calls.borrow().is_empty());
}

// The cancel check is next to the attempt: a cancel in the first attempt
// stops the loop before the second.
#[test]
fn test_cancel_during_an_attempt_stops_the_loop_before_the_next() {
    let calls = log();
    let cancel = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&cancel);
    let first = Identity::from_double(Double {
        id: 0,
        answer: Answer::NoMatch,
        log: Rc::clone(&calls),
        on_call: Some(Box::new(move || flag.store(true, Ordering::SeqCst))),
    });
    let set = Set::of(vec![first, double(1, Answer::NoMatch, &calls)], cancel);
    let error = set
        .decrypt_bytes(&age_file("x25519-1"))
        .expect_err("canceled");
    assert_eq!(
        error.to_string(),
        "no identity matched the file\ncontext canceled"
    );
    assert_eq!(*calls.borrow(), [0]);

    calls.borrow_mut().clear();
    set.cancel.store(false, Ordering::SeqCst);
    let mut out = Vec::new();
    let file = age_file("x25519-1");
    let error = set
        .decrypt_to(&mut out, || file.as_slice())
        .expect_err("canceled");
    assert!(error.any_crypt(&is_canceled), "{error:?}");
    assert_eq!(*calls.borrow(), [0]);
}

// TestSetDecryptToOpenOncePerAttempt, with a wrong identity first.
#[test]
fn test_decrypt_to_opens_once_per_attempt() {
    let set = Set::of(
        vec![identity(&age_key_line("b")), identity(&age_key_line("a"))],
        no_cancel(),
    );
    let file = age_file("x25519-1");
    let opens = Cell::new(0);
    let mut out = Vec::new();
    let n = set
        .decrypt_to(&mut out, || {
            opens.set(opens.get() + 1);
            file.as_slice()
        })
        .expect("decrypt");
    assert_eq!(opens.get(), 2);
    assert_eq!(n, 1000);
    assert_eq!(out.len(), 1000);
}

// TestSetDecryptToHeaderMACFailureIsRetried.
#[test]
fn test_decrypt_to_header_mac_failure_is_retried() {
    let calls = log();
    let set = Set::of(
        vec![
            double(0, Answer::WrongFileKey, &calls),
            identity(&age_key_line("a")),
        ],
        no_cancel(),
    );
    let file = age_file("x25519-1");
    let opens = Cell::new(0);
    let mut out = Vec::new();
    let n = set
        .decrypt_to(&mut out, || {
            opens.set(opens.get() + 1);
            file.as_slice()
        })
        .expect("decrypt");
    assert_eq!((opens.get(), n), (2, 1000));
}

// TestSetDecryptToChunkFailureIsTerminal.
#[test]
fn test_decrypt_to_chunk_failure_is_terminal() {
    let mut file = age_file("x25519-3");
    let last = file.len() - 1;
    file[last] ^= 1;
    let set = Set::of(
        vec![identity(&age_key_line("a")), identity(&age_key_line("b"))],
        no_cancel(),
    );
    let opens = Cell::new(0);
    let mut out = Vec::new();
    let error = set
        .decrypt_to(&mut out, || {
            opens.set(opens.get() + 1);
            file.as_slice()
        })
        .expect_err("chunk");
    let chunk = "failed to decrypt and authenticate payload chunk";
    assert_eq!(error.to_string().matches(chunk).count(), 1, "{error}");
    assert_eq!(opens.get(), 1);
    assert!(out.is_empty());
}

// A payload whose second chunk is corrupt: the error comes from the copy, and
// no second identity is tried.
#[test]
fn test_decrypt_to_second_chunk_failure_tries_no_second_identity() {
    let mut file = age_file("65537");
    let last = file.len() - 1;
    file[last] ^= 1;
    let calls = log();
    let set = Set::of(
        vec![
            identity(&age_key_line("a")),
            double(1, Answer::NoMatch, &calls),
        ],
        no_cancel(),
    );
    let opens = Cell::new(0);
    let mut out = Vec::new();
    let error = set
        .decrypt_to(&mut out, || {
            opens.set(opens.get() + 1);
            file.as_slice()
        })
        .expect_err("chunk");
    let reason = match &error {
        Error::Io(io_error) => PayloadError::of(io_error),
        _ => None,
    };
    assert_eq!(
        reason,
        Some(PayloadError::Chunk),
        "not a copy error: {error:?}"
    );
    assert!(calls.borrow().is_empty(), "a second identity was tried");
    assert_eq!(opens.get(), 1);
    assert_eq!(out.len(), 65536, "the first chunk is authentic");
}

/// A writer that keeps one byte of the first write and then fails it.
#[derive(Default)]
struct FailOnce {
    buf: Vec<u8>,
    failed: bool,
}

impl Write for FailOnce {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if !self.failed {
            self.failed = true;
            self.buf.push(data[0]);
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// TestDecryptToCopyFailureIsNotRetried.
#[test]
fn test_decrypt_to_copy_failure_is_not_retried() {
    let set = Set::of(
        vec![identity(&age_key_line("a")), identity(&age_key_line("b"))],
        no_cancel(),
    );
    let file = age_file("x25519-3");
    let opens = Cell::new(0);
    let mut dst = FailOnce::default();
    let error = set
        .decrypt_to(&mut dst, || {
            opens.set(opens.get() + 1);
            file.as_slice()
        })
        .expect_err("write");
    let Error::Io(io_error) = &error else {
        panic!("{error:?}");
    };
    assert_eq!(io_error.kind(), io::ErrorKind::UnexpectedEof);
    assert_eq!(opens.get(), 1);
    assert_eq!(dst.buf.len(), 1, "the single partial write");
}

// TestLoadSetNativesFirst, the native half: the -identity order.
#[test]
fn test_load_keeps_the_identity_order() {
    let dir = TempDir::new();
    let (a, b) = (age_key_line("a"), age_key_line("b"));
    let set = load_lines(&dir, &[b.clone(), format!("{a}\n{b}")]);
    let got: Vec<(String, PathBuf)> = set
        .identities()
        .iter()
        .map(|id| {
            (
                id.recipient_string().expect("recipient"),
                id.source().expect("source").to_path_buf(),
            )
        })
        .collect();
    let recipient = |line: &str| identity(line).recipient_string().expect("recipient");
    assert_eq!(
        got,
        [
            (recipient(&b), dir.join("id-0.txt")),
            (recipient(&a), dir.join("id-1.txt")),
            (recipient(&b), dir.join("id-1.txt")),
        ]
    );
}

// TestBareFileIdentity, the native cases.
#[test]
fn test_bare_file_identity() {
    let dir = TempDir::new();
    let a = age_key_line("a");
    assert!(load_lines(&dir, std::slice::from_ref(&a)).bare_file_identity());
    assert!(!load_lines(&dir, &[a.clone(), a.clone()]).bare_file_identity());
    assert!(!load_lines(&dir, &[format!("{a}\n{}", age_key_line("b"))]).bare_file_identity());
    // Two paths and one identity: the second file has only a comment.
    let comment = dir.write("comment.txt", b"# only\n");
    let one = dir.write("one.txt", format!("{a}\n").as_bytes());
    let set = Set::load(&[one, comment], no_cancel()).expect("load");
    assert_eq!(set.identities().len(), 1);
    assert!(!set.bare_file_identity(), "two paths");
    let calls = log();
    let mut doubles = Set::of(vec![double(0, Answer::NoMatch, &calls)], no_cancel());
    doubles.paths = 1;
    assert!(!doubles.bare_file_identity(), "no scalar");
}

#[test]
fn test_load_accepts_comments_blank_lines_and_crlf() {
    let dir = TempDir::new();
    let a = age_key_line("a");
    let body = format!("# operator comment\n\n{a}\r\r\r\n\r\n");
    let path = dir.write("id.txt", body.as_bytes());
    let comment = dir.write("comment.txt", b"# comment only\n\n");
    let set = Set::load(&[comment, path], no_cancel());
    let count = set.as_ref().map(|set| set.identities().len());
    assert!(matches!(count, Ok(1)), "{count:?}");
}

// TestLoadSetCommentOnly, and an empty file.
#[test]
fn test_load_with_no_identity_is_not_single_identity() {
    let dir = TempDir::new();
    for body in [&b"# comment only\n\n"[..], b"", b"\r\n"] {
        let path = dir.write("id.txt", body);
        let error = Set::load(&[path], no_cancel()).expect_err("no identity");
        assert!(matches!(error, Error::NotSingleIdentity), "{error:?}");
        assert_eq!(
            error.to_string(),
            "identity file must contain exactly one identity"
        );
    }
    let error = Set::load(&[], no_cancel()).expect_err("no path");
    assert!(matches!(error, Error::NotSingleIdentity), "{error:?}");
}

// TestLoadSetMalformedNoQuotedLine, and the lines that this stage does not
// load: each fails closed, with no part of the line in the error. The module
// `pin` has the cases of a bundle and of a plugin line.
#[test]
fn test_load_refuses_a_line_that_is_not_an_x25519_identity() {
    let dir = TempDir::new();
    let a = age_key_line("a");
    let lower = a.to_ascii_lowercase();
    let cases = [
        format!("{a}\nnot-an-identity\n"),
        format!("{lower}\n"),
        " ".to_owned() + &a,
        "AGE-PLUGIN-ENVTEST-1QQ\n".to_owned(),
        "AGE-SECRET-KEY-PQ-1QQ\n".to_owned(),
        format!("{IDENTITY_HRP}1\u{ff}\n"),
    ];
    for body in cases {
        let path = dir.write("id.txt", body.as_bytes());
        let error = Set::load(&[path], no_cancel()).expect_err("invalid");
        assert!(matches!(error, Error::InvalidIdentity), "{error:?}");
        assert_no_identity_prefix(&error);
    }
}

// The Go pre-scan gives bufio.ErrTooLong for a long line in each place of
// the file, before the parse of an earlier line.
#[test]
fn test_load_refuses_a_long_line_with_the_go_scanner_text() {
    let dir = TempDir::new();
    let long = "#".repeat(64 * 1024);
    for body in [
        format!("{}\n{long}\n", age_key_line("a")),
        format!("garbage\n{long}\n"),
        long.clone(),
    ] {
        let path = dir.write("id.txt", body.as_bytes());
        let result = Set::load(&[path], no_cancel());
        assert!(matches!(result, Err(Error::LineTooLong)), "{result:?}");
        let text = result.map(|_| ()).unwrap_err().to_string();
        assert_eq!(text, "bufio.Scanner: token too long");
    }
    let just_under = "#".repeat(64 * 1024 - 1);
    let body = format!("{just_under}\n{}\n", age_key_line("a"));
    let path = dir.write("id.txt", body.as_bytes());
    Set::load(&[path], no_cancel()).expect("a line of 65535 bytes is read");
}

// A later open failure must not replace an earlier parse failure.
#[test]
fn test_load_parses_each_path_before_it_opens_the_next() {
    let dir = TempDir::new();
    let garbage = dir.write("garbage.txt", b"not-an-identity\n");
    let missing = dir.join("missing.txt");
    let error = Set::load(&[garbage, missing.clone()], no_cancel()).expect_err("invalid");
    assert!(matches!(error, Error::InvalidIdentity), "{error:?}");

    let good = dir.write("good.txt", format!("{}\n", age_key_line("a")).as_bytes());
    let error = Set::load(&[good, missing.clone()], no_cancel()).expect_err("missing");
    assert_eq!(
        error.to_string(),
        format!("open {}: no such file or directory", missing.display())
    );
}

#[test]
fn test_from_files_is_load_of_read_files() {
    let dir = TempDir::new();
    let a = dir.write("a.txt", format!("{}\n", age_key_line("a")).as_bytes());
    let b = dir.write("b.txt", format!("{}\n", age_key_line("b")).as_bytes());
    let files = [
        IdentityFile::read(&a).expect("read"),
        IdentityFile::read(&b).expect("read"),
    ];
    let set = Set::from_files(&files, no_cancel()).expect("set");
    assert_eq!(set.identities().len(), 2);
    assert_eq!(set.identities()[1].source(), Some(b.as_path()));
    assert!(!set.bare_file_identity());
    let one = Set::from_files(&files[..1], no_cancel()).expect("set");
    assert!(one.bare_file_identity());
    let comment = dir.write("c.txt", b"# only\n");
    // Two files and one identity: not a bare file identity.
    let two = [
        IdentityFile::read(&a).expect("read"),
        IdentityFile::read(&comment).expect("read"),
    ];
    let set = Set::from_files(&two, no_cancel()).expect("set");
    assert_eq!(set.identities().len(), 1);
    assert!(!set.bare_file_identity(), "two files");
    let files = [IdentityFile::read(&comment).expect("read")];
    assert!(matches!(
        Set::from_files(&files, no_cancel()),
        Err(Error::NotSingleIdentity)
    ));
}

// BUG-001: the scalar is in a box from the parse. A move of an identity, a
// growth of a Vec and the construction of a set copy only the pointer.
#[test]
fn test_a_move_of_an_identity_does_not_move_the_scalar() {
    assert!(
        size_of::<Identity>() < size_of::<envelope_age::x25519::Identity>(),
        "the identity holds the scalar inline"
    );
    let dir = TempDir::new();
    let lines: Vec<String> = (0..9).map(|_| age_key_line("a")).collect();
    let path = dir.write("many.txt", lines.join("\n").as_bytes());
    let file = IdentityFile::read(&path).expect("read");
    let natives = file.natives().expect("natives");
    let before: Vec<usize> = natives.iter().map(Identity::key_address).collect();

    let mut grown = Vec::with_capacity(1);
    for identity in natives {
        grown.push(identity);
    }
    let after: Vec<usize> = grown.iter().map(Identity::key_address).collect();
    assert_eq!(after, before, "a Vec growth moved the scalar");

    let set = Set::new(grown, 1, no_cancel());
    let in_set: Vec<usize> = set.identities().iter().map(Identity::key_address).collect();
    assert_eq!(in_set, before, "the set moved the scalar");
}

#[test]
fn test_set_and_view_debug_show_no_key() {
    let dir = TempDir::new();
    let set = load_lines(&dir, &[age_key_line("a")]);
    let debug = format!("{set:?}");
    assert_eq!(debug, "Set { identities: 1, paths: 1, .. }");
    let keys = set.manifest_keys();
    assert_eq!(format!("{keys:?}"), "ManifestKeys { opener: None, .. }");
}

#[test]
fn test_identity_of_a_double_has_no_recipient_and_no_source() {
    let calls = log();
    let id = double(0, Answer::NoMatch, &calls);
    assert!(matches!(
        id.recipient_string(),
        Err(Error::NoNativeRecipient)
    ));
    assert_eq!(id.source(), None);
    assert!(!id.has_scalar());
    assert!(matches!(id.manifest_mac_key(), Err(Error::NoScalar)));
    assert!(identity(&age_key_line("a")).has_scalar());
    assert_eq!(identity(&age_key_line("a")).source(), None::<&Path>);
}

// The malformed fixtures through the set and the view, with the Go text.
#[test]
fn test_malformed_manifests_give_the_go_text() {
    let cases = [
        ("age-header-mac-flipped", "malformed age file"),
        ("age-unknown-stanza", "no identity matched the file"),
        (
            "age-payload-truncated",
            "failed to decrypt and authenticate payload chunk, file may be corrupted or tampered with",
        ),
        ("manifest-not-age", "malformed age file"),
        ("manifest-other-recipient", "no identity matched the file"),
        ("identity-other-x25519", "no identity matched the file"),
    ];
    let dir = TempDir::new();
    for (case, want) in cases {
        let case_dir = format!("malformed/{case}");
        let set = load_lines(&dir, &[set_line(&case_dir)]);
        let error = open_manifest(&set, &manifest_blob(&case_dir)).expect_err(case);
        assert_eq!(key_error(&error).to_string(), want, "{case}");
    }
}

// The helpers below read the fixtures. A fixture holds an identity in split
// form. The helpers assemble each identity line at run time, so that no
// tracked file holds one (`fixtures/README.md`).

/// The human-readable part of an identity line. The helpers add the
/// separator at run time.
const IDENTITY_HRP: &str = "AGE-SECRET-KEY-";

/// A new empty directory under the temporary directory. Drop removes it.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> TempDir {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "envelope-key-set-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create the temporary directory");
        TempDir(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// Writes `body` to the file `name` and gives its path.
    fn write(&self, name: &str, body: &[u8]) -> PathBuf {
        let path = self.join(name);
        fs::write(&path, body).expect("write the file");
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// The identity line of a `<prefix>identity.bech32data` file.
fn identity_line(bech32data: &Path) -> String {
    let data = String::from_utf8(read(bech32data)).expect("UTF-8");
    format!("{IDENTITY_HRP}1{}", data.trim_end())
}

/// The identity line of the key `name` of `fixtures/age/keys`.
fn age_key_line(name: &str) -> String {
    identity_line(&fixtures().join(format!("age/keys/{name}.identity.bech32data")))
}

/// The identity line of the shard set directory `set` of `fixtures`, for
/// example `v1-shardset` or `geometry/3-5`.
fn set_line(set: &str) -> String {
    identity_line(&fixtures().join(set).join("identity.bech32data"))
}

/// Gives the bytes of a hex string.
fn hex(text: &str) -> Vec<u8> {
    let text = text.trim_end();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// Asserts that the text of `error` holds no identity line prefix.
fn assert_no_identity_prefix(error: &Error) {
    for text in [error.to_string(), format!("{error:?}")] {
        let upper = text.to_ascii_uppercase();
        assert!(
            !upper.contains(IDENTITY_HRP),
            "the error holds the identity prefix"
        );
        // A diagnosis names the binary `age-plugin-<name>`, as in Go. The
        // prefix of a plugin line is in upper case.
        assert!(
            !text.contains("AGE-PLUGIN-"),
            "the error holds a plugin line"
        );
    }
}

/// The answer of a [`Double`].
#[derive(Clone, Copy)]
enum Answer {
    /// No stanza is for the identity.
    NoMatch,
    /// A file key that the header MAC refuses.
    WrongFileKey,
}

/// An identity double that records each call in a shared log and gives a
/// fixed answer. `on_call` runs in the call, before the answer.
struct Double {
    id: usize,
    answer: Answer,
    log: Rc<RefCell<Vec<usize>>>,
    on_call: Option<Box<dyn Fn()>>,
}

impl envelope_age::Identity for Double {
    fn unwrap(&self, _: &[Stanza]) -> Result<FileKey, UnwrapError> {
        self.log.borrow_mut().push(self.id);
        if let Some(on_call) = &self.on_call {
            on_call();
        }
        match self.answer {
            Answer::NoMatch => Err(UnwrapError::NoMatch),
            Answer::WrongFileKey => Ok(FileKey::new(&[7; 16])),
        }
    }
}

/// A shared counter of calls, for one double.
fn log() -> Rc<RefCell<Vec<usize>>> {
    Rc::new(RefCell::new(Vec::new()))
}
