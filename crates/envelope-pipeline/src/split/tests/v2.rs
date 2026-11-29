//! The v2 path of `split`: the ported cases of
//! `internal/pipeline/split_v2_test.go` that need no plugin process, the
//! rule of I-9, and the mixed v1 and v2 refusal of the input sets.

use super::*;
use crate::tests::kit::{FakePlugin, bind_create, native};
use crate::{BindMode, BindOptions};

/// A scratch directory with two native identities `a.txt` and `b.txt`, and
/// the bundle `bundle.txt` of `a.txt` with the recipient set `recorded`.
struct Bundled {
    dir: TempDir,
    a: PathBuf,
    rec_a: String,
    b: PathBuf,
    rec_b: String,
    bundle: PathBuf,
}

impl Bundled {
    /// The bundle records `a` only.
    fn new() -> Bundled {
        Bundled::with(|rec_a, _| vec![rec_a.to_owned()])
    }

    /// The bundle records the strings that `recorded` gives for `(a, b)`.
    fn with(recorded: impl Fn(&str, &str) -> Vec<String>) -> Bundled {
        let dir = TempDir::new();
        let (a, rec_a) = native(&dir, "a.txt");
        let (b, rec_b) = native(&dir, "b.txt");
        let bundle = dir.join("bundle.txt");
        let strings = recorded(&rec_a, &rec_b);
        let strings: Vec<&str> = strings.iter().map(String::as_str).collect();
        bind_create(std::slice::from_ref(&a), &strings, &bundle);
        Bundled {
            dir,
            a,
            rec_a,
            b,
            rec_b,
            bundle,
        }
    }

    /// Writes `payload` to `in.bin` and gives the options of a split of the
    /// bundle into `out`, with the recipient strings `recipients`.
    fn options(&self, payload: &[u8], out: &str, recipients: &[&str]) -> SplitOptions {
        fs::write(self.dir.join("in.bin"), payload).expect("write the input");
        SplitOptions {
            identity_path: self.bundle.clone(),
            in_path: self.dir.join("in.bin"),
            out_dir: self.dir.join(out),
            recipients: recipients.iter().map(OsString::from).collect(),
            k: 3,
            n: 5,
        }
    }

    /// A copy `name` of the bundle with the identity lines of `identity`:
    /// the same pin and the same recorded set.
    fn copy_with(&self, name: &str, identity: &Path) -> PathBuf {
        let copy = self.dir.join(name);
        fs::copy(&self.bundle, &copy).expect("copy the bundle");
        let mode = BindMode::ReplaceIdentity {
            bundle_path: copy.clone(),
            identity_paths: vec![identity.to_path_buf()],
        };
        Session::new(Cancel::default())
            .bind(&BindOptions { mode }, &mut Vec::new())
            .expect("replace the identity");
        copy
    }
}

fn split(options: &SplitOptions, deps: Deps) -> (Result<SplitReport, Error>, String) {
    let mut status = Vec::new();
    let result = Session::with_deps(Cancel::default(), deps).split(options, &mut status);
    (result, String::from_utf8(status).expect("UTF-8"))
}

/// Restores `shards` with `identities` into `out` and gives the bytes.
fn restore(identities: &[PathBuf], shards: &Path, out: &Path) -> Result<Vec<u8>, Error> {
    Session::new(Cancel::default()).restore(
        &RestoreOptions {
            identity_paths: identities.to_vec(),
            in_dirs: vec![shards.to_path_buf()],
            out_path: out.to_path_buf(),
        },
        &mut Vec::new(),
    )?;
    Ok(read_file(out))
}

/// The version, the MAC source and the MAC key id of `out/manifest.age`,
/// opened with the identity files `identities`.
fn fields_of(identities: &[PathBuf], out: &Path) -> (u32, u32, Vec<u8>) {
    let set = Set::load(identities, Arc::default()).expect("load");
    let keys = set.manifest_keys();
    let blob = read_file(out.join("manifest.age"));
    let manifest =
        envelope_manifest::open(&blob, &Bridge(&keys), &Bridge(&keys)).expect("open the manifest");
    let fields = manifest.fields();
    (fields.version, fields.mac_source, fields.mac_key_id.clone())
}

/// The MAC key id of the bundle at `path`.
fn key_id(path: &Path) -> Vec<u8> {
    envelope_key::Bundle::read(path)
        .expect("read the bundle")
        .mac_key_id()
        .to_vec()
}

/// The two status lines of a split of `ciphertext` bytes into 5 shards in
/// `out`.
fn status(ciphertext: u64, out: &Path) -> String {
    format!(
        "encrypted {ciphertext} bytes\nwrote 5 shards to {}\n",
        out.display()
    )
}

// I-9: v1 if and only if the identity is a bare file identity and there is
// no -recipient. The three cases: a bare file identity with no -recipient
// gives v1 with the scalar source and no key id. A bundle with no
// -recipient, and a bundle with -recipient, give v2 with the pin source and
// the key id of the bundle (TestSplitV2NeverMACSourceScalar). The fourth
// case, a bare file identity with -recipient, is
// test_split_file_identity_with_recipients_gives_err_no_pin.
#[test]
fn test_i9_manifest_version_follows_one_boolean() {
    let set = Bundled::new();
    let mut v1 = set.options(b"v1", "v1", &[]);
    v1.identity_path = set.a.clone();
    split(&v1, Deps::default()).0.expect("v1");
    assert_eq!(
        fields_of(std::slice::from_ref(&set.a), &v1.out_dir),
        (VERSION, MAC_SOURCE_SCALAR, Vec::new()),
        "bare file identity, no -recipient"
    );

    for (out, recipients) in [("recorded", vec![]), ("chosen", vec![set.rec_a.as_str()])] {
        let options = set.options(b"v2", out, &recipients);
        split(&options, Deps::default()).0.expect("v2");
        assert_eq!(
            fields_of(std::slice::from_ref(&set.bundle), &options.out_dir),
            (VERSION_PIN, MAC_SOURCE_PIN, key_id(&set.bundle)),
            "bundle, -recipient {recipients:?}"
        );
    }
}

// TestSplitFRYK05WrapOKUnwrapFails with a native identity: the bundle
// records only b, and its identity is a. The payload is encrypted to b,
// and then the pin does not unwrap. The error names the pin, the encrypt
// came first, no shard write started, and -out holds no file.
#[test]
fn test_split_pin_that_does_not_unwrap_writes_no_shard_and_no_manifest() {
    let set = Bundled::with(|_, rec_b| vec![rec_b.to_owned()]);
    let options = set.options(b"fr-yk-05-a", "out", &[]);
    let events = Rc::new(RefCell::new(Vec::new()));
    let (at_ciphertext, before_write) = (Rc::clone(&events), Rc::clone(&events));
    let deps = Deps {
        at_ciphertext: Some(Box::new(move |_| {
            at_ciphertext.borrow_mut().push("ciphertext".to_owned());
        })),
        before_shard_write: Some(Box::new(move |index, _| {
            before_write.borrow_mut().push(format!("shard {index}"));
        })),
        ..Deps::default()
    };
    let (result, status) = split(&options, deps);
    let error = result.expect_err("the pin does not unwrap");
    assert!(matches!(error, Error::Pin(_)), "{error:?}");
    assert!(
        error.to_string().starts_with("identity bundle pin: "),
        "{error}"
    );
    assert_eq!(*events.borrow(), ["ciphertext"]);
    assert!(status.is_empty(), "{status}");
    assert!(names(&options.out_dir).is_empty(), "a file was made");
}

// Go pinErr gives ErrPinCorrupt with no prefix. A bundle whose key id is
// not the id of its seed: the pin unwraps, the derived id does not match,
// and the split writes no shard and no manifest.
#[test]
fn test_split_pin_of_another_key_id_is_err_pin_corrupt() {
    let set = Bundled::new();
    let text = String::from_utf8(read_file(&set.bundle)).expect("UTF-8");
    let id_line = text
        .lines()
        .find(|line| line.starts_with("# envelope-mac-key-id: "))
        .expect("a key id line")
        .to_owned();
    let last = id_line.chars().last().expect("a character");
    let other = if last == '0' { '1' } else { '0' };
    let tampered = format!("{}{other}", &id_line[..id_line.len() - 1]);
    fs::write(&set.bundle, text.replace(&id_line, &tampered)).expect("write the bundle");
    let options = set.options(b"pin-corrupt", "out", &[]);
    let (result, status) = split(&options, Deps::default());
    let error = result.expect_err("a corrupt pin");
    assert!(
        matches!(error, Error::Key(envelope_key::Error::PinCorrupt(None))),
        "{error:?}"
    );
    assert_eq!(error.to_string(), "identity bundle pin is corrupt");
    assert!(status.is_empty(), "{status}");
    assert!(names(&options.out_dir).is_empty(), "a file was made");
}

// The pin is unwrapped at step 7 only, and a success writes the full set:
// the shards and the manifest of the recorded set, with the two status
// lines.
#[test]
fn test_split_with_a_bundle_writes_a_v2_set() {
    let set = Bundled::with(|a, b| vec![a.to_owned(), b.to_owned()]);
    let options = set.options(&opaque_bytes(3000), "shards", &[]);
    let (result, got) = split(&options, Deps::default());
    let report = result.expect("split");
    assert_eq!(got, status(report.ciphertext_len, &options.out_dir));
    assert_eq!(report.ciphertext_len, 3298, "two stanzas");
    assert_eq!(names(&options.out_dir), set_names(5));
    assert_eq!(mode(&options.out_dir), 0o700);
}

fn opaque_bytes(len: usize) -> Vec<u8> {
    crate::tests::kit::opaque(len)
}

// TestSplitPluginNativeEitherRestores with native keys: a set split to the
// recorded set {a, b} restores with the bundle of a alone, and with b and a
// copy of the bundle whose only identity is a plugin stub. The stub fails
// with its own diagnosis, and b opens the manifest and the pin (FR-RS-11).
#[test]
fn test_split_to_two_recipients_restores_with_each_identity() {
    let set = Bundled::with(|a, b| vec![a.to_owned(), b.to_owned()]);
    let payload = b"plugin-native-either";
    let options = set.options(payload, "shards", &[]);
    split(&options, Deps::default()).0.expect("split");

    let got = restore(
        std::slice::from_ref(&set.bundle),
        &options.out_dir,
        &set.dir.join("a.bin"),
    )
    .expect("restore with the bundle of a");
    assert_eq!(got, payload);
    let b_bundle = set.copy_with("b-bundle.txt", &set.b);
    let got = restore(&[b_bundle], &options.out_dir, &set.dir.join("b.bin"))
        .expect("restore with the bundle of b");
    assert_eq!(got, payload);

    let stub = set.dir.join("stub.txt");
    fs::write(&stub, format!("{}\n", plugin_stub())).expect("write the stub");
    let stub_bundle = set.copy_with("stub-bundle.txt", &stub);
    let got = restore(
        &[stub_bundle.clone(), set.b.clone()],
        &options.out_dir,
        &set.dir.join("paper.bin"),
    )
    .expect("restore with the stub bundle and b");
    assert_eq!(got, payload);

    let out = set.dir.join("stub.bin");
    let error = restore(&[stub_bundle], &options.out_dir, &out).expect_err("only a stub");
    assert_eq!(
        error.to_string(),
        format!(
            "age plugin binary is not installed: age-plugin-envfixture is not installed; \
             install it with Homebrew, Nix, your distro package, or cargo install: {}",
            options.out_dir.join("manifest.age").display()
        )
    );
    assert!(!out.exists() && !set.dir.join("stub.bin.partial").exists());
}

// TestSplitDuplicateRecipientOneStanza: three spellings of one recipient
// give one stanza in the payload header.
#[test]
fn test_split_duplicate_recipient_gives_one_stanza() {
    let set = Bundled::new();
    let padded = format!(" {} ", set.rec_a);
    let options = set.options(b"dup-stanza", "out", &[&set.rec_a, &set.rec_a, &padded]);
    let stanzas = Rc::new(Cell::new(0));
    let seen = Rc::clone(&stanzas);
    let deps = Deps {
        at_ciphertext: Some(Box::new(move |ciphertext| {
            seen.set(
                ciphertext
                    .split(|&byte| byte == b'\n')
                    .filter(|line| line.starts_with(b"-> "))
                    .count(),
            );
        })),
        ..Deps::default()
    };
    split(&options, deps).0.expect("split");
    assert_eq!(stanzas.get(), 1);
}

// TestSplitBadRecipient with a bundle: each bad string gives
// ErrBadRecipient with the quoted string, and -out is not made.
#[test]
fn test_split_bundle_with_a_bad_recipient() {
    let set = Bundled::new();
    for bad in ["correct horse battery staple", "not-a-recipient"] {
        let options = set.options(&[1], "out", &[bad]);
        let (result, status) = split(&options, Deps::default());
        let error = result.expect_err("bad");
        assert!(error.is_bad_recipient(), "{bad}: {error:?}");
        assert_eq!(
            error.to_string(),
            format!("not an age recipient: \"{bad}\"")
        );
        assert!(status.is_empty());
        assert!(!options.out_dir.exists(), "{bad}: -out was made");
    }
}

// TestSplitDisjointRecipientWarns: a -recipient set that shares no string
// with the recorded set gives the Go warning before the status lines. The
// payload is encrypted to the -recipient set: b and the bundle restore it,
// and the bundle alone does not. A set that shares a string gives no
// warning. The compare is on the strings as given, as in Go, so a padded
// copy of a recorded string also warns.
#[test]
fn test_split_disjoint_recipient_set_warns() {
    let set = Bundled::new();
    let payload = b"disjoint";
    let options = set.options(payload, "shards", &[&set.rec_b]);
    let (result, got) = split(&options, Deps::default());
    let report = result.expect("split");
    assert_eq!(
        got,
        format!(
            "recipient set shares no string with the bundle; a bundle identity will not \
             restore this payload\n{}",
            status(report.ciphertext_len, &options.out_dir)
        )
    );
    let got = restore(
        &[set.b.clone(), set.bundle.clone()],
        &options.out_dir,
        &set.dir.join("out.bin"),
    )
    .expect("restore with b and the bundle");
    assert_eq!(got, payload);
    restore(
        std::slice::from_ref(&set.bundle),
        &options.out_dir,
        &set.dir.join("bundle.bin"),
    )
    .expect_err("the bundle alone restored a set of b");

    let shared = set.options(payload, "shared", &[&set.rec_b, &set.rec_a]);
    let (result, got) = split(&shared, Deps::default());
    let report = result.expect("split");
    assert_eq!(got, status(report.ciphertext_len, &shared.out_dir));

    let padded = format!(" {}", set.rec_a);
    let options = set.options(payload, "padded", &[&padded]);
    let (result, got) = split(&options, Deps::default());
    result.expect("split");
    assert!(got.starts_with("recipient set shares no string"), "{got}");
}

// TestSplitMACSourceDecidedBeforeIn: a missing -in gives the error of the
// open for v1 and for v2. The v2 split unwraps no pin before the input.
#[test]
fn test_split_missing_input_is_the_open_error_for_each_version() {
    let set = Bundled::new();
    for identity in [&set.bundle, &set.a] {
        let mut options = set.options(&[1], "out", &[]);
        options.identity_path = identity.clone();
        options.in_path = set.dir.join("missing.bin");
        let error = split(&options, Deps::default()).0.expect_err("missing");
        assert_eq!(
            error.to_string(),
            format!(
                "open {}: no such file or directory",
                options.in_path.display()
            ),
            "{}",
            identity.display()
        );
        fs::remove_dir(&options.out_dir).expect("-out is empty");
    }
}

// TestSplitNoRecipientFromIdentity: a plugin stub with no -recipient gives
// the error of Go Single, not ErrNoLocalRecipient. The split never asks an
// identity for its recipient string: v1 uses new_recipient_set.
#[test]
fn test_split_plugin_stub_with_no_recipient() {
    let set = Bundled::new();
    let stub = set.dir.join("stub.txt");
    fs::write(&stub, format!("{}\n", plugin_stub())).expect("write the stub");
    let mut options = set.options(&[1], "out", &[]);
    options.identity_path = stub;
    let error = split(&options, Deps::default())
        .0
        .expect_err("no recipient");
    assert_eq!(error.to_string(), "identity file is invalid");
    assert!(!matches!(error, Error::NoLocalRecipient));
    assert!(!options.out_dir.exists());
    assert!(!include_str!("../../split.rs").contains("recipient_string("));
}

// The Go-written bundle that records a plugin recipient and a native
// recipient. With no -recipient, the split encrypts the payload to the
// recorded set through the plugin. The only identity of that bundle is the
// plugin stub, and the fake plugin finds no stanza for it in the unwrap of
// the pin. Thus the split fails after the encrypt and writes no shard. A copy of the bundle with
// the paper identity splits to the recorded set: the payload and the
// manifest start the plugin one time each, and the paper identity restores
// the set.
#[test]
fn test_split_recorded_plugin_recipient_encrypts_through_the_plugin() {
    let set = Bundled::new();
    let fixture_bundle = fixture("v2-plugin-and-native/bundle.txt");
    let fake = FakePlugin::default();
    let mut options = set.options(&opaque_bytes(100), "out", &[]);
    options.identity_path = fixture_bundle.clone();
    let mut got = Vec::new();
    let error = fake
        .session()
        .split(&options, &mut got)
        .expect_err("the stub does not unwrap the pin");
    assert!(matches!(error, Error::Pin(_)), "{error:?}");
    assert_eq!(fake.spawns(), 2, "the payload and the pin");
    assert!(got.is_empty(), "{got:?}");
    assert!(names(&options.out_dir).is_empty(), "a file was made");

    let paper = set.dir.join("paper.txt");
    crate::tests::kit::write_split_identity(
        &fixture("v2-plugin-and-native/paper.identity.bech32data"),
        &paper,
    );
    let paper_bundle = set.dir.join("paper-bundle.txt");
    fs::copy(&fixture_bundle, &paper_bundle).expect("copy");
    let mode = BindMode::ReplaceIdentity {
        bundle_path: paper_bundle.clone(),
        identity_paths: vec![paper.clone()],
    };
    Session::new(Cancel::default())
        .bind(&BindOptions { mode }, &mut Vec::new())
        .expect("replace the identity");
    let fake = FakePlugin::default();
    let mut options = set.options(&opaque_bytes(100), "paper", &[]);
    options.identity_path = paper_bundle;
    let mut got = Vec::new();
    let report = fake
        .session()
        .split(&options, &mut got)
        .expect("split to the recorded set");
    assert_eq!(
        String::from_utf8(got).expect("UTF-8"),
        status(report.ciphertext_len, &options.out_dir)
    );
    assert_eq!(
        fake.seen().spawns,
        vec![("envfixture".to_owned(), crate::plugin::Phase::Recipient); 2]
    );
    let got = restore(
        &[fixture_bundle, paper],
        &options.out_dir,
        &set.dir.join("out.bin"),
    )
    .expect("restore with the fixture bundle and the paper identity");
    assert_eq!(got, opaque_bytes(100));
}

// TestSplitDoesNotRewriteBundle: split -recipient keeps the bundle byte for
// byte.
#[test]
fn test_split_does_not_rewrite_the_bundle() {
    let set = Bundled::new();
    let before = read_file(&set.bundle);
    let options = set.options(b"no-rewrite", "out", &[&set.rec_b]);
    split(&options, Deps::default()).0.expect("split");
    assert_eq!(read_file(&set.bundle), before);
}

// TestSplitBindRestoreRoundTrip with native keys: a payload of 1 MiB, two
// parity shards removed, restores with the bundle.
#[test]
fn test_split_bind_restore_round_trip() {
    let set = Bundled::new();
    let payload: Vec<u8> = (0..1 << 20).map(|i: u32| i.to_le_bytes()[0]).collect();
    let options = set.options(&payload, "shards", &[]);
    split(&options, Deps::default()).0.expect("split");
    for index in [3, 4] {
        fs::remove_file(options.out_dir.join(format!("shard-{index:02}"))).expect("remove");
    }
    let got = restore(
        std::slice::from_ref(&set.bundle),
        &options.out_dir,
        &set.dir.join("out.bin"),
    )
    .expect("restore");
    assert!(got == payload, "the payload differs");
}

// The mixed refusal of the input sets (ADR 0010): a v1 set and a v2 set of
// the same identity in two -in directories both authenticate, and give the
// Go text for manifests of different versions, in each order. Two v2 sets
// give the text for one version.
#[test]
fn test_v1_and_v2_sets_in_two_directories_give_the_mixed_message() {
    let set = Bundled::new();
    let mut v1 = set.options(b"payload", "v1", &[]);
    v1.identity_path = set.a.clone();
    split(&v1, Deps::default()).0.expect("v1");
    let v2 = set.options(b"payload", "v2", &[]);
    split(&v2, Deps::default()).0.expect("v2");
    let again = set.options(b"payload", "again", &[]);
    split(&again, Deps::default()).0.expect("v2");

    let identities = vec![set.a.clone(), set.bundle.clone()];
    let manifest = |options: &SplitOptions| options.out_dir.join("manifest.age");
    for (first, second, tail) in [
        (
            &v1,
            &v2,
            ": these directories hold manifests from different splits",
        ),
        (
            &v2,
            &v1,
            ": these directories hold manifests from different splits",
        ),
        (&v2, &again, " describe different shard sets"),
    ] {
        let out = set.dir.join("out.bin");
        let error = Session::new(Cancel::default())
            .restore(
                &RestoreOptions {
                    identity_paths: identities.clone(),
                    in_dirs: vec![first.out_dir.clone(), second.out_dir.clone()],
                    out_path: out.clone(),
                },
                &mut Vec::new(),
            )
            .expect_err("conflict");
        assert_eq!(
            error.to_string(),
            format!(
                "conflicting manifests: {} and {}{tail}",
                manifest(first).display(),
                manifest(second).display()
            )
        );
        assert!(!out.exists());
    }
}
