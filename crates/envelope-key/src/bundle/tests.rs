//! The ported cases of `bundle_test.go` that need no plugin process, and the
//! Go-written bundles of `fixtures/v2-native` and
//! `fixtures/v2-plugin-and-native`.
//!
//! Each native identity line is made at run time or assembled from the split
//! form of a fixture, so that no tracked file holds one (R2). The plugin
//! identity line of `fixtures/v2-plugin-and-native` is read from the fixture.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use sha2::{Digest, Sha256};

use super::*;
use crate::identity::Identity;
use crate::identity_file::{BUNDLE_HEADER_PREFIX, PLUGIN_PREFIX, is_bundle};
use crate::recipients::{
    new_recipient_set,
    tests::{bech32, fake::FakeTransport, new_hybrid, parse_recipients},
};
use envelope_age::Secret;
use envelope_age::plugin::Phase;

mod plugin;

/// The human-readable part of an X25519 identity line. The tests add the
/// separator at run time (R2).
const IDENTITY_HRP: &str = "AGE-SECRET-KEY-";

/// A new empty directory under the temporary directory. Drop removes it.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> TempDir {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "envelope-key-bundle-{}-{}",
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

    fn entries(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.0)
            .expect("read the directory")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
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

/// The bytes of the bundle of `fixtures/v2-native`: `bundle.head`, then one
/// identity line for each name in `bundle.identities`. The digest is the
/// digest in `bundle.sha256`.
fn v2_native_bundle() -> Vec<u8> {
    let dir = fixtures().join("v2-native");
    let mut data = read(&dir.join("bundle.head"));
    let names = String::from_utf8(read(&dir.join("bundle.identities"))).expect("UTF-8");
    for name in names.lines() {
        data.extend_from_slice(identity_line(&dir.join(name)).as_bytes());
        data.push(b'\n');
    }
    let want = String::from_utf8(read(&dir.join("bundle.sha256"))).expect("UTF-8");
    let got = format!("{}  {}", lower_hex(&Sha256::digest(&data)), data.len());
    assert_eq!(
        got,
        want.trim_end(),
        "the assembled bundle is the Go bundle"
    );
    data
}

/// The bundle of `fixtures/v2-plugin-and-native`, as the Go binary wrote it.
fn plugin_and_native_bundle() -> Vec<u8> {
    read(&fixtures().join("v2-plugin-and-native/bundle.txt"))
}

/// The plugin identity line of `fixtures/v2-plugin-and-native`. The test
/// never shows the line.
fn fixture_plugin_line() -> String {
    String::from_utf8(plugin_and_native_bundle())
        .expect("UTF-8")
        .lines()
        .find(|line| line.starts_with(PLUGIN_PREFIX))
        .expect("a plugin line")
        .to_owned()
}

fn lower_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A new X25519 identity and its identity line, made at run time.
fn new_identity() -> (Identity, String) {
    let x25519 = envelope_age::x25519::Identity::generate().expect("generate");
    let line = x25519.to_identity_string().expose().to_string();
    (Identity::from_x25519(Box::new(x25519)), line)
}

fn recipient(identity: &Identity) -> String {
    identity.recipient_string().expect("recipient")
}

/// A new bundle of one X25519 identity, wrapped to its own recipient. Go
/// `mustNativeBundle`.
fn native_bundle() -> (Bundle, Identity) {
    let (identity, line) = new_identity();
    let set = new_recipient_set(&identity).expect("the set");
    let bundle = new_bundle(&[line], &set).expect("the bundle");
    (bundle, identity)
}

fn no_cancel() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

/// The identity set of `identity` alone, for an unwrap of the pin.
fn set_of(identity: Identity) -> Set {
    Set::of(vec![identity], no_cancel())
}

/// The seed in the pin of `bundle`, for `identity`.
fn seed_of(bundle: &Bundle, identity: &Identity) -> Secret<Vec<u8>> {
    envelope_crypt::decrypt_bytes(bundle.pin(), identity.age().expect("native"))
        .expect("the pin opens")
}

/// The name of the error class of a bundle sentinel. Each refusal must have
/// one class, as `errors.Is` matches one sentinel in the Go tests.
fn sentinel(error: &Error) -> &'static str {
    match error {
        Error::BundleVersion => "version",
        Error::BundleField => "field",
        Error::BundleTooLarge => "too large",
        Error::BundleNoRecipient { .. } => "no recipient",
        Error::InvalidIdentity => "invalid identity",
        Error::IdentityExists => "exists",
        Error::PinCorrupt(_) => "pin corrupt",
        _ => "other",
    }
}

/// Asserts that the text and the `Debug` output of `error` hold no identity
/// line prefix and no hardware name. Go `assertNoIdentityPrefix` and D11.
fn assert_no_identity_prefix(error: &Error) {
    for text in [error.to_string(), format!("{error:?}")] {
        let upper = text.to_ascii_uppercase();
        assert!(!upper.contains(IDENTITY_HRP), "the error holds a prefix");
        assert!(
            !upper.contains(PLUGIN_PREFIX),
            "the error holds a plugin line"
        );
        assert!(
            !text.to_lowercase().contains(&["yubi", "key"].concat()),
            "D11"
        );
    }
}

/// The lines of a bundle body, each with a newline.
fn join(lines: &[&str]) -> Vec<u8> {
    let mut out = lines.join("\n").into_bytes();
    out.push(b'\n');
    out
}

/// The parts of a valid bundle body: the header, a key id, a recipient, a
/// pin and an identity line.
struct Parts {
    mac: String,
    rec: String,
    pin: String,
    ident: String,
}

impl Parts {
    fn new() -> Parts {
        let (identity, ident) = new_identity();
        Parts {
            mac: format!("{FIELD_PREFIX}{MAC_KEY_ID_FIELD}: {}", "a".repeat(32)),
            rec: format!("{FIELD_PREFIX}{RECIPIENT_FIELD}: {}", recipient(&identity)),
            pin: format!(
                "{FIELD_PREFIX}{PIN_FIELD}: {}",
                base64::engine::general_purpose::STANDARD.encode(b"pin-fixture")
            ),
            ident,
        }
    }

    /// The body of a valid bundle.
    fn valid(&self) -> Vec<u8> {
        join(&[BUNDLE_HEADER, &self.mac, &self.rec, &self.pin, &self.ident])
    }
}

// The format of architecture section 4.6: the header, the key id, the
// recipients in order, the pin and the identity lines, each with a newline.
#[test]
fn test_marshal_writes_the_fields_in_the_fixed_order() {
    let (_, line) = new_identity();
    let bundle = Bundle {
        path: None,
        mac_key_id: std::array::from_fn(|i| u8::try_from(i).expect("< 16")),
        recipients: vec!["age1a".to_owned(), "age1b".to_owned()],
        pin: b"pin".to_vec(),
        identities: vec![Secret::new(line.clone()), Secret::new(line.clone())],
    };
    let want = format!(
        "# envelope-bundle: v1\n\
         # envelope-mac-key-id: 000102030405060708090a0b0c0d0e0f\n\
         # envelope-recipient: age1a\n\
         # envelope-recipient: age1b\n\
         # envelope-pin: cGlu\n\
         {line}\n{line}\n"
    );
    let data = bundle.marshal();
    assert!(
        data.expose().as_slice() == want.as_bytes(),
        "the bytes differ"
    );
    assert_eq!(
        data.expose().capacity(),
        data.expose().len(),
        "one buffer of the exact size"
    );
}

#[test]
fn test_header_starts_with_the_prefix_of_is_bundle() {
    assert!(BUNDLE_HEADER.starts_with(BUNDLE_HEADER_PREFIX));
    assert!(is_bundle(BUNDLE_HEADER.as_bytes()));
    assert!(is_bundle(b"\n  # envelope-bundle: v2\n"));
    assert!(!is_bundle(b"# a comment\n# envelope-bundle: v1\n"));
}

// The acceptance criterion: the Go-written bundle of fixtures/v2-native
// parses, and marshal gives the same bytes.
#[test]
fn test_v2_native_bundle_round_trips_byte_identically() {
    let data = v2_native_bundle();
    let bundle = Bundle::parse(&data).expect("the Go bundle parses");
    assert_eq!(
        lower_hex(bundle.mac_key_id()),
        "652bca04e4c0c212e25f2d961e0f4b22"
    );
    assert_eq!(
        bundle.recipients(),
        [
            "age1h6hlyum45ul4ydnj5cdqtr8a96ws9pwkms79s95fd537uusdnc0st6utkz",
            "age1u9u7dcqgefh2vn8hjwnly22nhz9v3493wcrkn0dfphnnz4u8w4wqecvtaj"
        ]
    );
    assert_eq!(bundle.identity_lines().len(), 2);
    assert!(
        bundle.marshal().expose().as_slice() == data.as_slice(),
        "the bytes differ"
    );
}

// Architecture section 8: a Go bundle with a plugin identity line and a
// plugin recipient parses, and marshal gives the same bytes.
#[test]
fn test_plugin_and_native_bundle_round_trips_byte_identically() {
    let data = plugin_and_native_bundle();
    let bundle = Bundle::parse(&data).expect("the Go bundle parses");
    assert_eq!(
        lower_hex(bundle.mac_key_id()),
        "e07f903c40d0331cb0f3fb6d9d2f618e"
    );
    assert_eq!(bundle.recipients().len(), 2);
    assert!(bundle.recipients()[0].starts_with("age1envfixture1"));
    assert_eq!(bundle.identity_lines().len(), 1);
    assert!(
        bundle
            .identity_lines()
            .all(|line| line.starts_with(PLUGIN_PREFIX))
    );
    assert!(
        bundle.marshal().expose().as_slice() == data.as_slice(),
        "the bytes differ"
    );
}

// TestBundleRefusalMatrix: each refusal gives its sentinel and no other.
#[test]
fn test_parse_refusal_matrix() {
    let p = Parts::new();
    let h = BUNDLE_HEADER;
    let field = |key: &str, value: &str| format!("{FIELD_PREFIX}{key}: {value}");
    let two_spaces = format!("{FIELD_PREFIX}{MAC_KEY_ID_FIELD}:  {}", "a".repeat(32));
    let leading_space = format!(" {}", p.mac);
    let hex30 = field(MAC_KEY_ID_FIELD, &"a".repeat(30));
    let upper = field(MAC_KEY_ID_FIELD, &"A".repeat(32));
    let bad_pin = field(PIN_FIELD, "not-base64!!");
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("missing header", join(&[&p.mac, &p.ident]), "version"),
        (
            "v2 header",
            join(&["# envelope-bundle: v2", &p.mac, &p.ident]),
            "version",
        ),
        (
            "two spaces after colon",
            join(&[h, &two_spaces, &p.rec, &p.pin, &p.ident]),
            "field",
        ),
        (
            "leading space before hash",
            join(&[h, &leading_space, &p.rec, &p.pin, &p.ident]),
            "field",
        ),
        (
            "unknown envelope field",
            join(&[h, "# envelope-foo: bar", &p.mac, &p.rec, &p.pin, &p.ident]),
            "field",
        ),
        (
            "missing mac-key-id",
            join(&[h, &p.rec, &p.pin, &p.ident]),
            "field",
        ),
        (
            "30-hex mac-key-id",
            join(&[h, &hex30, &p.rec, &p.pin, &p.ident]),
            "field",
        ),
        (
            "uppercase-hex mac-key-id",
            join(&[h, &upper, &p.rec, &p.pin, &p.ident]),
            "field",
        ),
        (
            "zero recipients",
            join(&[h, &p.mac, &p.pin, &p.ident]),
            "no recipient",
        ),
        (
            "zero identity lines",
            join(&[h, &p.mac, &p.rec, &p.pin]),
            "invalid identity",
        ),
        ("65 KiB file", vec![b'a'; 65 << 10], "too large"),
        (
            "non-base64 pin",
            join(&[h, &p.mac, &p.rec, &bad_pin, &p.ident]),
            "field",
        ),
    ];
    assert_eq!(cases.len(), 12);
    let dir = TempDir::new();
    for (name, body, want) in cases {
        let path = dir.join(name);
        fs::write(&path, &body).expect("write");
        let error = Bundle::read(&path).expect_err(name);
        assert_no_identity_prefix(&error);
        assert_eq!(sentinel(&error), want, "{name}");
        let error = Bundle::parse(&body).expect_err(name);
        assert_eq!(sentinel(&error), want, "{name}");
    }
    assert!(Bundle::parse(&p.valid()).is_ok(), "the control parses");
}

#[test]
fn test_bundle_errors_have_the_go_texts() {
    let cases = [
        (
            Error::BundleVersion,
            "identity bundle version is not supported",
        ),
        (
            Error::BundleField,
            "identity bundle has an unknown or malformed field",
        ),
        (Error::BundleTooLarge, "identity bundle exceeds size limit"),
        (
            Error::BundleNoRecipient { listing: false },
            "identity bundle requires at least one recipient",
        ),
        (
            Error::BundleNoRecipient { listing: true },
            "identity bundle requires at least one recipient: get the public \
             recipient from the plugin's own listing",
        ),
        (Error::PinCorrupt(None), "identity bundle pin is corrupt"),
        (
            Error::PinCorrupt(Some(Box::new(Error::Joined(vec![
                Error::Crypt(envelope_crypt::Error::WrongIdentity),
                Error::Crypt(envelope_crypt::Error::MalformedAge),
            ])))),
            "identity bundle pin is corrupt: no identity matched the file\nmalformed age file",
        ),
    ];
    for (error, want) in cases {
        assert_eq!(error.to_string(), want, "{error:?}");
    }
}

// The line rules of architecture section 4.6 that the Go matrix does not
// name.
#[test]
fn test_parse_line_rules() {
    let p = Parts::new();
    let h = BUNDLE_HEADER;
    let bundle_again = "# envelope-bundle: v1";
    let no_space = format!("{FIELD_PREFIX}{RECIPIENT_FIELD}:x");
    let empty_rec = format!("{FIELD_PREFIX}{RECIPIENT_FIELD}: ");
    let blank_rec = format!("{FIELD_PREFIX}{RECIPIENT_FIELD}:  \t");
    let upper_key = "# envelope-Pin: x";
    let no_key = "# envelope-: x";
    let no_colon = "# envelope-recipient";
    let tab = format!("\t{}", p.ident);
    let comment_hash = format!("#{}", p.ident);
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "two key ids",
            join(&[h, &p.mac, &p.mac, &p.rec, &p.pin, &p.ident]),
            "field",
        ),
        (
            "two pins",
            join(&[h, &p.mac, &p.rec, &p.pin, &p.pin, &p.ident]),
            "field",
        ),
        (
            "a second header",
            join(&[h, bundle_again, &p.mac, &p.rec, &p.pin, &p.ident]),
            "field",
        ),
        (
            "no space after colon",
            join(&[h, &p.mac, &no_space, &p.rec, &p.pin, &p.ident]),
            "field",
        ),
        (
            "empty recipient",
            join(&[h, &p.mac, &empty_rec, &p.rec, &p.pin, &p.ident]),
            "field",
        ),
        (
            "blank recipient",
            join(&[h, &p.mac, &blank_rec, &p.rec, &p.pin, &p.ident]),
            "field",
        ),
        (
            "uppercase key",
            join(&[h, &p.mac, upper_key, &p.rec, &p.pin, &p.ident]),
            "field",
        ),
        (
            "empty key",
            join(&[h, &p.mac, no_key, &p.rec, &p.pin, &p.ident]),
            "field",
        ),
        (
            "no colon",
            join(&[h, &p.mac, no_colon, &p.rec, &p.pin, &p.ident]),
            "field",
        ),
        (
            "tab before a line",
            join(&[h, &p.mac, &p.rec, &p.pin, &tab]),
            "field",
        ),
        (
            "header with a space before it",
            join(&[" # envelope-bundle: v1", &p.mac, &p.rec, &p.pin, &p.ident]),
            "version",
        ),
        ("empty file", Vec::new(), "version"),
        ("blank lines only", b"\n\r\n\n".to_vec(), "version"),
        (
            "not UTF-8",
            [p.valid(), b"\xff\n".to_vec()].concat(),
            "invalid identity",
        ),
        (
            "a line that is not an identity",
            join(&[h, &p.mac, &p.rec, &p.pin, "garbage"]),
            "invalid identity",
        ),
        (
            "an identity line after a hash",
            join(&[h, &p.mac, &p.rec, &p.pin, &comment_hash]),
            "invalid identity",
        ),
    ];
    for (name, body, want) in cases {
        let error = Bundle::parse(&body).expect_err(name);
        assert_no_identity_prefix(&error);
        assert_eq!(sentinel(&error), want, "{name}");
    }
}

// A plain comment is skipped, blank lines and CRLF are accepted, and a
// duplicate recipient is kept one time, after the trim.
#[test]
fn test_parse_accepts_comments_blank_lines_and_crlf() {
    let p = Parts::new();
    let rec = p
        .rec
        .strip_prefix(&format!("{FIELD_PREFIX}{RECIPIENT_FIELD}: "))
        .expect("a value");
    let spaced = format!("{FIELD_PREFIX}{RECIPIENT_FIELD}: {rec} \t");
    let other = format!("{FIELD_PREFIX}{RECIPIENT_FIELD}: age1other");
    let body = join(&[
        "",
        &format!("{BUNDLE_HEADER}\r"),
        "# a plain comment",
        "#envelope-foo: not a field",
        &p.mac,
        "",
        &spaced,
        &other,
        &format!("{}\r\r", p.rec),
        &p.pin,
        &format!("{}\r", p.ident),
    ]);
    let bundle = Bundle::parse(&body).expect("parses");
    assert_eq!(bundle.recipients(), [rec, "age1other"]);
    assert_eq!(bundle.pin(), b"pin-fixture");
    assert_eq!(bundle.mac_key_id(), &[0xaa; MAC_KEY_ID_LEN]);
    let lines: Vec<&str> = bundle.identity_lines().collect();
    assert!(lines == [p.ident.as_str()], "the line is kept with no CR");
    assert!(bundle.path().is_none());
}

// The Go reader of the pin is `base64.StdEncoding`: padding is required,
// padding bits that are not zero are accepted, and a carriage return in the
// value is ignored.
#[test]
fn test_parse_reads_the_pin_as_go_std_encoding() {
    let p = Parts::new();
    let with_pin = |value: &str| {
        let pin = format!("{FIELD_PREFIX}{PIN_FIELD}: {value}");
        Bundle::parse(&join(&[BUNDLE_HEADER, &p.mac, &p.rec, &pin, &p.ident]))
    };
    let pin = |value: &str| with_pin(value).expect(value).pin().to_vec();
    assert_eq!(pin("cGlu"), b"pin");
    assert_eq!(pin("YQ=="), b"a");
    assert_eq!(pin("YR=="), b"a", "padding bits that are not zero");
    assert_eq!(pin("YW\rJj"), b"abc", "a carriage return is ignored");
    for bad in [
        "", "YQ", "YQ=", "YQ===", "Y===", "YQ==YQ==", "cGlu ", " cGlu", "cG-u",
    ] {
        let error = with_pin(bad).expect_err(bad);
        assert_eq!(sentinel(&error), "field", "{bad:?}");
    }
}

// The size limit is 64 KiB for the full file, and a line of 64 KiB stops the
// scan as in Go.
#[test]
fn test_parse_size_limit_is_64_kib() {
    let p = Parts::new();
    let mut body = p.valid();
    let comment = format!("# {}\n", "x".repeat(BUNDLE_MAX_BYTES - body.len() - 3));
    body.extend_from_slice(comment.as_bytes());
    assert_eq!(body.len(), BUNDLE_MAX_BYTES);
    assert!(Bundle::parse(&body).is_ok(), "a file of 64 KiB parses");
    body.push(b'\n');
    assert_eq!(
        sentinel(&Bundle::parse(&body).expect_err("long")),
        "too large"
    );
    let one_line = vec![b'#'; BUNDLE_MAX_BYTES];
    assert_eq!(
        sentinel(&Bundle::parse(&one_line).expect_err("long")),
        "too large"
    );
}

// Go `validateIdentityLine`: a hybrid identity line is a line that
// `ParseIdentities` of age parses. A line with the hybrid prefix that age
// does not parse is ErrInvalidIdentity, with no part of the line.
#[test]
fn test_parse_hybrid_identity_lines() {
    let p = Parts::new();
    let line = new_hybrid_line();
    let bundle = Bundle::parse(&join(&[BUNDLE_HEADER, &p.mac, &p.rec, &p.pin, &line]))
        .expect("a hybrid line parses");
    assert!(bundle.identity_lines().eq([line.as_str()]));
    let mut corrupt = line.clone();
    let last = corrupt.pop().expect("a character");
    corrupt.push(if last == 'Q' { 'P' } else { 'Q' });
    for other in [
        format!("{IDENTITY_HRP}PQ-1QQQQ"),
        format!("{IDENTITY_HRP}PQ-XQQQQ"),
        corrupt,
        line.to_ascii_lowercase(),
        bech32(&format!("{IDENTITY_HRP}PQ-"), &[7; 31]),
    ] {
        let error = Bundle::parse(&join(&[BUNDLE_HEADER, &p.mac, &p.rec, &p.pin, &other]))
            .expect_err("invalid");
        assert!(matches!(error, Error::InvalidIdentity), "{error:?}");
        assert_no_identity_prefix(&error);
    }
    // An error after the hybrid line is the error of the bundle, as in Go.
    for (name, tail, want) in [
        ("garbage", "garbage", "invalid identity"),
        ("field", "# envelope-unknown: x", "field"),
    ] {
        let error = Bundle::parse(&join(&[BUNDLE_HEADER, &p.mac, &p.rec, &p.pin, &line, tail]))
            .expect_err("after");
        assert_eq!(sentinel(&error), want, "{name}");
    }
}

/// A new hybrid identity line, made at run time.
fn new_hybrid_line() -> String {
    envelope_age::hybrid::Identity::generate()
        .expect("generate")
        .to_identity_string()
        .expose()
        .to_string()
}

/// The Go-written bundle of `fixtures/v2-hybrid`.
fn v2_hybrid_bundle() -> Vec<u8> {
    read(&fixtures().join("v2-hybrid/bundle.txt"))
}

// The acceptance criterion: the Go-written bundle of fixtures/v2-hybrid
// parses, and marshal gives the same bytes. Its hybrid identity unwraps the
// pin to a seed of the recorded key id.
#[test]
fn test_v2_hybrid_bundle_round_trips_byte_identically() {
    let data = v2_hybrid_bundle();
    let parsed = Bundle::parse(&data);
    assert!(
        parsed.is_ok(),
        "the Go bundle does not parse: {:?}",
        parsed.as_ref().err()
    );
    let bundle = parsed.expect("the Go bundle parses");
    let want = fs::read_to_string(fixtures().join("v2-hybrid/pq.recipient.txt")).expect("read");
    assert_eq!(bundle.recipients(), [want.trim_end()]);
    assert_eq!(bundle.identity_lines().len(), 1);
    assert!(
        bundle.marshal().expose().as_slice() == data.as_slice(),
        "the bytes differ"
    );
    let file = IdentityFile::read(&fixtures().join("v2-hybrid/pq.identity.txt")).expect("read");
    let set = Set::of(file.natives().expect("the hybrid identity"), no_cancel());
    let seed = unwrap_pin(&set, bundle.pin(), bundle.mac_key_id()).expect("the pin unwraps");
    assert_eq!(&derive_pin_mac_key_id(seed.as_bytes()), bundle.mac_key_id());
}

// A bundle of hybrid keys: new_bundle wraps the seed to the hybrid
// recipients, add_recipients wraps the same seed to one more hybrid
// recipient, and replace_identities takes a hybrid line. The key id does
// not change.
#[test]
fn test_bundle_of_hybrid_keys() {
    let hybrid = envelope_age::hybrid::Identity::generate().expect("generate");
    let line = hybrid.to_identity_string().expose().to_string();
    let recipient = hybrid.to_recipient().to_string();
    let identity = Identity::from_hybrid(Box::new(hybrid));
    let set = parse_recipients(&[&recipient]).expect("parse");
    let mut bundle = new_bundle(&[line.as_str()], &set).expect("the bundle");
    assert_eq!(bundle.recipients(), std::slice::from_ref(&recipient));
    assert!(bundle.identity_lines().eq([line.as_str()]));
    let seed = seed_of(&bundle, &identity);
    let seed_bytes: &[u8; 32] = seed.expose().as_slice().try_into().expect("32 bytes");
    assert_eq!(&derive_pin_mac_key_id(seed_bytes), bundle.mac_key_id());

    let key_id = *bundle.mac_key_id();
    let (other, other_recipient) = new_hybrid();
    let extra = parse_recipients(&[&other_recipient]).expect("parse");
    bundle
        .add_recipients(&set_of(identity), &extra)
        .expect("add a hybrid recipient");
    assert_eq!(bundle.recipients(), [recipient, other_recipient]);
    assert_eq!(bundle.mac_key_id(), &key_id);
    assert!(seed_of(&bundle, &other).expose() == seed.expose());

    let replacement = new_hybrid_line();
    bundle
        .replace_identities(&[replacement.as_str()])
        .expect("a hybrid line");
    assert!(bundle.identity_lines().eq([replacement.as_str()]));
    assert_eq!(bundle.mac_key_id(), &key_id);
}

// Go `plugin.ParseIdentity`: a bech32 line whose human-readable part is
// `AGE-PLUGIN-<name>-` with a valid plugin name. No process starts.
#[test]
fn test_parse_plugin_identity_lines() {
    let p = Parts::new();
    let with_line =
        |line: &str| Bundle::parse(&join(&[BUNDLE_HEADER, &p.mac, &p.rec, &p.pin, line]));
    for good in [
        fixture_plugin_line(),
        bech32("AGE-PLUGIN-ENVTEST-", &[1; 20]),
        bech32("AGE-PLUGIN-A.B_C+D-", &[1; 3]),
    ] {
        let bundle = with_line(&good).expect("a plugin line");
        assert!(bundle.identity_lines().eq([good.as_str()]));
    }
    let mut bad_checksum = fixture_plugin_line();
    let last = bad_checksum.pop().expect("a character");
    bad_checksum.push(if last == 'Q' { 'P' } else { 'Q' });
    for bad in [
        bad_checksum,
        bech32("AGE-PLUGIN-ENVTEST", &[1; 20]),
        bech32("AGE-PLUGIN--", &[1; 20]),
        bech32("AGE-PLUGIN-A/B-", &[1; 20]),
        "AGE-PLUGIN-".to_owned(),
        format!("{}x", bech32("AGE-PLUGIN-ENVTEST-", &[1; 20])),
    ] {
        let error = with_line(&bad).expect_err("refused");
        assert_no_identity_prefix(&error);
        assert!(matches!(error, Error::InvalidIdentity), "{error:?}");
    }
}

// The human-readable part of a bech32 string has at most 83 characters, so
// a plugin name has at most 71 characters. Go has no limit.
#[test]
fn test_parse_plugin_name_of_more_than_71_characters_is_refused() {
    let p = Parts::new();
    let with_name = |len: usize| {
        let line = bech32(&format!("AGE-PLUGIN-{}-", "N".repeat(len)), &[1; 4]);
        Bundle::parse(&join(&[BUNDLE_HEADER, &p.mac, &p.rec, &p.pin, &line]))
    };
    assert!(with_name(71).is_ok());
    let error = with_name(72).expect_err("long");
    assert!(matches!(error, Error::InvalidIdentity), "{error:?}");
}

#[test]
fn test_bundle_debug_shows_no_identity_line() {
    let (bundle, _) = native_bundle();
    let debug = format!("{bundle:?}");
    assert!(!debug.to_ascii_uppercase().contains(IDENTITY_HRP), "a line");
    assert!(debug.contains(&lower_hex(bundle.mac_key_id())), "{debug}");
    assert!(debug.contains("recipients: 1"), "{debug}");
    assert!(debug.contains("identities: 1"), "{debug}");
}

// The encoded bundle holds the identity lines. Its Debug output is the
// fixed text of the secret type (I-17).
#[test]
fn test_debug_of_the_encoded_bundle_shows_no_identity_line() {
    let (bundle, _) = native_bundle();
    let data = bundle.marshal();
    for debug in [format!("{data:?}"), format!("{data:#?}")] {
        assert_eq!(debug, "Secret([REDACTED])");
    }
}

// The parser does not check a recorded recipient, so a recipient field can
// hold an identity line. The Debug output shows only the count of the
// recipients (I-17). No failure message prints the line.
#[test]
fn test_bundle_debug_shows_no_identity_line_in_a_recipient_field() {
    let p = Parts::new();
    let secret = format!("{FIELD_PREFIX}{RECIPIENT_FIELD}: {}", p.ident);
    let bundle = Bundle::parse(&join(&[BUNDLE_HEADER, &p.mac, &secret, &p.pin, &p.ident]))
        .map_err(|e| sentinel(&e))
        .expect("the bundle parses");
    let debug = format!("{bundle:?}");
    assert!(
        !debug.to_ascii_uppercase().contains(IDENTITY_HRP),
        "the Debug output holds the identity prefix"
    );
    assert!(
        !debug.contains(&p.ident[IDENTITY_HRP.len()..]),
        "the Debug output holds the identity line"
    );
    assert!(debug.contains("recipients: 1"), "the count is not shown");
}

// TestPinWrappedToRecordedRecipients: the recorded set is the wrap set, each
// recorded identity unwraps the same seed, the seed derives the key id, and
// an identity that is not recorded gives ErrWrongIdentity.
#[test]
fn test_pin_is_wrapped_to_the_recorded_recipients() {
    let (a, line_a) = new_identity();
    let (c, line_c) = new_identity();
    let (sa, sc) = (recipient(&a), recipient(&c));
    let set = parse_recipients(&[sa.as_str(), sc.as_str()]).expect("the set");
    let bundle = new_bundle(&[line_a, line_c], &set).expect("the bundle");
    assert_eq!(bundle.recipients(), [sa, sc]);
    let seed_a = seed_of(&bundle, &a);
    let seed_c = seed_of(&bundle, &c);
    assert_eq!(seed_a.expose().len(), SEED_LEN);
    assert!(
        seed_a.expose() == seed_c.expose(),
        "one seed for each recipient"
    );
    let seed: &[u8; SEED_LEN] = seed_a.expose().as_slice().try_into().expect("32 bytes");
    assert_eq!(&derive_pin_mac_key_id(seed), bundle.mac_key_id());
    let (other, _) = new_identity();
    let error = envelope_crypt::decrypt_bytes(bundle.pin(), other.age().expect("native"))
        .expect_err("other");
    assert!(
        matches!(error, envelope_crypt::Error::WrongIdentity),
        "{error:?}"
    );
}

// Two bundles have two seeds.
#[test]
fn test_new_bundle_makes_a_new_seed_each_time() {
    let (identity, line) = new_identity();
    let set = new_recipient_set(&identity).expect("the set");
    let one = new_bundle(&[line.as_str()], &set).expect("one");
    let two = new_bundle(&[line.as_str()], &set).expect("two");
    assert_ne!(one.mac_key_id(), two.mac_key_id());
    assert!(seed_of(&one, &identity).expose() != seed_of(&two, &identity).expose());
}

// TestNewBundleNoRecipient: an empty set gives the sentinel with the text of
// the plugin listing, and no bundle.
#[test]
fn test_new_bundle_with_no_recipient_is_refused() {
    let empty = parse_recipients::<&str>(&[]).expect("an empty set");
    let error = new_bundle(&[fixture_plugin_line()], &empty).expect_err("no recipient");
    assert!(
        matches!(error, Error::BundleNoRecipient { listing: true }),
        "{error:?}"
    );
    let text = error.to_string();
    assert!(text.contains("listing"), "{text}");
    assert!(!text.contains("--list"), "{text}");
    assert_no_identity_prefix(&error);
}

// The identity lines of a new bundle: the rules of Go
// `normalizeIdentityLines`.
#[test]
fn test_new_bundle_checks_each_identity_line() {
    let (identity, line) = new_identity();
    let set = new_recipient_set(&identity).expect("the set");
    let bundle = new_bundle(&[format!("{line}\r\r")], &set).expect("a CR is removed");
    assert!(bundle.identity_lines().eq([line.as_str()]));
    let plugin = new_bundle(&[fixture_plugin_line()], &set).expect("a plugin line");
    assert!(plugin.identity_lines().eq([fixture_plugin_line().as_str()]));
    let hybrid = new_hybrid_line();
    let both = new_bundle(&[line.as_str(), hybrid.as_str()], &set).expect("a hybrid line");
    assert!(both.identity_lines().eq([line.as_str(), hybrid.as_str()]));
    for (lines, want) in [
        (Vec::new(), "invalid identity"),
        (vec![String::new()], "invalid identity"),
        (vec!["\r".to_owned()], "invalid identity"),
        (vec![format!("{line}\n")], "invalid identity"),
        (vec![format!("{line}\n{line}")], "invalid identity"),
        (vec![format!("# {line}")], "invalid identity"),
        (vec![line.clone(), "garbage".to_owned()], "invalid identity"),
        (vec![format!(" {line}")], "invalid identity"),
        (vec![format!("{IDENTITY_HRP}PQ-1QQQQ")], "invalid identity"),
        (
            vec![hybrid.clone(), "garbage".to_owned()],
            "invalid identity",
        ),
        (
            vec!["garbage".to_owned(), hybrid.clone()],
            "invalid identity",
        ),
    ] {
        let error = new_bundle(&lines, &set).expect_err("refused");
        assert_no_identity_prefix(&error);
        assert_eq!(sentinel(&error), want);
    }
}

// A mixed recipient set: Go checks the identity lines, then refuses the set
// at the encrypt of the pin. A hybrid identity line is a line that Go
// parses. A set of hybrid recipients only makes a bundle. No bundle is made
// for a refused set.
#[test]
fn test_new_bundle_with_a_mixed_set_gives_the_label_error() {
    let (identity, line) = new_identity();
    let (_, hybrid_recipient) = new_hybrid();
    let mixed = parse_recipients(&[recipient(&identity), hybrid_recipient.clone()])
        .expect("a mixed set parses");
    let hybrid_only = parse_recipients(&[hybrid_recipient]).expect("a hybrid set parses");
    let hybrid_line = new_hybrid_line();
    for (lines, want) in [
        (vec![line.clone()], "mixed"),
        (vec![hybrid_line.clone()], "mixed"),
        // A line that Go does not parse wins over the mixed set.
        (
            vec![hybrid_line.clone(), "garbage".to_owned()],
            "invalid identity",
        ),
        (vec!["garbage".to_owned()], "invalid identity"),
    ] {
        let error = new_bundle(&lines, &mixed).expect_err("refused");
        assert_no_identity_prefix(&error);
        let got = match error {
            Error::IncompatibleRecipients => "mixed",
            ref other => sentinel(other),
        };
        assert_eq!(got, want, "{error:?}");
    }
    for lines in [vec![line], vec![hybrid_line]] {
        new_bundle(&lines, &hybrid_only).expect("a set of hybrid recipients");
    }
}

// The seed is never in clear text: a byte search of the written bundle for
// the seed finds nothing, and no 64-character hex run is outside the key id.
// TestBundleNoCleartextSecret.
#[test]
fn test_bundle_has_no_seed_in_clear_text() {
    let (mut bundle, identity) = native_bundle();
    let dir = TempDir::new();
    let path = dir.join("bundle.txt");
    bundle.write_new(&path).expect("write");
    let data = read(&path);
    let seed = seed_of(&bundle, &identity);
    assert_eq!(seed.expose().len(), SEED_LEN);
    assert!(
        !data
            .windows(SEED_LEN)
            .any(|w| w == seed.expose().as_slice()),
        "the bundle holds the seed"
    );
    let hex_seed = lower_hex(seed.expose());
    let text = String::from_utf8(data).expect("UTF-8");
    assert!(!text.to_ascii_lowercase().contains(&hex_seed), "hex seed");
    for line in text.lines() {
        if line.starts_with("# envelope-mac-key-id:") {
            continue;
        }
        let longest = line
            .split(|c: char| !c.is_ascii_hexdigit())
            .map(str::len)
            .max()
            .unwrap_or(0);
        assert!(longest < 64, "a 64-character hex run outside the key id");
    }
}

// TestBundleIsValidAgeIdentityFile: each line that is not a comment is the
// identity line, and the age rules of the identity file give one identity.
#[test]
fn test_bundle_is_a_valid_age_identity_file() {
    let (mut bundle, identity) = native_bundle();
    let line = bundle.identity_lines().next().expect("a line").to_owned();
    let data = bundle.marshal();
    for l in data.expose().split(|&b| b == b'\n') {
        if l.is_empty() || l[0] == b'#' {
            continue;
        }
        assert!(l == line.as_bytes(), "a line that is not the identity line");
    }
    let dir = TempDir::new();
    let path = dir.join("bundle.txt");
    bundle.write_new(&path).expect("write");
    let single = IdentityFile::read(&path)
        .expect("read")
        .single()
        .expect("one identity");
    assert_eq!(recipient(&single), recipient(&identity));
}

// TestBundlePluginIdentityRoundTrip, with the plugin line of the fixture in
// place of the fake plugin: the line is kept byte for byte.
#[test]
fn test_new_bundle_keeps_a_plugin_identity_line() {
    let (identity, _) = new_identity();
    let set = new_recipient_set(&identity).expect("the set");
    let line = fixture_plugin_line();
    let bundle = new_bundle(&[line.as_str()], &set).expect("the bundle");
    assert!(bundle.identity_lines().eq([line.as_str()]));
    let again = Bundle::parse(bundle.marshal().expose()).expect("parses");
    assert!(again.identity_lines().eq([line.as_str()]));
}

// TestBundleRoundTripByteIdentical.
#[test]
fn test_bundle_round_trip_is_byte_identical() {
    let (mut bundle, _) = native_bundle();
    let dir = TempDir::new();
    let path = dir.join("bundle.txt");
    bundle.write_new(&path).expect("write");
    assert_eq!(bundle.path(), Some(path.as_path()));
    let written = read(&path);
    let got = Bundle::read(&path).expect("read");
    assert_eq!(got.path(), Some(path.as_path()));
    assert!(got.marshal().expose().as_slice() == written.as_slice());
    assert!(got.marshal().expose() == bundle.marshal().expose());
}

// TestAddRecipientsOneInteraction, for a native identity: the key id does
// not change, the set decrypts one time, and each recipient opens the pin to
// the same seed.
#[test]
fn test_add_recipients_keeps_the_key_id_and_the_seed() {
    let (mut bundle, identity) = native_bundle();
    let before_id = *bundle.mac_key_id();
    let before_seed = seed_of(&bundle, &identity);
    let first = bundle.recipients()[0].clone();
    let (extra_identity, _) = new_identity();
    let extra_string = recipient(&extra_identity);
    let extra = parse_recipients(&[extra_string.as_str(), first.as_str()]).expect("extra");
    let set = set_of(identity);
    bundle.add_recipients(&set, &extra).expect("add");
    assert_eq!(set.entries(), 1, "one unwrap");
    assert_eq!(bundle.mac_key_id(), &before_id);
    assert_eq!(bundle.recipients(), [first, extra_string]);
    assert!(seed_of(&bundle, &extra_identity).expose() == before_seed.expose());
    assert!(seed_of(&bundle, &set.identities()[0]).expose() == before_seed.expose());
    let again = Bundle::parse(bundle.marshal().expose()).expect("parses");
    assert_eq!(again.mac_key_id(), &before_id);
}

// TestAddRecipientsTamperedPin, for a native identity: ErrPinCorrupt, and
// the bundle does not change.
#[test]
fn test_add_recipients_with_a_tampered_pin_is_pin_corrupt() {
    let (mut bundle, identity) = native_bundle();
    bundle.pin[0] ^= 0xff;
    let before = bundle.marshal();
    let (extra_identity, _) = new_identity();
    let extra = new_recipient_set(&extra_identity).expect("extra");
    let error = bundle
        .add_recipients(&set_of(identity), &extra)
        .expect_err("tampered");
    assert!(matches!(error, Error::PinCorrupt(Some(_))), "{error:?}");
    assert!(
        error
            .to_string()
            .starts_with("identity bundle pin is corrupt: ")
    );
    assert!(
        bundle.marshal().expose() == before.expose(),
        "the bundle changed"
    );
}

// A pin that unwraps to a seed of another key id, and a pin of a plaintext
// that is not 32 bytes, give ErrPinCorrupt with no cause.
#[test]
fn test_add_recipients_with_another_seed_is_pin_corrupt() {
    let (mut bundle, identity) = native_bundle();
    bundle.pin = new_recipient_set(&identity)
        .expect("the set")
        .encrypt_bytes(&[9; SEED_LEN])
        .expect("encrypt");
    let wrong_id = set_of(identity);
    let extra = new_recipient_set(&wrong_id.identities()[0]).expect("extra");
    let error = bundle.add_recipients(&wrong_id, &extra).expect_err("id");
    assert!(matches!(error, Error::PinCorrupt(None)), "{error:?}");

    let short = new_recipient_set(&wrong_id.identities()[0])
        .expect("the set")
        .encrypt_bytes(&[1; SEED_LEN - 1])
        .expect("encrypt");
    let error = unwrap_pin(&wrong_id, &short, bundle.mac_key_id()).expect_err("short");
    assert!(matches!(error, Error::PinCorrupt(None)), "{error:?}");
}

// A wrap that fails changes nothing: a low-order X25519 recipient makes the
// encrypt of the new pin fail after the unwrap.
#[test]
fn test_add_recipients_with_a_failed_wrap_changes_nothing() {
    let (mut bundle, identity) = native_bundle();
    let before = bundle.marshal();
    let low_order = bech32("age", &[0; 32]);
    let extra = parse_recipients(&[low_order.as_str()]).expect("Go parses each point");
    let set = set_of(identity);
    let error = bundle.add_recipients(&set, &extra).expect_err("low order");
    assert!(matches!(error, Error::Crypt(_)), "{error:?}");
    assert_eq!(set.entries(), 1, "the unwrap comes before the wrap");
    assert!(
        bundle.marshal().expose() == before.expose(),
        "the bundle changed"
    );
}

// A hybrid recipient added to a set of X25519 recipients: Go unwraps the
// pin, then refuses the mixed set at the encrypt. The bundle does not
// change.
#[test]
fn test_add_recipients_of_a_mixed_set_changes_nothing() {
    let (mut bundle, identity) = native_bundle();
    let before = bundle.marshal();
    let (_, hybrid) = new_hybrid();
    let extra = parse_recipients(&[hybrid.as_str()]).expect("a hybrid string parses");
    let set = set_of(identity);
    let error = bundle.add_recipients(&set, &extra).expect_err("mixed");
    assert!(matches!(error, Error::IncompatibleRecipients), "{error:?}");
    assert_eq!(set.entries(), 1, "the unwrap comes before the encrypt");
    assert!(
        bundle.marshal().expose() == before.expose(),
        "the bundle changed"
    );
}

// An empty extra set is refused before any unwrap.
#[test]
fn test_add_recipients_with_no_extra_recipient_is_refused() {
    let (mut bundle, identity) = native_bundle();
    let set = set_of(identity);
    let empty = parse_recipients::<&str>(&[]).expect("an empty set");
    let error = bundle.add_recipients(&set, &empty).expect_err("empty");
    assert!(
        matches!(error, Error::BundleNoRecipient { listing: true }),
        "{error:?}"
    );
    assert_eq!(set.entries(), 0, "no unwrap");
}

// Architecture section 8: the paper identity unwraps the pin of the Go
// bundle that records a plugin recipient. add_recipients wraps the same
// seed to the recorded plugin recipient, the recorded native recipient and
// the new one, through the plugin transport of the set. The new pin starts
// the plugin one time, in recipient-v1, and the paper and the new identity
// open it.
#[test]
fn test_plugin_and_native_bundle_pin_unwraps_with_the_paper_identity() {
    let mut bundle = Bundle::parse(&plugin_and_native_bundle()).expect("parses");
    let paper_line =
        identity_line(&fixtures().join("v2-plugin-and-native/paper.identity.bech32data"));
    let paper = || Identity::from_x25519(Box::new(paper_line.parse().expect("the line parses")));
    let fake = FakeTransport::default();
    let set = set_of(paper()).with_transport(fake.arc());
    let seed = unwrap_pin(&set, bundle.pin(), bundle.mac_key_id()).expect("the paper unwraps");
    assert_eq!(&derive_pin_mac_key_id(seed.as_bytes()), bundle.mac_key_id());
    drop(seed);

    let recorded = bundle.recipients().to_vec();
    let key_id = *bundle.mac_key_id();
    let (extra_identity, _) = new_identity();
    let extra_string = recipient(&extra_identity);
    // The new recipients have no plugin transport: the set gives it.
    let extra = parse_recipients(&[&extra_string]).expect("extra");
    bundle
        .add_recipients(&set, &extra)
        .expect("the paper unwraps");
    assert_eq!(
        bundle.recipients(),
        [recorded.as_slice(), &[extra_string]].concat()
    );
    assert_eq!(bundle.mac_key_id(), &key_id);
    assert_eq!(
        fake.log().spawns,
        [("envfixture".to_owned(), Phase::Recipient)]
    );
    let seed = seed_of(&bundle, &extra_identity);
    let seed: &[u8; 32] = seed
        .expose()
        .as_slice()
        .try_into()
        .expect("a seed of 32 bytes");
    assert_eq!(&derive_pin_mac_key_id(seed), &key_id);

    // A set with no plugin transport: the wrap fails after the unwrap, as
    // in Go, and the bundle does not change. The transport of the new
    // recipients is not used.
    let before = bundle.marshal();
    let extra =
        crate::parse_recipients(&[recipient(&new_identity().0)], &fake.arc()).expect("extra");
    let error = bundle
        .add_recipients(&set_of(paper()), &extra)
        .expect_err("no plugin");
    assert!(
        error
            .to_string()
            .starts_with("failed to wrap key for recipient #0: envfixture plugin: "),
        "{error}"
    );
    assert!(
        bundle.marshal().expose() == before.expose(),
        "the bundle changed"
    );
}

// TestReplaceIdentitiesZeroInteractions, for native identities: the key id
// and the pin bytes do not change, and the line is swapped. The function
// takes no set, so it unwraps nothing.
#[test]
fn test_replace_identities_keeps_the_key_id_and_the_pin() {
    let (mut bundle, _) = native_bundle();
    let before_id = *bundle.mac_key_id();
    let before_pin = bundle.pin().to_vec();
    let (_, replacement) = new_identity();
    bundle
        .replace_identities(&[replacement.as_str(), fixture_plugin_line().as_str()])
        .expect("replace");
    assert_eq!(bundle.mac_key_id(), &before_id);
    assert_eq!(bundle.pin(), before_pin);
    assert!(
        bundle
            .identity_lines()
            .eq([replacement.as_str(), fixture_plugin_line().as_str()])
    );
}

#[test]
fn test_replace_identities_failure_changes_nothing() {
    let (mut bundle, _) = native_bundle();
    let before = bundle.marshal();
    let error = bundle.replace_identities::<&str>(&[]).expect_err("no line");
    assert!(matches!(error, Error::InvalidIdentity), "{error:?}");
    let error = bundle.replace_identities(&["garbage"]).expect_err("bad");
    assert!(matches!(error, Error::InvalidIdentity), "{error:?}");
    assert!(
        bundle.marshal().expose() == before.expose(),
        "the bundle changed"
    );
}

// The I-5 rules of the seed.
#[test]
fn test_seed_debug_shows_no_byte() {
    let seed = Seed::generate().expect("a seed");
    assert_eq!(format!("{seed:?}"), "Seed { .. }");
    assert_ne!(seed.as_bytes(), &[0; SEED_LEN], "the seed is random");
    assert!(Seed::from_plaintext(&[1; SEED_LEN + 1]).is_none());
    assert!(Seed::from_plaintext(&[]).is_none());
    assert_eq!(
        Seed::from_plaintext(&[3; SEED_LEN]).expect("32").as_bytes(),
        &[3; SEED_LEN]
    );
}

#[test]
fn test_constant_time_eq_compares_each_byte() {
    let a = [5u8; MAC_KEY_ID_LEN];
    assert!(constant_time_eq(&a, &a));
    for i in 0..MAC_KEY_ID_LEN {
        let mut b = a;
        b[i] ^= 0x80;
        assert!(!constant_time_eq(&a, &b), "{i}");
    }
}

#[test]
fn test_pin_corrupt_is_matched_through_its_cause() {
    let error = Error::PinCorrupt(Some(Box::new(Error::Joined(vec![Error::Crypt(
        envelope_crypt::Error::Canceled,
    )]))));
    assert!(error.any_crypt(&|e| matches!(e, envelope_crypt::Error::Canceled)));
    assert!(std::error::Error::source(&error).is_some());
    assert!(std::error::Error::source(&Error::PinCorrupt(None)).is_none());
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).expect("stat").permissions().mode() & 0o777
}

// TestWriteNewRefusesExisting: the file at the path does not change.
#[test]
fn test_write_new_on_an_existing_path_changes_nothing() {
    let dir = TempDir::new();
    let path = dir.join("bundle.txt");
    let want: Vec<u8> = (0..32u8).collect();
    fs::write(&path, &want).expect("write");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
    let (mut bundle, _) = native_bundle();
    let error = bundle.write_new(&path).expect_err("exists");
    assert!(matches!(error, Error::IdentityExists), "{error:?}");
    assert_eq!(read(&path), want, "the file changed");
    assert_eq!(mode(&path), 0o644, "the mode changed");
    assert!(bundle.path().is_none());
    assert_eq!(dir.entries(), ["bundle.txt"]);
}

#[test]
fn test_write_new_makes_a_file_of_mode_0600() {
    let dir = TempDir::new();
    let path = dir.join("bundle.txt");
    let (mut bundle, _) = native_bundle();
    bundle.write_new(&path).expect("write");
    assert_eq!(mode(&path), 0o600);
    assert!(read(&path) == bundle.marshal().expose().as_slice());
}

// TestWriteNewRefusesUnreadableBundle: a bundle that the reader refuses is
// not written, and the caller does not change. The case of a 15-byte key id
// is not possible: the key id is a 16-byte array.
#[test]
fn test_write_new_refuses_a_bundle_that_does_not_parse() {
    let (identity, ident) = new_identity();
    let rec = recipient(&identity);
    let make = |recipients: Vec<String>, pin: &[u8], identities: Vec<String>| Bundle {
        path: None,
        mac_key_id: [0xab; MAC_KEY_ID_LEN],
        recipients,
        pin: pin.to_vec(),
        identities: identities.into_iter().map(Secret::new).collect(),
    };
    let cases = [
        (
            "no recipient",
            make(Vec::new(), b"pin", vec![ident.clone()]),
            "no recipient",
        ),
        (
            "no identity",
            make(vec![rec.clone()], b"pin", Vec::new()),
            "invalid identity",
        ),
        (
            "empty pin",
            make(vec![rec.clone()], b"", vec![ident.clone()]),
            "field",
        ),
        (
            "a recipient with a newline",
            make(
                vec![format!("{rec}\n# envelope-x: y")],
                b"pin",
                vec![ident.clone()],
            ),
            "field",
        ),
        (
            "over 64 KiB",
            make(
                vec![rec.clone()],
                &vec![0; BUNDLE_MAX_BYTES],
                vec![ident.clone()],
            ),
            "too large",
        ),
    ];
    for (name, mut bundle, want) in cases {
        let before = bundle.marshal();
        let dir = TempDir::new();
        let path = dir.join("bundle.txt");
        let error = bundle.write_new(&path).expect_err(name);
        assert_eq!(sentinel(&error), want, "{name}");
        assert!(dir.entries().is_empty(), "{name}: a file was made");
        assert!(
            bundle.marshal().expose() == before.expose(),
            "{name}: the caller changed"
        );
        assert!(bundle.path().is_none());
        let error = bundle
            .replace(&AtomicBool::new(false), &path, filetxn::Options::default())
            .expect_err(name);
        assert_eq!(sentinel(&error), want, "{name}");
        assert!(dir.entries().is_empty(), "{name}: a file was made");
    }
    let mut control = make(vec![rec], b"pin", vec![ident]);
    let dir = TempDir::new();
    control
        .write_new(&dir.join("bundle.txt"))
        .expect("the control");
}

// A failure of the write removes the new file, as for keygen.
#[test]
fn test_write_new_failure_removes_the_file() {
    let dir = TempDir::new();
    let path = dir.join("bundle.txt");
    let (mut bundle, _) = native_bundle();
    let seams = Seams {
        fail_write: Some(Box::new(|| Error::BundleField)),
        ..Seams::default()
    };
    let error = bundle.write_new_with(&path, seams).expect_err("injected");
    assert!(matches!(error, Error::BundleField), "{error:?}");
    assert!(dir.entries().is_empty(), "the file stays");
    assert!(bundle.path().is_none());
}

/// A bundle written to `bundle.txt` in a new directory, then given a new
/// identity line. Gives the directory, the path and the bytes on disk.
fn written_then_changed() -> (TempDir, PathBuf, Bundle, Vec<u8>) {
    let (mut bundle, _) = native_bundle();
    let dir = TempDir::new();
    let path = dir.join("bundle.txt");
    bundle.write_new(&path).expect("write");
    let orig = read(&path);
    let (_, line) = new_identity();
    bundle.replace_identities(&[line]).expect("replace");
    (dir, path, bundle, orig)
}

#[test]
fn test_replace_commits_by_rename() {
    let (dir, path, mut bundle, orig) = written_then_changed();
    bundle
        .replace(&AtomicBool::new(false), &path, filetxn::Options::default())
        .expect("replace");
    let got = read(&path);
    assert!(got != orig, "the file did not change");
    assert!(got == bundle.marshal().expose().as_slice());
    assert_eq!(mode(&path), 0o600);
    assert_eq!(dir.entries(), ["bundle.txt"], "no temporary file");
    assert_eq!(bundle.path(), Some(path.as_path()));
}

// TestReplaceCrashSafe: a failed rename leaves the file and no temporary
// file.
#[test]
fn test_replace_with_a_failed_rename_keeps_the_file() {
    let (dir, path, mut bundle, orig) = written_then_changed();
    let tmp = dir.join("bundle.txt.tmp");
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let txn = filetxn::Options {
        rename: Some(Box::new(move |from: &Path, to: &Path| {
            log.lock()
                .expect("lock")
                .push((from.to_path_buf(), to.to_path_buf()));
            Err(envelope_filetxn::Error::NotOwned)
        })),
        ..filetxn::Options::default()
    };
    let error = bundle
        .replace(&AtomicBool::new(false), &path, txn)
        .expect_err("injected");
    assert!(
        matches!(error, Error::File(envelope_filetxn::Error::NotOwned)),
        "{error:?}"
    );
    assert_eq!(*seen.lock().expect("lock"), [(tmp, path.clone())]);
    assert_eq!(read(&path), orig, "the file changed");
    assert_eq!(dir.entries(), ["bundle.txt"], "the temporary file stays");
}

// TestReplaceWriteFailureLeavesNoTmp.
#[test]
fn test_replace_with_a_failed_write_leaves_no_temporary_file() {
    let (dir, path, mut bundle, orig) = written_then_changed();
    let seams = Seams {
        fail_write: Some(Box::new(|| Error::BundleField)),
        ..Seams::default()
    };
    let error = bundle
        .replace_with(&AtomicBool::new(false), &path, seams)
        .expect_err("injected");
    assert!(matches!(error, Error::BundleField), "{error:?}");
    assert_eq!(read(&path), orig, "the file changed");
    assert_eq!(dir.entries(), ["bundle.txt"], "the temporary file stays");
}

// The cancel token is read before the rename: the file does not change, and
// the temporary file is removed.
#[test]
fn test_replace_after_a_cancel_keeps_the_file() {
    let (dir, path, mut bundle, orig) = written_then_changed();
    let error = bundle
        .replace(&AtomicBool::new(true), &path, filetxn::Options::default())
        .expect_err("canceled");
    assert!(
        matches!(error, Error::File(envelope_filetxn::Error::Canceled)),
        "{error:?}"
    );
    assert_eq!(error.to_string(), "context canceled");
    assert_eq!(read(&path), orig, "the file changed");
    assert_eq!(dir.entries(), ["bundle.txt"], "the temporary file stays");
}

// TestReplacePreservesUnownedTmp.
#[test]
fn test_replace_keeps_a_temporary_file_of_another_operation() {
    let (dir, path, mut bundle, orig) = written_then_changed();
    let tmp = dir.join("bundle.txt.tmp");
    fs::write(&tmp, b"owned by another operation").expect("write");
    let error = bundle
        .replace(&AtomicBool::new(false), &path, filetxn::Options::default())
        .expect_err("exists");
    assert!(matches!(error, Error::IdentityExists), "{error:?}");
    assert!(
        tmp.exists(),
        "the temporary file of another operation is removed"
    );
    assert_eq!(read(&tmp), b"owned by another operation");
    assert_eq!(read(&path), orig);
}

// ReadBundleFile: the stat comes first, and a file over 64 KiB is refused
// before the open.
#[test]
fn test_read_bundle_file_stat_and_size_come_first() {
    let dir = TempDir::new();
    let missing = dir.join("missing.txt");
    let error = Bundle::read(&missing).expect_err("missing");
    assert_eq!(
        error.to_string(),
        format!("stat {}: no such file or directory", missing.display())
    );
    let large = dir.join("large.txt");
    fs::write(&large, vec![b'#'; BUNDLE_MAX_BYTES + 1]).expect("write");
    fs::set_permissions(&large, fs::Permissions::from_mode(0o000)).expect("chmod");
    let error = Bundle::read(&large).expect_err("large");
    assert!(matches!(error, Error::BundleTooLarge), "{error:?}");
    let file = IdentityFile::read_bundle_file(&dir.join("missing.txt"));
    assert!(matches!(file, Err(Error::File(_))), "{file:?}");
}

/// The production part of a source file: the text before the first
/// `#[cfg(test)]`, with each line comment removed.
fn production_code(path: &Path) -> String {
    let text = String::from_utf8(read(path)).expect("UTF-8");
    let code = text.split("#[cfg(test)]").next().unwrap_or_default();
    code.lines()
        .map(|line| line.split("//").next().unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n")
}

/// The text of the body of the function `name` in `code`, from its first
/// brace to the brace that closes it.
fn function_body<'a>(code: &'a str, name: &str) -> &'a str {
    let start = code.find(&format!("fn {name}")).expect("the function");
    let open = start + code[start..].find('{').expect("a body");
    let mut depth = 0;
    for (i, c) in code[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &code[start..=open + i];
                }
            }
            _ => {}
        }
    }
    panic!("the body of {name} does not close");
}

// TestNewBundleIsOnlySeedWriter: only Seed::generate reads the random
// source, and only new_bundle calls Seed::generate. new_bundle takes no
// bundle. The search reads each production file of the crate.
#[test]
fn test_new_bundle_is_the_only_seed_writer() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut random = Vec::new();
    let mut generate = Vec::new();
    let mut stack = vec![src];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read the directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().is_none_or(|e| e != "rs")
                || path.file_name().is_some_and(|n| n == "tests.rs")
            {
                continue;
            }
            let code = production_code(&path);
            if code.contains("getrandom") {
                random.push(path.clone());
            }
            if code.contains("Seed::generate") || code.contains("generate()?") {
                generate.push((path.clone(), code));
            }
        }
    }
    let bundle_rs = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/bundle.rs");
    assert_eq!(
        random,
        std::slice::from_ref(&bundle_rs),
        "getrandom outside bundle.rs"
    );
    let code = production_code(&bundle_rs);
    assert_eq!(code.matches("getrandom").count(), 1, "one random read");
    assert!(function_body(&code, "generate").contains("getrandom::fill"));
    assert_eq!(code.matches("Seed::generate").count(), 1, "one caller");
    let new_bundle = function_body(&code, "new_bundle");
    assert!(new_bundle.contains("Seed::generate()"));
    let params = &new_bundle[..new_bundle.find("->").expect("a return type")];
    assert!(!params.contains("Bundle"), "new_bundle takes a bundle");
    assert!(
        generate.iter().all(|(path, _)| path == &bundle_rs),
        "a seed is made outside bundle.rs"
    );
}

// TestBundleStructHasNoSeed: no field of the struct names the seed.
#[test]
fn test_bundle_struct_has_no_seed() {
    let code = production_code(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src/bundle.rs"));
    let start = code.find("pub struct Bundle {").expect("the struct");
    let end = start + code[start..].find('}').expect("the end");
    let fields = &code[start..end];
    assert!(
        fields.contains("pin: Vec<u8>"),
        "the search reads the fields"
    );
    assert!(
        !fields.to_lowercase().contains("seed"),
        "a field names the seed"
    );
}
