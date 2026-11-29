//! The ported cases of `recipients_test.go`, and the classes of the
//! recipient strings. A plugin recipient wraps through the in-memory fake
//! plugin of the module `fake`.
//!
//! The tests make each test recipient string at run time with a small bech32
//! encoder. A plugin name of a hardware key is assembled from two parts, so
//! that the name of the key is not a literal under `crates/` (R1).

pub(crate) mod fake;

use std::ffi::OsStr;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use envelope_age::plugin::Phase;

use super::*;
use crate::error::BadRecipient;
use crate::identity::Identity;
use crate::plugin::NoTransport;
use fake::{FakeTransport, LABELS, WRAP_MASK, fake_recipient};

/// The transport of a set of native recipients: it starts no plugin.
pub(crate) fn no_transport() -> Arc<dyn Transport> {
    Arc::new(NoTransport)
}

/// Parses `strs` with no plugin transport.
pub(crate) fn parse_recipients<S: AsRef<OsStr>>(strs: &[S]) -> Result<RecipientSet, Error> {
    super::parse_recipients(strs, &no_transport())
}

fn decrypt(file: &[u8], identity: &Identity) -> Vec<u8> {
    let mut out = Vec::new();
    envelope_crypt::open(file, identity.age().expect("native"))
        .expect("the header")
        .read_to_end(&mut out)
        .expect("the payload");
    out
}

fn recipient(identity: &Identity) -> String {
    identity.recipient_string().expect("recipient")
}

/// The number of stanzas in the header of an age file. Go `stanzaCount`.
fn stanza_count(file: &[u8]) -> usize {
    file.split(|&b| b == b'\n')
        .take_while(|line| !line.starts_with(b"---"))
        .filter(|line| line.starts_with(b"-> "))
        .count()
}

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(values: &[u8]) -> u32 {
    const GENERATOR: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, g) in GENERATOR.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

/// The bech32 string of `data` with the human-readable part `hrp`, as the Go
/// encoder writes it. An uppercase `hrp` gives an uppercase string.
pub(crate) fn bech32(hrp: &str, data: &[u8]) -> String {
    let lower = hrp.to_ascii_lowercase();
    let mut groups = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            groups.push(u8::try_from((acc >> bits) & 31).expect("5 bits"));
        }
    }
    if bits > 0 {
        groups.push(u8::try_from((acc << (5 - bits)) & 31).expect("5 bits"));
    }
    let mut values: Vec<u8> = lower.bytes().map(|c| c >> 5).collect();
    values.push(0);
    values.extend(lower.bytes().map(|c| c & 31));
    values.extend(&groups);
    values.extend([0; 6]);
    let pm = polymod(&values) ^ 1;
    groups.extend((0..6).map(|i| u8::try_from((pm >> (5 * (5 - i))) & 31).expect("5 bits")));
    let mut s = format!("{lower}1");
    s.extend(groups.iter().map(|&g| char::from(CHARSET[usize::from(g)])));
    if hrp.bytes().any(|b| b.is_ascii_uppercase()) {
        s.make_ascii_uppercase();
    }
    s
}

/// The data bytes of the lowercase bech32 string `s`, with no check of the
/// checksum. The inverse of [`bech32`].
fn bech32_data(s: &str) -> Vec<u8> {
    let (_, data) = s.rsplit_once('1').expect("a separator");
    let data = &data.as_bytes()[..data.len() - 6];
    let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for &c in data {
        let value = CHARSET
            .iter()
            .position(|&x| x == c)
            .expect("a bech32 character");
        acc = (acc << 5) | u32::try_from(value).expect("5 bits");
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).expect("8 bits"));
        }
    }
    out
}

/// The X25519 recipient of the low-order point 0, which age parses and
/// refuses at the wrap.
pub(crate) fn low_order_x25519() -> String {
    bech32("age", &[0; 32])
}

/// A hybrid recipient with a valid ML-KEM key and the low-order X25519
/// point 0, which age parses and refuses at the wrap.
pub(crate) fn low_order_hybrid() -> String {
    let (_, valid) = new_hybrid();
    let mut key = bech32_data(&valid);
    let x25519 = key.len() - 32;
    key[x25519..].fill(0);
    bech32("age1pq", &key)
}

/// The name of the plugin of a hardware key, assembled at run time (R1).
fn hardware_plugin() -> String {
    ["yubi", "key"].concat()
}

fn plugin_recipient(name: &str) -> String {
    bech32(&format!("age1{name}"), &[0x02; 33])
}

fn fixture(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(relative)
}

/// The recorded recipients of a Go-written bundle. The test reads only the
/// recipient lines, and never shows a line of the file.
fn recorded_recipients(bundle: &Path) -> Vec<String> {
    std::fs::read_to_string(bundle)
        .expect("read the bundle")
        .lines()
        .filter_map(|line| line.strip_prefix("# envelope-recipient: "))
        .map(str::to_owned)
        .collect()
}

/// A bech32 character that is not the last character of `s`. The test
/// changes the last character of a random string with it.
fn other_char(s: &str) -> char {
    if s.ends_with('q') { 'p' } else { 'q' }
}

/// The parsed recipients of `set` as strings, in the order of the set. The
/// header of an encrypt has its stanzas in this order.
fn parsed_order(set: &RecipientSet) -> Vec<String> {
    set.recipients
        .iter()
        .map(|recipient| match recipient {
            Parsed::X25519(recipient) => recipient.to_string(),
            Parsed::Hybrid(recipient) => recipient.to_string(),
            Parsed::Plugin(recipient) => recipient.as_str().to_owned(),
        })
        .collect()
}

fn bad_recipient(error: Error) -> BadRecipient {
    match error {
        Error::BadRecipient(reason) => reason,
        other => panic!("want ErrBadRecipient, got {other:?}"),
    }
}

fn parse_error<S: AsRef<OsStr>>(strs: &[S]) -> Error {
    parse_recipients(strs).expect_err("the strings are refused")
}

#[test]
fn test_test_encoder_gives_the_recipient_string_of_age() {
    let s = bech32("age", &[9; 32]);
    let parsed: envelope_age::x25519::Recipient = s.parse().expect("an age recipient");
    assert_eq!(parsed.to_string(), s);
    assert_eq!(
        envelope_age::decode_hrp(&bech32("AGE1X", &[1])),
        Ok("AGE1X".to_owned())
    );
}

// TestNewRecipientSetRecordsString: the set of one identity holds the
// recipient string of the identity, one time, and the identity decrypts.
#[test]
fn test_new_recipient_set_records_the_string() {
    let identity = Identity::generate().expect("generate");
    let set = new_recipient_set(&identity).expect("the set");
    assert_eq!(set.len(), 1);
    assert!(!set.is_empty());
    assert_eq!(set.strings(), [recipient(&identity)]);
    assert_eq!(
        format!("{set:?}"),
        format!("RecipientSet {{ strings: {:?} }}", set.strings())
    );
    let blob = set.encrypt_bytes(b"recipient-set").expect("encrypt");
    assert_eq!(decrypt(&blob, &identity), b"recipient-set");
}

// An identity with no recipient string gives the Go error, and no set.
#[test]
fn test_new_recipient_set_with_no_recipient_gives_the_go_error() {
    struct Never;
    impl envelope_age::Identity for Never {
        fn unwrap(
            &self,
            _: &[envelope_age::Stanza],
        ) -> Result<envelope_age::FileKey, envelope_age::UnwrapError> {
            Err(envelope_age::UnwrapError::NoMatch)
        }
    }
    let error = new_recipient_set(&Identity::from_double(Never)).expect_err("none");
    assert!(matches!(error, Error::NoNativeRecipient), "{error:?}");
}

// The two steps of a split encrypt to the identity, into a buffer of the
// exact length.
#[test]
fn test_seal_encrypts_to_the_identity() {
    let identity = Identity::generate().expect("generate");
    let set = new_recipient_set(&identity).expect("the set");
    let sealed = set.seal().expect("seal");
    let len = sealed.ciphertext_len(5);
    let mut buf = Vec::with_capacity(usize::try_from(len).expect("fits"));
    assert_eq!(
        sealed
            .encrypt_into(&mut buf, &b"hello"[..])
            .expect("encrypt"),
        len
    );
    assert_eq!(buf.capacity() as u64, len, "the buffer grew");
    assert_eq!(decrypt(&buf, &identity), b"hello");
    let other = Identity::generate().expect("generate");
    assert!(envelope_crypt::open(buf.as_slice(), other.age().expect("native")).is_err());
}

// TestParseNativeRecipientsTwoEitherDecrypts: a duplicate is removed, the
// order is kept, each identity decrypts the stream and a third identity
// gives ErrWrongIdentity.
#[test]
fn test_parse_recipients_two_either_decrypts() {
    let a = Identity::generate().expect("generate");
    let b = Identity::generate().expect("generate");
    let (sa, sb) = (recipient(&a), recipient(&b));
    let set = parse_recipients(&[&sa, &sb, &sa]).expect("parse");
    assert_eq!(set.len(), 2, "after the dedup");
    assert_eq!(set.strings(), [sa.clone(), sb.clone()]);
    assert_eq!(parsed_order(&set), [sa, sb], "the order of the recipients");

    let mut file = Vec::new();
    let written = set.encrypt(&mut file, &b"two-native"[..]).expect("encrypt");
    assert_eq!(written, file.len() as u64);
    assert_eq!(stanza_count(&file), 2);
    assert_eq!(decrypt(&file, &a), b"two-native");
    assert_eq!(decrypt(&file, &b), b"two-native");
    let other = Identity::generate().expect("generate");
    assert!(matches!(
        envelope_crypt::open(file.as_slice(), other.age().expect("native")),
        Err(envelope_crypt::Error::WrongIdentity)
    ));
}

// TestParseRecipientsHRP, x25519: the HRP `age` is a native X25519
// recipient.
#[test]
fn test_parse_recipients_hrp_age_is_x25519() {
    let identity = Identity::generate().expect("generate");
    let set = parse_recipients(&[recipient(&identity)]).expect("parse");
    assert_eq!(set.strings(), [recipient(&identity)]);
    let blob = set.encrypt_bytes(b"hrp-table").expect("encrypt");
    assert_eq!(decrypt(&blob, &identity), b"hrp-table");
}

/// A new hybrid identity, made at run time, and its recipient string.
pub(crate) fn new_hybrid() -> (Identity, String) {
    let hybrid = envelope_age::hybrid::Identity::generate().expect("generate");
    let recipient = hybrid.to_recipient().to_string();
    (Identity::from_hybrid(Box::new(hybrid)), recipient)
}

// TestParseRecipientsHRP, hybrid: the HRP `age1pq` is the native hybrid
// class, not the plugin `pq`. The set holds the string, as in Go, and a file
// to the Go-written recipient decrypts with its Go-written identity.
#[test]
fn test_parse_recipients_hrp_age1pq_is_hybrid_not_plugin() {
    let go_written = std::fs::read_to_string(fixture("v2-hybrid/pq.recipient.txt"))
        .expect("read the hybrid recipient");
    let go_written = go_written.trim_end();
    let parsed = parse_recipients(&[go_written]);
    assert!(
        parsed.is_ok(),
        "not the hybrid class: {:?}",
        parsed.as_ref().err()
    );
    let set = parsed.expect("the hybrid class");
    assert_eq!(set.strings(), [go_written]);
    assert_eq!(set.len(), 1);
    set.check_labels().expect("one class");
    let file = crate::IdentityFile::read(&fixture("v2-hybrid/pq.identity.txt")).expect("read");
    let identities = file.natives().expect("the hybrid identity");
    let blob = set.encrypt_bytes(b"pq").expect("encrypt");
    assert_eq!(stanza_count(&blob), 1);
    assert_eq!(decrypt(&blob, &identities[0]), b"pq");
    let sealed = set.seal().expect("seal");
    let mut file = Vec::new();
    sealed.encrypt_into(&mut file, &b"pq"[..]).expect("encrypt");
    assert_eq!(decrypt(&file, &identities[0]), b"pq");
    let mut sink = Vec::new();
    set.encrypt(&mut sink, &b"pq"[..]).expect("encrypt");
    assert_eq!(decrypt(&sink, &identities[0]), b"pq");
}

// Go `parseRecipient`: an age1pq string that ParseHybridRecipient refuses is
// ErrBadRecipient with the Go text, alone and with an X25519 recipient. The
// string has a correct bech32 checksum and a key of a wrong length, or a key
// that is not a valid public key.
#[test]
fn test_malformed_hybrid_recipient_is_bad_recipient() {
    let identity = Identity::generate().expect("generate");
    let x25519 = recipient(&identity);
    for malformed in [
        "age1pq1kvzza2".to_owned(),
        bech32("age1pq", &[1; 32]),
        bech32("age1pq", &[1; 1215]),
        bech32("age1pq", &[1; 1217]),
        bech32("age1pq", &[0xff; 1216]),
    ] {
        for strs in [
            vec![malformed.clone()],
            vec![x25519.clone(), malformed.clone()],
        ] {
            let error = parse_error(&strs);
            assert_eq!(
                error.to_string(),
                format!("not an age recipient: {malformed:?}"),
            );
            assert_eq!(
                bad_recipient(error),
                BadRecipient::Malformed(malformed.clone().into_bytes())
            );
        }
    }
    // A string that is not bech32 is refused with the Go text.
    let (_, good) = new_hybrid();
    let mut corrupt = good.into_bytes();
    let last = corrupt.len() - 1;
    corrupt[last] = if corrupt[last] == b'q' { b'p' } else { b'q' };
    assert_eq!(
        bad_recipient(parse_error(&[OsStr::from_bytes(&corrupt)])),
        BadRecipient::Malformed(corrupt)
    );
}

/// The text of the label error of age v1.3.1 for a hybrid recipient and an
/// X25519 recipient in one set.
const MIXED: &str = "incompatible recipients: can't mix post-quantum and classic recipients, \
                     or the file would be vulnerable to quantum computers";

// A set of a hybrid recipient and an X25519 recipient, in each order, parses
// as in Go. The label check and each encrypt refuse it with the Go text of
// age, which names the two types, and write no byte.
#[test]
fn test_mixed_set_gives_the_go_label_error() {
    let identity = Identity::generate().expect("generate");
    let x25519 = recipient(&identity);
    let (_, hybrid) = new_hybrid();
    for strs in [[&x25519, &hybrid], [&hybrid, &x25519]] {
        let set = parse_recipients(&strs).expect("a mixed set parses");
        assert_eq!(set.len(), 2, "{strs:?}");
        assert_eq!(set.strings(), strs.map(String::clone), "{strs:?}");
        let checked = set.check_labels();
        assert!(
            matches!(checked, Err(Error::IncompatibleRecipients)),
            "{checked:?}"
        );
        assert_eq!(checked.err().map(|e| e.to_string()).as_deref(), Some(MIXED));
        assert!(matches!(set.seal(), Err(Error::IncompatibleRecipients)));
        assert!(matches!(
            set.encrypt_bytes(b"mixed"),
            Err(Error::IncompatibleRecipients)
        ));
        let mut sink = Vec::new();
        assert!(matches!(
            set.encrypt(&mut sink, &b"mixed"[..]),
            Err(Error::IncompatibleRecipients)
        ));
        assert!(sink.is_empty(), "the encrypt wrote a byte");
    }
}

/// The Go text of the X25519 wrap of a low-order point.
const LOW_ORDER: &str = "crypto/ecdh: bad X25519 remote ECDH input: low order point";

// Go encryptHdr wraps each recipient in list order, and compares the labels
// of each recipient with the labels of the first one after its wrap. Thus
// the wrap error of a low-order key comes before the label error of a mixed
// set, with the index of the recipient, in each order. A label error before
// the low-order recipient wins. No byte is written.
#[test]
fn test_mixed_set_gives_the_go_wrap_error_in_list_order() {
    let identity = Identity::generate().expect("generate");
    let (x25519, (_, hybrid)) = (recipient(&identity), new_hybrid());
    let (low_x25519, low_hybrid) = (low_order_x25519(), low_order_hybrid());
    let hybrid_low = format!("failed to set up HPKE sender: {LOW_ORDER}");
    let rows: [(&[&String], String); 7] = [
        (
            &[&x25519, &low_hybrid],
            format!("failed to wrap key for recipient #1: {hybrid_low}"),
        ),
        (
            &[&low_hybrid, &x25519],
            format!("failed to wrap key for recipient #0: {hybrid_low}"),
        ),
        (
            &[&low_x25519, &hybrid],
            format!("failed to wrap key for recipient #0: {LOW_ORDER}"),
        ),
        (
            &[&hybrid, &low_x25519],
            format!("failed to wrap key for recipient #1: {LOW_ORDER}"),
        ),
        (
            &[&low_x25519, &low_hybrid],
            format!("failed to wrap key for recipient #0: {LOW_ORDER}"),
        ),
        (&[&x25519, &hybrid, &low_x25519], MIXED.to_owned()),
        (&[&hybrid, &x25519, &low_hybrid], MIXED.to_owned()),
    ];
    for (n, (strs, want)) in rows.iter().enumerate() {
        let set = parse_recipients(strs).expect("the strings parse");
        let checked = set.check_labels();
        assert_eq!(
            checked.as_ref().err().map(ToString::to_string).as_deref(),
            Some(want.as_str()),
            "row {n}"
        );
        assert_eq!(
            set.encrypt_bytes(b"x").err().map(|e| e.to_string()),
            Some(want.clone()),
            "row {n}"
        );
        let mut sink = Vec::new();
        assert!(set.encrypt(&mut sink, &b"x"[..]).is_err(), "row {n}");
        assert!(sink.is_empty(), "row {n}: the encrypt wrote a byte");
    }
}

// Two hybrid recipients are one class: the set is not mixed, it has one
// stanza for each recipient, and each identity decrypts it. The dedup
// compares the trimmed strings. An X25519 set and an empty set pass the
// check.
#[test]
fn test_set_of_two_hybrid_recipients_decrypts_with_each_identity() {
    let (a, a_recipient) = new_hybrid();
    let (b, b_recipient) = new_hybrid();
    let set = parse_recipients(&[&a_recipient, &format!(" {a_recipient}\n"), &b_recipient])
        .expect("parse");
    assert_eq!(set.strings(), [a_recipient, b_recipient]);
    set.check_labels().expect("one class");
    let blob = set.encrypt_bytes(b"two").expect("encrypt");
    assert_eq!(stanza_count(&blob), 2);
    assert_eq!(decrypt(&blob, &a), b"two");
    assert_eq!(decrypt(&blob, &b), b"two");
    let identity = Identity::generate().expect("generate");
    let set = parse_recipients(&[recipient(&identity)]).expect("parse");
    assert!(set.check_labels().is_ok());
    let empty = parse_recipients::<&str>(&[]).expect("an empty list");
    assert!(empty.check_labels().is_ok(), "an empty set has no label");
}

/// The stanzas of the header of the age file `file`, in header order. The
/// body of a stanza is the standard base64 with no padding of its lines.
fn header_stanzas(file: &[u8]) -> Vec<envelope_age::Stanza> {
    use base64::Engine as _;
    let end = file
        .windows(4)
        .position(|w| w == b"\n---")
        .expect("a MAC line");
    let text = std::str::from_utf8(&file[..end]).expect("an ASCII header");
    let mut stanzas: Vec<envelope_age::Stanza> = Vec::new();
    let mut body = String::new();
    for line in text.lines().skip(1) {
        if let Some(rest) = line.strip_prefix("-> ") {
            let mut words = rest.split(' ').map(str::to_owned);
            stanzas.push(envelope_age::Stanza {
                tag: words.next().expect("a tag"),
                args: words.collect(),
                body: Vec::new(),
            });
            body.clear();
        } else {
            body.push_str(line);
            let last = stanzas.last_mut().expect("a stanza line first");
            last.body = base64::engine::general_purpose::STANDARD_NO_PAD
                .decode(&body)
                .expect("the body");
        }
    }
    stanzas
}

// The stanzas of a set of two hybrid recipients are in the order of the set,
// as Go encryptHdr writes them: the first stanza opens only with the first
// identity, and the second only with the second identity.
#[test]
fn test_two_hybrid_recipients_give_their_stanzas_in_set_order() {
    use envelope_age::Identity as _;
    let a = envelope_age::hybrid::Identity::generate().expect("generate");
    let b = envelope_age::hybrid::Identity::generate().expect("generate");
    let strs = [a.to_recipient().to_string(), b.to_recipient().to_string()];
    let blob = parse_recipients(&strs)
        .expect("parse")
        .encrypt_bytes(b"order")
        .expect("encrypt");
    let stanzas = header_stanzas(&blob);
    assert_eq!(stanzas.len(), 2);
    assert!(stanzas.iter().all(|stanza| stanza.tag == "mlkem768x25519"));
    for (n, identity) in [&a, &b].into_iter().enumerate() {
        for (m, stanza) in stanzas.iter().enumerate() {
            let opened = identity.unwrap(std::slice::from_ref(stanza)).is_ok();
            assert_eq!(opened, n == m, "identity {n}, stanza {m}");
        }
    }
}

// TestParseRecipientsHRP, plugin: each other `age1<name>` is a plugin
// recipient. The parse starts no plugin. The encrypt starts the plugin
// through the transport of the set, in the phase recipient-v1, and the
// header holds the stanza of the plugin.
#[test]
fn test_parse_recipients_hardware_plugin_recipient_is_a_plugin_recipient() {
    let s = plugin_recipient(&hardware_plugin());
    assert!(s.starts_with(&format!("age1{}1", hardware_plugin())), "{s}");
    let fake = FakeTransport::default();
    let set = super::parse_recipients(&[&s], &fake.arc()).expect("a plugin recipient");
    assert_eq!(set.strings(), std::slice::from_ref(&s));
    assert_eq!(set.sole_plugin(), Some(hardware_plugin().as_str()));
    assert!(fake.log().spawns.is_empty(), "the parse started a plugin");
    let blob = set.encrypt_bytes(b"hardware").expect("encrypt");
    let stanzas = header_stanzas(&blob);
    assert_eq!(stanzas.len(), 1);
    assert_eq!(stanzas[0].tag, hardware_plugin());
    assert_eq!(fake.log().spawns, [(hardware_plugin(), Phase::Recipient)]);
}

// The plugin recipient of the Go fake plugin in a Go-written bundle is a
// plugin recipient. With the X25519 recipient of the same bundle, the
// header has one stanza for each, in set order, and the X25519 identity
// decrypts it.
#[test]
fn test_parse_recipients_go_written_plugin_recipient_wraps_with_the_native() {
    let recorded = recorded_recipients(&fixture("v2-plugin-and-native/bundle.txt"));
    let [plugin, native] = recorded.as_slice() else {
        panic!("want two recorded recipients, got {}", recorded.len());
    };
    assert!(plugin.starts_with("age1envfixture1"), "{plugin}");
    let fake = FakeTransport::default();
    let set = super::parse_recipients(&[native, plugin], &fake.arc()).expect("the set");
    assert_eq!(set.strings(), [native.clone(), plugin.clone()]);
    assert_eq!(set.sole_plugin(), None);
    assert_eq!(parsed_order(&set), [native.clone(), plugin.clone()]);
    let identity = Identity::generate().expect("generate");
    let mine = recipient(&identity);
    let set = super::parse_recipients(&[&mine, plugin], &fake.arc()).expect("the set");
    let blob = set.encrypt_bytes(b"either").expect("encrypt");
    let tags: Vec<String> = header_stanzas(&blob)
        .into_iter()
        .map(|s| s.tag.clone())
        .collect();
    assert_eq!(tags, ["X25519", "envfixture"]);
    assert_eq!(decrypt(&blob, &identity), b"either");
}

// The plugin wraps the file key that the header MAC uses: the body of its
// stanza is that key XOR 0x5a. Thus the key in the stanza opens the header.
#[test]
fn test_plugin_stanza_holds_the_file_key_of_the_header() {
    let fake = FakeTransport::default();
    let s = fake_recipient("envtest", 1);
    let set = super::parse_recipients(&[&s], &fake.arc()).expect("the set");
    let blob = set.encrypt_bytes(b"through the plugin").expect("encrypt");
    struct Xor;
    impl envelope_age::Identity for Xor {
        fn unwrap(
            &self,
            stanzas: &[envelope_age::Stanza],
        ) -> Result<envelope_age::FileKey, envelope_age::UnwrapError> {
            let body: Vec<u8> = stanzas[0].body.iter().map(|b| b ^ WRAP_MASK).collect();
            let key: [u8; 16] = body
                .try_into()
                .map_err(|_| envelope_age::UnwrapError::NoMatch)?;
            Ok(envelope_age::FileKey::new(&key))
        }
    }
    let mut out = Vec::new();
    envelope_crypt::open(blob.as_slice(), &Xor)
        .expect("the header MAC")
        .read_to_end(&mut out)
        .expect("the payload");
    assert_eq!(out, b"through the plugin");
}

// TestSolePlugin: one plugin recipient is the sole plugin. Two plugins, a
// plugin and a native recipient, and a native recipient are not.
#[test]
fn test_sole_plugin() {
    let fake = FakeTransport::default();
    let parse = |strs: &[&String]| super::parse_recipients(strs, &fake.arc()).expect("the set");
    let (p1, p2) = (fake_recipient("envtest", 1), fake_recipient("envtest", 2));
    let identity = Identity::generate().expect("generate");
    let ns = recipient(&identity);
    let one = |set: &RecipientSet| set.sole_plugin().map(str::to_owned);
    assert_eq!(one(&parse(&[&p1])), Some("envtest".to_owned()));
    assert_eq!(
        one(&parse(&[&p1, &format!(" {p1} ")])),
        Some("envtest".to_owned())
    );
    assert_eq!(one(&parse(&[&p1, &p2])), None);
    assert_eq!(one(&parse(&[&p1, &ns])), None);
    assert_eq!(one(&parse(&[&ns, &p1])), None);
    assert_eq!(one(&parse(&[&ns])), None);
    assert_eq!(
        new_recipient_set(&identity).expect("v1").sole_plugin(),
        None
    );
    let (_, hybrid) = new_hybrid();
    assert_eq!(one(&parse(&[&hybrid])), None, "age1pq is not the plugin pq");
    assert!(fake.log().spawns.is_empty());
}

// The Labels mode of the fake plugin with a native recipient, in each
// order: the label check of the natives passes and starts no plugin, and
// the encrypt gives the label error of age, with the labels. The plugin
// alone encrypts.
#[test]
fn test_labelled_plugin_with_a_native_recipient_gives_the_label_error() {
    let fake = FakeTransport::default();
    let labelled = fake_recipient("envtest", LABELS);
    let identity = Identity::generate().expect("generate");
    let ns = recipient(&identity);
    for (strs, want) in [
        (
            [&labelled, &ns],
            "incompatible recipients: [\"envelope-exclusive\"] and [] can't be mixed",
        ),
        (
            [&ns, &labelled],
            "incompatible recipients: [] and [\"envelope-exclusive\"] can't be mixed",
        ),
    ] {
        let set = super::parse_recipients(&strs, &fake.arc()).expect("the set");
        set.check_labels().expect("the natives are one class");
        assert!(fake.log().spawns.is_empty(), "the check started a plugin");
        let error = set.encrypt_bytes(b"labels").expect_err("a label mix");
        assert_eq!(error.to_string(), want);
        assert!(matches!(error, Error::Crypt(_)), "{error:?}");
        fake.log().spawns.clear();
    }
    let alone = super::parse_recipients(&[&labelled], &fake.arc()).expect("the set");
    assert!(alone.encrypt_bytes(b"labels").is_ok());
}

// A plugin recipient in a mixed native set: the label check passes and
// starts no plugin, so the order and the texts are the order and the texts
// of Go encryptHdr. The encrypt wraps each recipient in list order: a
// plugin that does not start fails at #0, the labels of a plugin at #0
// come before the mix of the natives, and a low-order key after the plugin
// gives its index in the full set.
#[test]
fn test_mixed_natives_with_a_plugin_get_the_go_order_and_texts() {
    let fake = FakeTransport::default();
    let plugin = fake_recipient("envtest", 1);
    let labelled = fake_recipient("envtest", LABELS);
    let identity = Identity::generate().expect("generate");
    let (x25519, (_, hybrid)) = (recipient(&identity), new_hybrid());
    let low = low_order_x25519();
    let rows: [(&[&String], &str); 4] = [
        (
            &[&labelled, &x25519, &hybrid],
            "incompatible recipients: [\"envelope-exclusive\"] and [] can't be mixed",
        ),
        (&[&plugin, &x25519, &hybrid], MIXED),
        (&[&x25519, &plugin, &hybrid], MIXED),
        (
            &[&plugin, &low, &hybrid],
            "failed to wrap key for recipient #1: crypto/ecdh: bad X25519 remote ECDH input: \
             low order point",
        ),
    ];
    for (n, (strs, want)) in rows.iter().enumerate() {
        let set = super::parse_recipients(strs, &fake.arc()).expect("the set");
        assert!(
            set.check_labels().is_ok(),
            "row {n}: a set with a plugin is checked in the encrypt"
        );
        assert!(
            fake.log().spawns.is_empty(),
            "row {n}: the check started a plugin"
        );
        let error = set.seal().expect_err("a refused set");
        assert_eq!(error.to_string(), *want, "row {n}");
        assert_eq!(
            fake.log().spawns.len(),
            1,
            "row {n}: the plugin did not wrap"
        );
        fake.log().spawns.clear();
    }

    // A plugin that does not start fails at #0, before the mix of the
    // natives, as Go with no plugin on PATH.
    let set = parse_recipients(&[&plugin, &x25519, &hybrid]).expect("the set");
    assert!(
        set.check_labels().is_ok(),
        "a set with a plugin is checked in the encrypt"
    );
    assert_eq!(
        set.encrypt_bytes(b"x").expect_err("no plugin").to_string(),
        "failed to wrap key for recipient #0: envtest plugin: couldn't start plugin: this run \
         has no plugin transport"
    );
}

// FRYK05RecipientNeverAddIdentity, at the set: each encrypt starts the
// plugin one time, in recipient-v1, and the client sends add-recipient and
// never add-identity.
#[test]
fn test_each_encrypt_starts_the_plugin_once_and_never_sends_add_identity() {
    let fake = FakeTransport::default();
    let s = fake_recipient("envtest", 1);
    let set = super::parse_recipients(&[&s], &fake.arc()).expect("the set");
    set.encrypt_bytes(b"one").expect("encrypt");
    set.seal().expect("seal");
    let mut sink = Vec::new();
    set.encrypt(&mut sink, &b"three"[..]).expect("encrypt");
    let log = fake.log();
    assert_eq!(
        log.spawns,
        vec![("envtest".to_owned(), Phase::Recipient); 3]
    );
    assert_eq!(log.commands.len(), 3);
    for commands in &log.commands {
        assert_eq!(commands.first().map(String::as_str), Some("add-recipient"));
        assert!(
            !commands.iter().any(|c| c == "add-identity"),
            "{commands:?}"
        );
    }
}

// A plugin that is not on the transport gives the error of the transport
// in the wrap error of age, with the index of the recipient.
#[test]
fn test_a_plugin_recipient_with_no_transport_fails_at_the_encrypt() {
    let s = fake_recipient("envtest", 1);
    let set = parse_recipients(&[&s]).expect("the parse needs no plugin");
    let error = set.encrypt_bytes(b"x").expect_err("no plugin");
    assert_eq!(
        error.to_string(),
        "failed to wrap key for recipient #0: envtest plugin: couldn't start plugin: this run \
         has no plugin transport"
    );
}

// Each plugin name of Go `validPluginName` is a plugin. A name that is not
// valid, an empty name and an uppercase string are not age recipients, as
// in Go.
#[test]
fn test_parse_recipients_plugin_names_of_go() {
    for name in ["envtest", "a", "a.b-c_d+0", "pq2", "pqx", "age"] {
        let s = plugin_recipient(name);
        let set = parse_recipients(&[&s]).expect(name);
        assert_eq!(set.sole_plugin(), Some(name));
    }
    for hrp in [
        "age1",
        "age1a!b",
        "age1a/b",
        "AGE1ENVTEST",
        "AGE1PQ",
        "agex",
        "x",
    ] {
        let s = bech32(hrp, &[0x02; 33]);
        assert_eq!(
            bad_recipient(parse_error(&[&s])),
            BadRecipient::Malformed(s.clone().into_bytes()),
            "{hrp}"
        );
    }
}

// The bech32 crate refuses a human-readable part of more than 83
// characters. Go accepts it as a plugin recipient. The Rust binary refuses
// the string as an age recipient (known-differences.md).
#[test]
fn test_parse_recipients_long_plugin_name_is_malformed() {
    // 79 characters give a part of 83 characters: the limit of the crate.
    let longest = plugin_recipient(&"n".repeat(79));
    let set = parse_recipients(&[&longest]).expect("the longest name");
    assert_eq!(set.sole_plugin(), Some("n".repeat(79).as_str()));
    let s = plugin_recipient(&"n".repeat(80));
    assert_eq!(
        bad_recipient(parse_error(&[&s])),
        BadRecipient::Malformed(s.into_bytes())
    );
}

// TestParseRecipientsDuplicateOneStanza: the duplicates of one string with
// different white space give one recipient and one stanza.
#[test]
fn test_parse_recipients_duplicate_one_stanza() {
    let identity = Identity::generate().expect("generate");
    let s = recipient(&identity);
    let set = parse_recipients(&[s.clone(), s.clone(), format!(" {s} ")]).expect("parse");
    assert_eq!(set.len(), 1, "after the string dedup");
    assert_eq!(set.strings(), [s]);
    let blob = set.encrypt_bytes(b"dup-stanza").expect("encrypt");
    assert_eq!(stanza_count(&blob), 1);
    assert_eq!(decrypt(&blob, &identity), b"dup-stanza");
}

// The dedup is on the trimmed string, and the order of first use is kept.
#[test]
fn test_parse_recipients_keeps_the_order_of_first_use() {
    let a = Identity::generate().expect("generate");
    let b = Identity::generate().expect("generate");
    let (sa, sb) = (recipient(&a), recipient(&b));
    let strs = [
        format!("\t{sb}\n"),
        format!("{sa} "),
        format!("\u{3000}{sb}"),
        sa.clone(),
    ];
    let result = parse_recipients(&strs);
    assert!(result.is_ok(), "{result:?}");
    let set = result.expect("parse");
    assert_eq!(set.strings(), [sb.clone(), sa.clone()]);
    assert_eq!(parsed_order(&set), [sb, sa], "the order of the recipients");
    let blob = set.encrypt_bytes(b"order").expect("encrypt");
    assert_eq!(stanza_count(&blob), 2);
}

// TestParseRecipientsBad: each string gives ErrBadRecipient, and the text
// quotes the trimmed string.
#[test]
fn test_parse_recipients_bad() {
    let identity = Identity::generate().expect("generate");
    let s = recipient(&identity);
    let half = s.len() / 2;
    let cases = [
        "identity.txt".to_owned(),
        "correct horse battery staple".to_owned(),
        String::new(),
        "age1".to_owned(),
        s.to_uppercase(),
        format!("{} {}", &s[..half], &s[half..]),
        format!("  {}{}  ", &s[..s.len() - 1], other_char(&s)),
    ];
    for input in cases {
        let error = parse_error(&[&input]);
        let trimmed = input.trim();
        assert_eq!(
            error.to_string(),
            format!("not an age recipient: \"{trimmed}\""),
            "{input:?}"
        );
        assert_eq!(
            bad_recipient(error),
            BadRecipient::Malformed(trimmed.as_bytes().to_vec())
        );
    }
}

// An empty string gives the Go text with an empty quote. An empty list
// gives an empty set, as in Go, and the encrypt gives the Go error of age.
#[test]
fn test_parse_recipients_empty_string_and_empty_list() {
    assert_eq!(
        parse_error(&[""]).to_string(),
        r#"not an age recipient: """#
    );
    assert_eq!(
        parse_error(&[" \t\n"]).to_string(),
        r#"not an age recipient: """#
    );
    let set = parse_recipients::<&str>(&[]).expect("an empty list parses");
    assert!(set.is_empty());
    assert_eq!(set.len(), 0);
    assert!(set.strings().is_empty());
    let error = set.encrypt_bytes(b"x").expect_err("no recipient");
    assert_eq!(error.to_string(), "no recipients specified");
    assert!(set.seal().is_err());
    assert!(set.encrypt(&mut Vec::new(), &b"x"[..]).is_err());
}

// A string that is not UTF-8 is not an age recipient. The text quotes each
// byte as Go `%q` does.
#[test]
fn test_parse_recipients_bytes_that_are_not_utf8() {
    let error = parse_error(&[OsStr::from_bytes(b" age1\xff\x01 ")]);
    assert_eq!(error.render(), br#"not an age recipient: "age1\xff\x01""#);
    assert_eq!(
        bad_recipient(error),
        BadRecipient::Malformed(b"age1\xff\x01".to_vec())
    );
}

// The parse stops at the first refused string, in the order of the list. A
// plugin recipient is not refused.
#[test]
fn test_parse_recipients_gives_the_first_error() {
    let plugin = plugin_recipient("envtest");
    let (_, hybrid) = new_hybrid();
    assert!(matches!(
        bad_recipient(parse_error(&["bad", &plugin])),
        BadRecipient::Malformed(_)
    ));
    assert_eq!(
        bad_recipient(parse_error(&[&plugin, "bad"])),
        BadRecipient::Malformed(b"bad".to_vec())
    );
    assert!(parse_recipients(&[&hybrid, &plugin]).is_ok());
    assert!(matches!(
        bad_recipient(parse_error(&[&hybrid, "bad"])),
        BadRecipient::Malformed(_)
    ));
}

// I-17: a string that holds an identity line gives no part of the line in
// the error. Go quotes the string.
#[test]
fn test_parse_recipients_identity_line_is_not_quoted() {
    let identity = Identity::generate().expect("generate");
    let x25519_hrp = ["AGE-SECRET-", "KEY-"].concat();
    let lines = [
        bech32(&x25519_hrp, &[7; 32]),
        bech32(&x25519_hrp, &[7; 32]).to_ascii_lowercase(),
        bech32(&[x25519_hrp.as_str(), "PQ-"].concat(), &[7; 32]),
        bech32("AGE-PLUGIN-ENVTEST-", &[7; 32]),
        format!("{} x", bech32(&x25519_hrp, &[7; 32])),
        format!("key: {}", bech32(&x25519_hrp, &[7; 32])),
        format!("key: {}", bech32("AGE-PLUGIN-ENVTEST-", &[7; 32])),
    ];
    let mut inputs: Vec<Vec<u8>> = lines.iter().map(|line| line.clone().into_bytes()).collect();
    // An invalid byte before the line: the string is not UTF-8.
    inputs.push([b"\xff".as_slice(), bech32(&x25519_hrp, &[7; 32]).as_bytes()].concat());
    // A failure shows the index of the case, never the text or the line.
    for (case, input) in inputs.iter().enumerate() {
        let error = parse_error(&[OsStr::new(&recipient(&identity)), OsStr::from_bytes(input)]);
        let text = error.render();
        assert!(
            text == b"not an age recipient: the value is an identity line, which is secret",
            "case {case}"
        );
        // No part of the string: not the text before the line, and not
        // the data part of the line.
        let data = &input[input.len() - 10..];
        assert!(!text.windows(data.len()).any(|w| w == data), "case {case}");
        assert!(!text.windows(4).any(|w| w == b"key:"), "case {case}");
        assert!(!text.contains(&0xff), "case {case}");
        assert!(
            matches!(bad_recipient(error), BadRecipient::IdentityLine),
            "case {case}"
        );
    }
}
