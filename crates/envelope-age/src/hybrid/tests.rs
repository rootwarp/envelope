//! The tests of the hybrid keys. The judges are the Go-written age files of
//! `fixtures/`, and the HPKE suite that the vectors of the module `hpke`
//! prove.

use super::*;
use crate::Secret;
use crate::bech::tests::groups;
use crate::encrypt::Recipient as _;
use crate::{DecryptError, Identity as _, seal_header, x25519};

/// The seed of the test identity: the bytes 1 to 32.
fn test_seed() -> [u8; SEED_SIZE] {
    core::array::from_fn(|i| u8::try_from(i + 1).expect("small"))
}

fn test_identity() -> Identity {
    Identity::from_seed(&test_seed())
}

fn other_identity() -> Identity {
    Identity::from_seed(&[0x99; SEED_SIZE])
}

fn parse_identity(s: &str) -> Result<Identity, KeyError> {
    s.parse::<Identity>()
}

fn parse_recipient(s: &str) -> Result<Recipient, KeyError> {
    s.parse::<Recipient>()
}

/// Gives the recipient string of the bytes `public`, of each length.
fn recipient_string(public: &[u8]) -> String {
    let mut s = String::new();
    bech::write_lower(&mut s, RECIPIENT_HRP, public).expect("write to a String");
    s
}

/// Gives the identity string of the bytes `seed`, of each length.
fn identity_string(seed: &[u8]) -> Secret<String> {
    bech::to_upper_secret(IDENTITY_HRP, seed)
}

/// Gives the bech32 string of the 5-bit groups `fes` with the age checksum,
/// in the case of `hrp`.
fn with_age_checksum(hrp: &str, fes: &[u8]) -> String {
    use bech32::Fe32IterExt;
    let parsed = Hrp::parse(hrp).expect("test hrp");
    let s: String = fes
        .iter()
        .map(|&v| bech32::Fe32::try_from(v).expect("5-bit value"))
        .with_checksum::<bech::AgeBech32>(&parsed)
        .chars()
        .collect();
    if hrp.bytes().any(|b| b.is_ascii_uppercase()) {
        s.to_ascii_uppercase()
    } else {
        s
    }
}

// --- Key strings ------------------------------------------------------------

// TestHybridRoundTrip in recipients_test.go, the key string part.
#[test]
fn test_generate_round_trips_through_the_identity_string() {
    let identity = Identity::generate().expect("generate");
    let recipient = identity.to_recipient();

    let line = identity.to_identity_string();
    let parsed = parse_identity(line.expose()).expect("parse identity");
    // The messages print no key, so that no test log holds a secret.
    assert!(
        *parsed.to_identity_string().expose() == *line.expose(),
        "the identity string differs"
    );
    assert!(
        *parsed.seed.expose() == *identity.seed.expose(),
        "the seed differs"
    );
    assert_eq!(parsed.to_recipient(), recipient);

    let r1 = parse_recipient(&recipient.to_string()).expect("parse recipient");
    assert_eq!(r1, recipient);
    assert_eq!(r1.to_string(), recipient.to_string());
}

#[test]
fn test_generate_uses_the_random_bytes() {
    let identity = Identity::generate_with(|buf| {
        buf.copy_from_slice(&test_seed());
        Ok(())
    })
    .expect("generate");
    assert!(*identity.seed.expose() == test_seed(), "the seed differs");
    assert_eq!(identity.to_recipient(), test_identity().to_recipient());
}

#[test]
fn test_generate_random_failure_gives_random_error() {
    let err = Identity::generate_with(|_| Err(getrandom::Error::UNSUPPORTED))
        .expect_err("the random source fails");
    assert_eq!(err, KeyError::Random(getrandom::Error::UNSUPPORTED));
}

#[test]
fn test_generate_gives_new_seeds() {
    let a = Identity::generate().expect("generate");
    let b = Identity::generate().expect("generate");
    assert!(
        *a.seed.expose() != *b.seed.expose(),
        "two identities are equal"
    );
    assert_ne!(a.to_recipient(), b.to_recipient());
}

#[test]
fn test_to_recipient_is_the_public_key_of_the_seed() {
    let want = hpke::PrivateKey::from_seed(&test_seed())
        .public_key()
        .to_bytes();
    assert_eq!(test_identity().to_recipient().public.to_bytes(), want);
}

#[test]
fn test_identity_string_is_uppercase_with_prefix() {
    let line = test_identity().to_identity_string();
    assert!(
        line.expose().starts_with("AGE-SECRET-KEY-PQ-1"),
        "wrong prefix"
    );
    assert_eq!(*line.expose(), line.expose().to_ascii_uppercase());
    assert_eq!(line.expose().len(), IDENTITY_HRP.len() + 1 + 52 + 6);
}

#[test]
fn test_recipient_string_is_lowercase_with_prefix() {
    let s = test_identity().to_recipient().to_string();
    assert!(s.starts_with("age1pq1"), "{}", &s[..8]);
    assert_eq!(s, s.to_ascii_lowercase());
    // 1216 bytes are 1946 groups. Go has no length limit.
    assert_eq!(s.len(), 6 + 1 + 1946 + 6);
}

#[test]
fn test_parse_recipient_of_the_fixture_gives_the_same_string() {
    let s = fixture_recipient("pq");
    assert_eq!(parse_recipient(&s).expect("parse").to_string(), s);
}

#[test]
fn test_parse_identity_lowercase_is_unknown_type() {
    let line = test_identity()
        .to_identity_string()
        .expose()
        .to_ascii_lowercase();
    assert_eq!(
        parse_identity(&line).map(|_| ()),
        Err(KeyError::MalformedSecretKey(Malformed::Type))
    );
}

#[test]
fn test_parse_recipient_uppercase_is_invalid_type() {
    let s = test_identity()
        .to_recipient()
        .to_string()
        .to_ascii_uppercase();
    assert_eq!(
        parse_recipient(&s).map(|_| ()),
        Err(KeyError::MalformedRecipient(Malformed::Type))
    );
}

#[test]
fn test_parse_x25519_strings_are_unknown_type() {
    let x25519 = x25519::Identity::generate().expect("generate");
    assert_eq!(
        parse_identity(x25519.to_identity_string().expose()).map(|_| ()),
        Err(KeyError::MalformedSecretKey(Malformed::Type))
    );
    assert_eq!(
        parse_recipient(&x25519.to_recipient().to_string()).map(|_| ()),
        Err(KeyError::MalformedRecipient(Malformed::Type))
    );
    // A hybrid string is not an X25519 string, and the reverse.
    let identity = test_identity();
    assert_eq!(
        parse_identity(&identity.to_recipient().to_string()).map(|_| ()),
        Err(KeyError::MalformedSecretKey(Malformed::Type))
    );
    assert_eq!(
        parse_recipient(identity.to_identity_string().expose()).map(|_| ()),
        Err(KeyError::MalformedRecipient(Malformed::Type))
    );
}

#[test]
fn test_parse_wrong_checksum_is_refused() {
    let mut line = test_identity().to_identity_string().expose().to_string();
    let last = line.pop().expect("not empty");
    line.push(if last == 'Q' { 'P' } else { 'Q' });
    assert_eq!(
        parse_identity(&line).map(|_| ()),
        Err(KeyError::MalformedSecretKey(Malformed::Checksum))
    );
    let mut s = test_identity().to_recipient().to_string();
    let last = s.pop().expect("not empty");
    s.push(if last == 'q' { 'p' } else { 'q' });
    assert_eq!(
        parse_recipient(&s).map(|_| ()),
        Err(KeyError::MalformedRecipient(Malformed::Checksum))
    );
}

#[test]
fn test_parse_identity_wrong_length_is_invalid_hybrid_key() {
    for len in [0, 31, 33, 64] {
        assert_eq!(
            parse_identity(identity_string(&vec![7; len]).expose()).map(|_| ()),
            Err(KeyError::MalformedSecretKey(Malformed::HybridKey)),
            "{len}"
        );
    }
}

#[test]
fn test_parse_recipient_wrong_length_is_invalid_hybrid_key() {
    let public = test_identity().to_recipient().public.to_bytes();
    let mut long = public.clone();
    long.push(0);
    for bytes in [&public[..32], &public[..PUBLIC_KEY_SIZE - 1], &long[..]] {
        assert_eq!(
            parse_recipient(&recipient_string(bytes)).map(|_| ()),
            Err(KeyError::MalformedRecipient(Malformed::HybridKey)),
            "{}",
            bytes.len()
        );
    }
}

#[test]
fn test_parse_recipient_unreduced_mlkem_coefficient_is_invalid_hybrid_key() {
    let mut public = test_identity().to_recipient().public.to_bytes();
    // The first 12-bit coefficient becomes 0xfff, which is not below q.
    public[0] = 0xff;
    public[1] |= 0x0f;
    assert_eq!(
        parse_recipient(&recipient_string(&public)).map(|_| ()),
        Err(KeyError::MalformedRecipient(Malformed::HybridKey))
    );
}

#[test]
fn test_parse_recipient_low_order_x25519_key_is_accepted() {
    // Go parses each 32-byte X25519 key. The wrap refuses a low-order key.
    let mut public = test_identity().to_recipient().public.to_bytes();
    public[PUBLIC_KEY_SIZE - 32..].fill(0);
    let s = recipient_string(&public);
    assert_eq!(parse_recipient(&s).expect("parse").to_string(), s);
}

/// The marker that each refused string holds. No error text can hold it.
const MARKER: &str = "MARKER";

#[test]
fn test_identity_errors_hold_no_part_of_the_input() {
    let marker = groups(MARKER);
    let mut long = marker.clone();
    long.resize(60, 0);
    let cases = [
        (
            format!("AGE-SECRET-KEY-PQ-1{MARKER}q"),
            Malformed::MixedCase,
        ),
        (
            format!("AGE-SECRET-KEY-PQ-1{MARKER}QQQQQQ"),
            Malformed::Checksum,
        ),
        (
            format!("AGE-SECRET-KEY-PQ-1{MARKER}BIO"),
            Malformed::DataCharacter,
        ),
        (
            with_age_checksum("AGE-SECRET-KEY-PQ-", &long),
            Malformed::HybridKey,
        ),
    ];
    for (s, reason) in cases {
        let err = parse_identity(&s).expect_err("refused");
        assert_eq!(err, KeyError::MalformedSecretKey(reason), "{reason:?}");
        for text in [err.to_string(), format!("{err:?}")] {
            let text = text.to_ascii_uppercase();
            assert!(!text.contains(MARKER), "{text}");
        }
    }
}

#[test]
fn test_identity_debug_prints_no_key() {
    assert_eq!(format!("{:?}", test_identity()), "Identity { .. }");
}

#[test]
fn test_identity_is_not_clone() {
    // A compile-time test, as in the module x25519. If the identity gets
    // Clone, the test does not compile.
    trait NotClone {
        const IS_CLONE: bool = false;
    }
    struct Probe<T>(core::marker::PhantomData<T>);
    impl<T> NotClone for Probe<T> {}
    impl<T: Clone> Probe<T> {
        const IS_CLONE: bool = true;
    }
    const { assert!(Probe::<Recipient>::IS_CLONE, "the probe finds Clone") };
    const { assert!(!Probe::<Identity>::IS_CLONE, "the identity has Clone") };
}

// --- Wrap and unwrap --------------------------------------------------------

const FILE_KEY: [u8; 16] = [0x24; 16];

/// The fixed encapsulation randomness of the test stanzas.
const RANDOMNESS: [u8; 64] = [0x77; 64];

fn stanza_for(identity: &Identity) -> Stanza {
    identity
        .to_recipient()
        .wrap_with(&FileKey::new(&FILE_KEY), |buf| {
            buf.copy_from_slice(&RANDOMNESS);
            Ok(())
        })
        .expect("wrap")
}

fn unwrap(identity: &Identity, stanzas: &[Stanza]) -> Result<[u8; 16], UnwrapError> {
    identity.unwrap(stanzas).map(|key| *key.as_bytes())
}

/// A stanza of an X25519 recipient, with the same file key.
fn x25519_stanza() -> Stanza {
    let x25519 = x25519::Identity::generate().expect("generate");
    let (mut stanzas, _) = x25519
        .to_recipient()
        .wrap(&FileKey::new(&FILE_KEY))
        .expect("wrap");
    stanzas.remove(0)
}

// TestHybridRoundTrip in recipients_test.go, the wrap part.
#[test]
fn test_wrap_round_trips_through_the_identity() {
    let identity = Identity::generate().expect("generate");
    let (stanzas, labels) = identity
        .to_recipient()
        .wrap(&FileKey::new(&FILE_KEY))
        .expect("wrap");
    assert_eq!(labels, ["postquantum"]);
    assert_eq!(stanzas.len(), 1);
    assert_eq!(stanzas[0].tag, "mlkem768x25519");
    assert_eq!(stanzas[0].args.len(), 1);
    assert_eq!(
        format::decode(stanzas[0].args[0].as_bytes()).map(|e| e.len()),
        Some(hpke::ENC_SIZE)
    );
    assert_eq!(stanzas[0].body.len(), 32);
    assert_eq!(unwrap(&identity, &stanzas), Ok(FILE_KEY));
    assert_eq!(
        unwrap(&other_identity(), &stanzas),
        Err(UnwrapError::NoMatch)
    );
}

#[test]
fn test_wrap_gives_a_new_enc_each_time() {
    let recipient = test_identity().to_recipient();
    let key = FileKey::new(&FILE_KEY);
    let (a, _) = recipient.wrap(&key).expect("wrap");
    let (b, _) = recipient.wrap(&key).expect("wrap");
    assert_ne!(a[0].args, b[0].args);
    assert_ne!(a[0].body, b[0].body);
}

#[test]
fn test_wrap_low_order_x25519_key_is_refused() {
    let mut public = test_identity().to_recipient().public.to_bytes();
    public[PUBLIC_KEY_SIZE - 32..].fill(0);
    let recipient = parse_recipient(&recipient_string(&public)).expect("parse");
    assert_eq!(
        recipient.wrap(&FileKey::new(&FILE_KEY)).map(|_| ()),
        Err(EncryptError::HybridLowOrderPoint)
    );
}

#[test]
fn test_wrap_random_failure_is_random_error() {
    let result = test_identity()
        .to_recipient()
        .wrap_with(&FileKey::new(&FILE_KEY), |_| {
            Err(getrandom::Error::UNSUPPORTED)
        });
    assert_eq!(
        result,
        Err(EncryptError::Random(getrandom::Error::UNSUPPORTED))
    );
}

#[test]
fn test_unwrap_own_stanza_gives_the_file_key() {
    let identity = test_identity();
    assert_eq!(unwrap(&identity, &[stanza_for(&identity)]), Ok(FILE_KEY));
}

#[test]
fn test_unwrap_wrong_identity_is_no_match() {
    let stanza = stanza_for(&other_identity());
    assert_eq!(
        unwrap(&test_identity(), &[stanza]),
        Err(UnwrapError::NoMatch)
    );
}

#[test]
fn test_unwrap_skips_the_stanzas_of_other_types_and_recipients() {
    let identity = test_identity();
    let mut uppercase = stanza_for(&identity);
    uppercase.tag = "MLKEM768X25519".to_owned();
    let stanzas = [
        x25519_stanza(),
        crate::testkit::other_stanza(),
        uppercase,
        stanza_for(&other_identity()),
        stanza_for(&identity),
    ];
    assert_eq!(unwrap(&identity, &stanzas), Ok(FILE_KEY));
    assert_eq!(unwrap(&identity, &stanzas[..4]), Err(UnwrapError::NoMatch));
    assert_eq!(unwrap(&identity, &[]), Err(UnwrapError::NoMatch));
}

#[test]
fn test_unwrap_changed_body_is_no_match() {
    let identity = test_identity();
    let mut stanza = stanza_for(&identity);
    stanza.body[0] ^= 1;
    assert_eq!(unwrap(&identity, &[stanza]), Err(UnwrapError::NoMatch));
}

/// Gives the reason of the error for a changed stanza of the identity, and
/// checks that the error stops the search before a good stanza.
fn invalid(change: impl Fn(&mut Stanza)) -> InvalidStanza {
    let identity = test_identity();
    let mut stanza = stanza_for(&identity);
    change(&mut stanza);
    match unwrap(&identity, &[stanza, stanza_for(&identity)]) {
        Err(UnwrapError::Invalid(reason)) => reason,
        other => panic!("want an invalid stanza, got {other:?}"),
    }
}

#[test]
fn test_unwrap_wrong_argument_count_is_invalid() {
    assert_eq!(
        invalid(|s| s.args.clear()),
        InvalidStanza::HybridArgumentCount
    );
    assert_eq!(
        invalid(|s| s.args.push("extra".to_owned())),
        InvalidStanza::HybridArgumentCount
    );
}

#[test]
fn test_unwrap_enc_that_is_not_canonical_is_invalid() {
    assert_eq!(invalid(|s| s.args[0].push('=')), InvalidStanza::EncEncoding);
    assert_eq!(
        invalid(|s| s.args[0] = "AAA=".to_owned()),
        InvalidStanza::EncEncoding
    );
}

#[test]
fn test_unwrap_enc_of_a_wrong_length_is_invalid() {
    for len in [0, 32, hpke::ENC_SIZE - 1, hpke::ENC_SIZE + 1] {
        assert_eq!(
            invalid(|s| s.args[0] = format::encode(&vec![9; len])),
            InvalidStanza::EncLength,
            "{len}"
        );
    }
}

#[test]
fn test_unwrap_low_order_share_is_invalid() {
    let low_order = |s: &mut Stanza| {
        let mut enc = format::decode(s.args[0].as_bytes()).expect("enc");
        enc[hpke::ENC_SIZE - 32..].fill(0);
        s.args[0] = format::encode(&enc);
    };
    assert_eq!(invalid(low_order), InvalidStanza::HybridLowOrderShare);
}

#[test]
fn test_unwrap_body_that_is_not_32_bytes_is_invalid() {
    assert_eq!(
        invalid(|s| {
            s.body.pop();
        }),
        InvalidStanza::HybridBodyLength
    );
    assert_eq!(invalid(|s| s.body.push(0)), InvalidStanza::HybridBodyLength);
    assert_eq!(invalid(|s| s.body.clear()), InvalidStanza::HybridBodyLength);
}

#[test]
fn test_unwrap_checks_the_body_before_the_enc_length() {
    // Go checks the length of the body before it decapsulates.
    assert_eq!(
        invalid(|s| {
            s.args[0] = format::encode(&[9; 32]);
            s.body.pop();
        }),
        InvalidStanza::HybridBodyLength
    );
    // Go decodes the enc before it checks the body.
    assert_eq!(
        invalid(|s| {
            s.args[0] = "AAA=".to_owned();
            s.body.pop();
        }),
        InvalidStanza::EncEncoding
    );
}

// --- Files ------------------------------------------------------------------

/// The recipient string of the key `name` of `fixtures/age/keys`.
fn fixture_recipient(name: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/age/keys/recipients.txt");
    let text = std::fs::read_to_string(path).expect("read recipients.txt");
    text.lines()
        .find_map(|line| line.strip_prefix(&format!("{name} ")))
        .expect("the key is in recipients.txt")
        .to_owned()
}

/// Encrypts `plaintext` to `recipients` with the writer of the crate.
fn encrypt(recipients: &[&dyn crate::Recipient], plaintext: &[u8]) -> Vec<u8> {
    let sealed = seal_header(recipients).expect("seal");
    sealed
        .into_writer(Vec::new())
        .expect("header")
        .finish_from(plaintext)
        .expect("payload")
}

fn decrypt_all(file: &[u8], identity: &dyn crate::Identity) -> Result<Vec<u8>, DecryptError> {
    use std::io::Read;
    let mut out = Vec::new();
    crate::decrypt(file, identity)?
        .read_to_end(&mut out)
        .map_err(DecryptError::Read)?;
    Ok(out)
}

#[test]
fn test_file_to_two_hybrid_recipients_decrypts_with_each_identity() {
    let (a, b) = (test_identity(), other_identity());
    let (ra, rb) = (a.to_recipient(), b.to_recipient());
    let plaintext = crate::testkit::plaintext(70_000);
    let file = encrypt(&[&ra, &rb], &plaintext);
    for identity in [&a, &b] {
        let got = decrypt_all(&file, identity).expect("decrypt");
        assert!(got == plaintext, "the plaintext differs");
    }
    let third = Identity::generate().expect("generate");
    assert!(matches!(
        decrypt_all(&file, &third),
        Err(DecryptError::NoMatch)
    ));
}

#[test]
fn test_seal_header_hybrid_and_x25519_gives_the_label_error() {
    let hybrid = test_identity().to_recipient();
    let x25519 = x25519::Identity::generate()
        .expect("generate")
        .to_recipient();
    let pq = vec!["postquantum".to_owned()];
    let hybrid_first: [&dyn crate::Recipient; 2] = [&hybrid, &x25519];
    let x25519_first: [&dyn crate::Recipient; 2] = [&x25519, &hybrid];
    let cases = [
        (hybrid_first, pq.clone(), Vec::new()),
        (x25519_first, Vec::new(), pq),
    ];
    for (recipients, first, other) in cases {
        let error = seal_header(&recipients).expect_err("a mixed set");
        assert_eq!(error, EncryptError::IncompatibleLabels { first, other });
        assert_eq!(
            error.to_string(),
            "incompatible recipients: can't mix post-quantum and classic recipients, \
             or the file would be vulnerable to quantum computers"
        );
    }
}

#[test]
fn test_debug_of_the_identity_string_shows_no_part_of_it() {
    let identity = test_identity();
    let line = identity.to_identity_string();
    // The human-readable part and the separator are public.
    let data = &line.expose()[IDENTITY_HRP.as_str().len() + 1..];
    for text in [format!("{line:?}"), format!("{line:#?}")] {
        assert!(text.contains("REDACTED"), "no redacted text");
        crate::secret::tests::assert_hides(&text, data.as_bytes());
        crate::secret::tests::assert_hides(&text, identity.seed.expose());
    }
}
