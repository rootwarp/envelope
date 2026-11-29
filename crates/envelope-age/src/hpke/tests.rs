//! The tests of the HPKE suite. The judges are the vectors of
//! `filippo.io/hpke` v0.4.0 in `fixtures/vectors/hpke` and a Go-written age
//! file of `fixtures/vectors/age`.

use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};

use serde_json::Value;
use shake::{ExtendableOutput, Shake128, Update, XofReader};

use super::*;
use crate::format::Header;
use crate::testkit::hex;

/// The suite of the module in the vector files.
const KEM_ID: u64 = 0x647a;
const KDF_ID: u64 = 0x0001;
const AEAD_ID: u64 = 0x0003;

/// The DHKEM(X25519, HKDF-SHA256) KEM of RFC 9180.
const DHKEM_X25519_ID: u64 = 0x0020;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

/// Gives the entries of a vector file of `fixtures/vectors/hpke`.
fn vectors(name: &str) -> Vec<Value> {
    let path = fixtures().join("vectors/hpke").join(name);
    let text = std::fs::read_to_string(&path).expect("read the vector file");
    match serde_json::from_str(&text).expect("parse the vector file") {
        Value::Array(entries) => entries,
        _ => panic!("{name} is not a list"),
    }
}

/// Gives the entries of base mode with HKDF-SHA256, ChaCha20-Poly1305 and
/// the KEM `kem_id`.
fn entries(name: &str, kem_id: u64) -> Vec<Value> {
    vectors(name)
        .into_iter()
        .filter(|v| {
            v["mode"] == 0
                && v["kem_id"] == kem_id
                && v["kdf_id"] == KDF_ID
                && v["aead_id"] == AEAD_ID
        })
        .collect()
}

/// Gives the one `hpke-pq.json` entry of the suite of the module.
fn pq_vector() -> Value {
    let mut found = entries("hpke-pq.json", KEM_ID);
    assert_eq!(found.len(), 1, "one entry for MLKEM768-X25519");
    found.remove(0)
}

fn field(vector: &Value, key: &str) -> Vec<u8> {
    hex(vector[key]
        .as_str()
        .unwrap_or_else(|| panic!("no field {key}")))
}

fn array<const N: usize>(vector: &Value, key: &str) -> [u8; N] {
    field(vector, key)
        .try_into()
        .unwrap_or_else(|_| panic!("{key} is not {N} bytes"))
}

fn first_encryption(vector: &Value) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let first = &vector["encryptions"][0];
    (
        field(first, "aad"),
        field(first, "pt"),
        field(first, "nonce"),
        field(first, "ct"),
    )
}

fn vector_private_key(vector: &Value) -> PrivateKey {
    PrivateKey::from_seed(&array(vector, "skRm"))
}

fn vector_public_key(vector: &Value) -> PublicKey {
    PublicKey::from_bytes(&field(vector, "pkRm")).expect("the vector public key")
}

/// Gives the plaintext of an open as a vector, so that a test compares the
/// full result.
fn plain(opened: Result<Plaintext, Error>) -> Result<Vec<u8>, Error> {
    opened.map(|plaintext| plaintext.expose().to_vec())
}

/// A key pair from a fixed seed.
fn key_pair(byte: u8) -> (PrivateKey, PublicKey) {
    let private = PrivateKey::from_seed(&[byte; SEED_SIZE]);
    let public = private.public_key();
    (private, public)
}

// --- hpke-pq.json -------------------------------------------------------

#[test]
fn test_vector_seed_gives_the_public_key() {
    let vector = pq_vector();
    let private = vector_private_key(&vector);
    assert_eq!(private.public_key().to_bytes(), field(&vector, "pkRm"));
}

#[test]
fn test_vector_public_key_bytes_round_trip() {
    let vector = pq_vector();
    assert_eq!(
        vector_public_key(&vector).to_bytes(),
        field(&vector, "pkRm")
    );
}

#[test]
fn test_vector_encapsulation_gives_enc_and_shared_secret() {
    let vector = pq_vector();
    let (shared, enc) = encap_derandomized(&vector_public_key(&vector), &array(&vector, "ikmE"))
        .expect("encapsulate");
    assert_eq!(enc, field(&vector, "enc"));
    assert_eq!(
        shared.as_bytes(),
        field(&vector, "shared_secret").as_slice()
    );
}

#[test]
fn test_vector_decapsulation_gives_the_shared_secret() {
    let vector = pq_vector();
    let shared = decap(&vector_private_key(&vector), &field(&vector, "enc")).expect("decapsulate");
    assert_eq!(
        shared.as_bytes(),
        field(&vector, "shared_secret").as_slice()
    );
}

#[test]
fn test_vector_suite_id_matches() {
    let vector = pq_vector();
    assert_eq!(SUITE_ID.as_slice(), field(&vector, "suite_id"));
}

#[test]
fn test_vector_key_schedule_gives_key_and_base_nonce() {
    let vector = pq_vector();
    let context = key_schedule(
        &SUITE_ID,
        &field(&vector, "shared_secret"),
        &field(&vector, "info"),
    );
    assert_eq!(context.key.expose().as_slice(), field(&vector, "key"));
    assert_eq!(
        context.base_nonce.expose().as_slice(),
        field(&vector, "base_nonce")
    );
    let (_, _, nonce, _) = first_encryption(&vector);
    assert_eq!(
        context.base_nonce.expose().as_slice(),
        nonce,
        "the first nonce is the base nonce"
    );
}

#[test]
fn test_vector_first_ciphertext_seals_and_opens() {
    let vector = pq_vector();
    let (aad, plaintext, _, ciphertext) = first_encryption(&vector);
    let (shared, _) = encap_derandomized(&vector_public_key(&vector), &array(&vector, "ikmE"))
        .expect("encapsulate");
    let sender = key_schedule(&SUITE_ID, shared.as_bytes(), &field(&vector, "info"));
    assert_eq!(sender.seal(&aad, &plaintext), ciphertext);

    let shared = decap(&vector_private_key(&vector), &field(&vector, "enc")).expect("decapsulate");
    let receiver = key_schedule(&SUITE_ID, shared.as_bytes(), &field(&vector, "info"));
    assert_eq!(plain(receiver.open(&aad, &ciphertext)), Ok(plaintext));
}

#[test]
fn test_vector_seal_with_the_vector_randomness_gives_enc() {
    let vector = pq_vector();
    let ikm_e: [u8; RANDOMNESS_SIZE] = array(&vector, "ikmE");
    let info = field(&vector, "info");
    let (enc, ciphertext) = seal_with(&vector_public_key(&vector), &info, b"file key", |buf| {
        buf.copy_from_slice(&ikm_e);
        Ok(())
    })
    .expect("seal");
    assert_eq!(enc, field(&vector, "enc"));
    let context = key_schedule(&SUITE_ID, &field(&vector, "shared_secret"), &info);
    assert_eq!(
        ciphertext,
        context.seal(&[], b"file key"),
        "no associated data"
    );
    let opened = open(&vector_private_key(&vector), &enc, &info, &ciphertext);
    assert_eq!(plain(opened), Ok(b"file key".to_vec()));
}

// --- rfc9180.json --------------------------------------------------------

/// Decapsulates DHKEM(X25519, HKDF-SHA256) of RFC 9180 section 4.1. The
/// vectors of `rfc9180.json` hold no shared secret, so the test computes it.
fn dhkem_x25519_shared_secret(vector: &Value) -> [u8; 32] {
    let secret: [u8; 32] = array(vector, "skRm");
    let enc: [u8; 32] = array(vector, "enc");
    let public: [u8; 32] = array(vector, "pkRm");
    assert_eq!(
        x25519_dalek::x25519(secret, x25519_dalek::X25519_BASEPOINT_BYTES),
        public,
        "skRm gives pkRm"
    );
    let dh = x25519_dalek::x25519(secret, enc);
    let suite_id = [b'K', b'E', b'M', 0x00, 0x20];
    let mut kem_context = enc.to_vec();
    kem_context.extend_from_slice(&public);
    let prk = labeled_extract(&suite_id, &[], b"eae_prk", &dh);
    let mut shared = [0u8; 32];
    labeled_expand(
        &suite_id,
        prk.expose().as_slice(),
        b"shared_secret",
        &kem_context,
        &mut shared,
    );
    shared
}

/// Gives the nonce of the message with the sequence number `seq`.
fn nonce(base: &[u8; NONCE_SIZE], seq: u64) -> [u8; NONCE_SIZE] {
    let mut nonce = *base;
    for (n, s) in nonce[NONCE_SIZE - 8..].iter_mut().zip(seq.to_be_bytes()) {
        *n ^= s;
    }
    nonce
}

/// Reads one input of `drawRandomInput` of the Go test: a length byte, then
/// that number of bytes.
fn draw(source: &mut impl XofReader) -> Vec<u8> {
    let mut len = [0u8; 1];
    source.read(&mut len);
    let mut out = vec![0u8; usize::from(len[0])];
    source.read(&mut out);
    out
}

#[test]
fn test_rfc9180_key_schedule_gives_the_accumulated_encryptions() {
    let found = entries("rfc9180.json", DHKEM_X25519_ID);
    assert_eq!(
        found.len(),
        1,
        "one X25519 entry with HKDF-SHA256 and ChaCha20-Poly1305"
    );
    let vector = &found[0];
    let suite_id = suite_id(0x0020);
    assert_eq!(suite_id, *b"HPKE\x00\x20\x00\x01\x00\x03");
    let shared = dhkem_x25519_shared_secret(vector);
    let context = key_schedule(&suite_id, &shared, &field(vector, "info"));

    // The Go test seals 1000 messages with SHAKE128 inputs and gives 16
    // bytes of SHAKE128 of the ciphertexts.
    let mut source = Shake128::default().finalize_xof();
    let mut sink = Shake128::default();
    for seq in 0..1000 {
        let aad = draw(&mut source);
        let plaintext = draw(&mut source);
        let nonce = nonce(context.base_nonce.expose(), seq);
        let ciphertext = context.seal_with_nonce(&nonce, &aad, &plaintext);
        if seq == 0 {
            assert_eq!(
                ciphertext,
                context.seal(&aad, &plaintext),
                "seq 0 is the base nonce"
            );
            assert_eq!(
                plain(context.open(&aad, &ciphertext)),
                Ok(plaintext.clone())
            );
        }
        sink.update(&ciphertext);
    }
    let mut accumulated = [0u8; 16];
    sink.finalize_xof().read(&mut accumulated);
    assert_eq!(
        accumulated.as_slice(),
        field(vector, "encryptions_accumulated")
    );
}

// --- Go-written age file ---------------------------------------------------

/// Gives the value of the line `key: value` of the vector header.
fn vector_line<'a>(text: &'a str, key: &str) -> &'a str {
    text.lines()
        .find_map(|line| line.strip_prefix(key)?.strip_prefix(": "))
        .unwrap_or_else(|| panic!("no line {key}"))
}

#[test]
fn test_open_gives_the_file_key_of_a_go_written_stanza() {
    let bytes = std::fs::read(fixtures().join("vectors/age/hybrid")).expect("read the vector");
    let split = bytes
        .windows(2)
        .position(|w| w == b"\n\n")
        .expect("blank line")
        + 2;
    let text = std::str::from_utf8(&bytes[..split]).expect("text header");
    assert!(
        !text.contains("compressed:"),
        "the vector is not compressed"
    );
    assert_eq!(vector_line(text, "expect"), "success");

    // The identity line is read at run time, so no tracked source holds it.
    let mut seed = [0u8; SEED_SIZE];
    let hrp = bech32::Hrp::parse("AGE-SECRET-KEY-PQ-").expect("hrp");
    crate::bech::decode_key(vector_line(text, "identity"), hrp, &mut seed).expect("identity");
    let private = PrivateKey::from_seed(&seed);

    let (header, _) = Header::parse(&mut &bytes[split..]).expect("header");
    assert_eq!(header.stanzas.len(), 1);
    let stanza = &header.stanzas[0];
    assert_eq!(stanza.tag, "mlkem768x25519");
    let enc = crate::format::decode(stanza.args[0].as_bytes()).expect("enc");
    assert_eq!(enc.len(), ENC_SIZE);

    let file_key = open(&private, &enc, AGE_INFO, &stanza.body);
    assert_eq!(plain(file_key), Ok(hex(vector_line(text, "file key"))));
}

// --- Round trip and refusals ---------------------------------------------

#[test]
fn test_seal_then_open_empty_plaintext_gives_empty_plaintext() {
    let (private, public) = key_pair(1);
    let (enc, ciphertext) = seal(&public, AGE_INFO, b"").expect("seal");
    assert_eq!(ciphertext.len(), TAG_SIZE, "only the tag");
    assert_eq!(
        plain(open(&private, &enc, AGE_INFO, &ciphertext)),
        Ok(Vec::new())
    );
}

#[test]
fn test_open_body_shorter_than_the_tag_is_refused() {
    let (private, public) = key_pair(1);
    let (enc, _) = seal(&public, AGE_INFO, b"x").expect("seal");
    for len in 0..TAG_SIZE {
        let body = vec![0u8; len];
        // A panic in open is a failed assertion, not a failed test setup.
        let opened = panic::catch_unwind(AssertUnwindSafe(|| {
            plain(open(&private, &enc, AGE_INFO, &body))
        }));
        assert_eq!(opened.ok(), Some(Err(Error::Open)), "{len}");
    }
}

#[test]
fn test_seal_then_open_gives_the_plaintext() {
    let (private, public) = key_pair(1);
    let (enc, ciphertext) = seal(&public, AGE_INFO, b"0123456789abcdef").expect("seal");
    assert_eq!(enc.len(), ENC_SIZE);
    assert_eq!(ciphertext.len(), 16 + TAG_SIZE);
    let opened = open(&private, &enc, AGE_INFO, &ciphertext);
    assert_eq!(plain(opened), Ok(b"0123456789abcdef".to_vec()));
}

#[test]
fn test_seal_twice_gives_a_new_enc() {
    let (_, public) = key_pair(1);
    let (first, _) = seal(&public, AGE_INFO, b"x").expect("seal");
    let (second, _) = seal(&public, AGE_INFO, b"x").expect("seal");
    assert_ne!(first, second, "each seal draws new randomness");
}

#[test]
fn test_open_other_info_fails_at_the_aead() {
    let (private, public) = key_pair(1);
    let (enc, ciphertext) = seal(&public, AGE_INFO, b"x").expect("seal");
    assert_eq!(
        open(&private, &enc, b"other", &ciphertext).map(|_| ()),
        Err(Error::Open)
    );
}

#[test]
fn test_open_wrong_secret_key_fails_at_the_aead_not_the_kem() {
    let (_, public) = key_pair(1);
    let (other, _) = key_pair(2);
    let (enc, ciphertext) = seal(&public, AGE_INFO, b"x").expect("seal");
    // ML-KEM rejects implicitly, so the KEM gives a secret, and the AEAD
    // refuses the ciphertext.
    assert!(
        decap(&other, &enc).is_ok(),
        "the KEM does not refuse a wrong key"
    );
    assert_eq!(
        open(&other, &enc, AGE_INFO, &ciphertext).map(|_| ()),
        Err(Error::Open)
    );
}

#[test]
fn test_open_changed_ciphertext_fails_at_the_aead() {
    let (private, public) = key_pair(1);
    let (enc, mut ciphertext) = seal(&public, AGE_INFO, b"x").expect("seal");
    ciphertext[0] ^= 1;
    assert_eq!(
        open(&private, &enc, AGE_INFO, &ciphertext).map(|_| ()),
        Err(Error::Open)
    );
}

#[test]
fn test_open_changed_mlkem_ciphertext_fails_at_the_aead() {
    let (private, public) = key_pair(1);
    let (mut enc, ciphertext) = seal(&public, AGE_INFO, b"x").expect("seal");
    enc[0] ^= 1;
    assert_eq!(
        open(&private, &enc, AGE_INFO, &ciphertext).map(|_| ()),
        Err(Error::Open)
    );
}

#[test]
fn test_open_changed_x25519_share_fails_at_the_aead() {
    let (private, public) = key_pair(1);
    let (mut enc, ciphertext) = seal(&public, AGE_INFO, b"x").expect("seal");
    enc[MLKEM_CIPHERTEXT_SIZE] ^= 1;
    assert_eq!(
        open(&private, &enc, AGE_INFO, &ciphertext).map(|_| ()),
        Err(Error::Open)
    );
}

#[test]
fn test_public_key_wrong_length_is_refused() {
    let (_, public) = key_pair(1);
    let bytes = public.to_bytes();
    for len in [0, 32, PUBLIC_KEY_SIZE - 1] {
        assert_eq!(
            PublicKey::from_bytes(&bytes[..len]).map(|_| ()),
            Err(Error::PublicKeySize),
            "{len}"
        );
    }
    let mut long = bytes.clone();
    long.push(0);
    assert_eq!(
        PublicKey::from_bytes(&long).map(|_| ()),
        Err(Error::PublicKeySize)
    );
}

#[test]
fn test_public_key_unreduced_mlkem_coefficient_is_refused() {
    let (_, public) = key_pair(1);
    let mut bytes = public.to_bytes();
    // The first 12-bit coefficient becomes 0xfff, which is not below q.
    bytes[0] = 0xff;
    bytes[1] |= 0x0f;
    assert_eq!(
        PublicKey::from_bytes(&bytes).map(|_| ()),
        Err(Error::PublicKey)
    );
}

#[test]
fn test_open_wrong_enc_length_is_refused() {
    let (private, public) = key_pair(1);
    let (enc, ciphertext) = seal(&public, AGE_INFO, b"x").expect("seal");
    let mut long = enc.clone();
    long.push(0);
    for bad in [&enc[..0], &enc[..32], &enc[..ENC_SIZE - 1], &long[..]] {
        assert_eq!(
            decap(&private, bad).map(|_| ()),
            Err(Error::EncSize),
            "{}",
            bad.len()
        );
        assert_eq!(
            open(&private, bad, AGE_INFO, &ciphertext).map(|_| ()),
            Err(Error::EncSize),
            "{}",
            bad.len()
        );
    }
}

#[test]
fn test_open_low_order_share_is_refused() {
    let (private, public) = key_pair(1);
    let (mut enc, ciphertext) = seal(&public, AGE_INFO, b"x").expect("seal");
    enc[MLKEM_CIPHERTEXT_SIZE..].fill(0);
    assert_eq!(decap(&private, &enc).map(|_| ()), Err(Error::LowOrderPoint));
    assert_eq!(
        open(&private, &enc, AGE_INFO, &ciphertext).map(|_| ()),
        Err(Error::LowOrderPoint)
    );
}

#[test]
fn test_seal_to_low_order_x25519_key_is_refused() {
    let (_, public) = key_pair(1);
    let mut bytes = public.to_bytes();
    bytes[MLKEM_PUBLIC_KEY_SIZE..].fill(0);
    let public = PublicKey::from_bytes(&bytes).expect("Go accepts each 32-byte X25519 key");
    assert_eq!(
        seal(&public, AGE_INFO, b"x").map(|_| ()),
        Err(Error::LowOrderPoint)
    );
}

#[test]
fn test_seal_random_failure_is_refused() {
    let (_, public) = key_pair(1);
    let failed = seal_with(&public, AGE_INFO, b"x", |_| {
        Err(getrandom::Error::UNSUPPORTED)
    });
    assert_eq!(
        failed.map(|_| ()),
        Err(Error::Random(getrandom::Error::UNSUPPORTED))
    );
}

#[test]
fn test_seal_uses_each_byte_of_the_randomness() {
    let (_, public) = key_pair(1);
    let fixed = |byte: Option<usize>| {
        seal_with(&public, AGE_INFO, b"x", |buf| {
            buf.fill(7);
            if let Some(i) = byte {
                buf[i] = 8;
            }
            Ok(())
        })
        .expect("seal")
        .0
    };
    let base = fixed(None);
    assert_eq!(base, fixed(None), "the same randomness gives the same enc");
    assert_ne!(
        base[..MLKEM_CIPHERTEXT_SIZE],
        fixed(Some(0))[..MLKEM_CIPHERTEXT_SIZE]
    );
    assert_ne!(
        base[..MLKEM_CIPHERTEXT_SIZE],
        fixed(Some(31))[..MLKEM_CIPHERTEXT_SIZE]
    );
    assert_ne!(
        base[MLKEM_CIPHERTEXT_SIZE..],
        fixed(Some(32))[MLKEM_CIPHERTEXT_SIZE..]
    );
    assert_ne!(
        base[MLKEM_CIPHERTEXT_SIZE..],
        fixed(Some(63))[MLKEM_CIPHERTEXT_SIZE..]
    );
}

#[test]
fn test_error_texts_are_the_go_texts() {
    let texts = [
        (Error::PublicKeySize, "invalid public key size"),
        (Error::PublicKey, "mlkem: invalid polynomial encoding"),
        (Error::EncSize, "invalid encapsulated key size"),
        (
            Error::LowOrderPoint,
            "crypto/ecdh: bad X25519 remote ECDH input: low order point",
        ),
        (
            Error::Open,
            "chacha20poly1305: message authentication failed",
        ),
    ];
    for (error, text) in texts {
        assert_eq!(error.to_string(), text);
    }
    let random = Error::Random(getrandom::Error::UNSUPPORTED).to_string();
    assert!(random.starts_with("internal error: "), "{random}");
}

// --- Secrets --------------------------------------------------------------

#[test]
fn test_debug_of_secret_types_prints_no_content() {
    let (private, public) = key_pair(1);
    assert_eq!(format!("{private:?}"), "PrivateKey { .. }");
    let (shared, enc) = encap_derandomized(&public, &[3; RANDOMNESS_SIZE]).expect("encapsulate");
    assert_eq!(format!("{shared:?}"), "SharedSecret { .. }");
    let context = key_schedule(&SUITE_ID, shared.as_bytes(), AGE_INFO);
    assert_eq!(format!("{context:?}"), "Context { .. }");
    assert_eq!(enc.len(), ENC_SIZE);
    let ciphertext = context.seal(&[], b"file key");
    let plaintext = context.open(&[], &ciphertext).expect("open");
    assert_eq!(format!("{plaintext:?}"), "Plaintext { .. }");
}
