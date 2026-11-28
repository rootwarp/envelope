//! The Go-written fixtures: the frozen JSON bodies of `seal-plaintext` and
//! the manifest of the v1 golden shard set.
//!
//! The v1 and the v2 bodies of `seal-plaintext` hold the MAC of the golden
//! fields under the golden key. Thus a byte-for-byte match also checks the
//! `macInput` of each version.

mod common;

use common::{
    GOLDEN_MAC_KEY, MAC_KEY_ID_MISMATCH, MAC_MISMATCH, PassThrough, RecordingSealer,
    RecordingSource, assert_error, fixtures, golden_v2, golden_v2_key_id, golden35, hex, key32,
    read,
};
use envelope_manifest::{MAC_SOURCE_PIN, MacKey, VERSION_PIN, open, seal, stripe_len};
use sha2::{Digest, Sha256};

/// The plaintext of `fixtures/v1-shardset/manifest.age`.
///
/// This crate depends on no workspace crate (I-4), so it cannot decrypt the
/// file. The age CLI decrypted it one time with the identity of the
/// fixture. The test below binds this text to the fixture: each digest must
/// be the SHA-256 of the committed shard, and the MAC must verify under the
/// key of `mackey.hex`. A wrong text cannot pass both checks without that
/// key. The open of the encrypted file itself is a test of `envelope-key`.
const V1_SHARDSET_BODY: &str = concat!(
    r#"{"version":1,"k":3,"n":5,"ciphertext_len":4296,"stripe_len":1432,"digests":["#,
    r#""Of3vrSh8WHcOTy5poTvS4ew5ZgP7UTJwCHW9CpSwCRg=","#,
    r#""vDL13T/EjJKMEzzJ/M4fpJqranLo6US4MjQ9kH+kVjk=","#,
    r#""PJ21Ci8gfyj2yxsimcnAVe0QCwiM1rT3U1lL6rg5TWA=","#,
    r#""jonhl9wxSRJsJqf3SpF1ZwmcIu3X7QXjOEbp1zTx+ow=","#,
    r#""Dd+CkGDRcYuhSXL6ZcjTlWCKngxtSngfK0OMpQw74Ec="],"#,
    r#""mac":"fJjZmxtrPQpn5gpti58Z7xXlfD4fVaEbq6dY6thZBAI="}"#,
);

fn v1_shardset_mac_key() -> [u8; 32] {
    let text = String::from_utf8(read(&fixtures().join("v1-shardset/mackey.hex"))).expect("hex");
    key32(&hex(&text))
}

/// Seals `fields` with a sealer that records the body.
fn seal_plaintext(fields: &envelope_manifest::Fields, key: &[u8; 32]) -> Vec<u8> {
    let sealer = RecordingSealer::new();
    seal(fields, &MacKey::new(key), &sealer).expect("seal");
    let body = sealer.body.borrow().clone().expect("sealer got a body");
    assert!(!body.is_empty(), "seal gave an empty body");
    body
}

#[test]
fn test_seal_plaintext_v1_equals_the_go_golden_byte_for_byte() {
    let want = read(&fixtures().join("seal-plaintext/v1.json"));
    let got = seal_plaintext(&golden35(), &GOLDEN_MAC_KEY);
    assert_eq!(
        String::from_utf8(got.clone()).expect("UTF-8"),
        String::from_utf8(want.clone()).expect("UTF-8")
    );
    assert_eq!(got, want);
}

#[test]
fn test_seal_plaintext_v1_reseal_of_the_opened_manifest_is_the_same_body() {
    let want = read(&fixtures().join("seal-plaintext/v1.json"));
    let source = RecordingSource::new(GOLDEN_MAC_KEY);
    let m = open(&want, &source, &PassThrough).expect("open the golden");
    assert_eq!(seal_plaintext(m.fields(), &GOLDEN_MAC_KEY), want);
}

#[test]
fn test_seal_plaintext_v2_equals_the_go_golden_byte_for_byte() {
    let want = read(&fixtures().join("seal-plaintext/v2.json"));
    let got = seal_plaintext(&golden_v2(&golden_v2_key_id()), &GOLDEN_MAC_KEY);
    assert_eq!(
        String::from_utf8(got.clone()).expect("UTF-8"),
        String::from_utf8(want.clone()).expect("UTF-8")
    );
    assert_eq!(got, want);
}

#[test]
fn test_seal_plaintext_v2_opens_and_reseals_to_the_same_body() {
    let want = read(&fixtures().join("seal-plaintext/v2.json"));
    let source = RecordingSource::pin(&golden_v2_key_id(), GOLDEN_MAC_KEY);
    let m = open(&want, &source, &PassThrough).expect("open the golden");
    let f = m.fields();
    assert_eq!((f.version, f.mac_source), (VERSION_PIN, MAC_SOURCE_PIN));
    assert_eq!(f.mac_key_id, golden_v2_key_id());
    assert_eq!(source.names(), ["key_id_for", "key_for"]);
    assert_eq!(seal_plaintext(m.fields(), &GOLDEN_MAC_KEY), want);
}

#[test]
fn test_seal_plaintext_v2_with_one_bit_of_the_key_changed_fails_the_mac() {
    let want = read(&fixtures().join("seal-plaintext/v2.json"));
    let mut key = GOLDEN_MAC_KEY;
    key[0] ^= 0x01;
    let source = RecordingSource::pin(&golden_v2_key_id(), key);
    assert_error(open(&want, &source, &PassThrough), MAC_MISMATCH);
    // A source with another pin refuses at the key id, with no key call.
    let source = RecordingSource::pin(&[0; 16], GOLDEN_MAC_KEY);
    assert_error(open(&want, &source, &PassThrough), MAC_KEY_ID_MISMATCH);
    assert_eq!(source.names(), ["key_id_for"]);
}

#[test]
fn test_split_manifest_body_reseals_to_the_same_bytes() {
    // The body of one split of the Go tests. Its MAC key is not in the
    // fixture, so this test opens nothing. It checks that the writer gives
    // the same bytes for the fields of a real split.
    let want = read(&fixtures().join("seal-plaintext/split-manifest.json"));
    let digests_hex =
        String::from_utf8(read(&fixtures().join("seal-plaintext/split-digests.hex"))).expect("hex");
    let digests: Vec<Vec<u8>> = digests_hex.lines().map(hex).collect();
    let value: serde_json::Value = serde_json::from_slice(&want).expect("JSON");
    let fields = envelope_manifest::Fields {
        k: 3,
        n: 5,
        ciphertext_len: 100_003,
        stripe_len: stripe_len(100_003, 3),
        digests,
        ..golden35()
    };
    let got = seal_plaintext(&fields, &GOLDEN_MAC_KEY);
    let got: serde_json::Value = serde_json::from_slice(&got).expect("JSON");
    for key in [
        "version",
        "k",
        "n",
        "ciphertext_len",
        "stripe_len",
        "digests",
    ] {
        assert_eq!(got[key], value[key], "{key}");
    }
}

#[test]
fn test_v1_shardset_body_matches_the_committed_shards() {
    let dir = fixtures().join("v1-shardset");
    let value: serde_json::Value = serde_json::from_str(V1_SHARDSET_BODY).expect("JSON");
    let digests = value["digests"].as_array().expect("digests");
    assert_eq!(digests.len(), 5);
    for (i, digest) in digests.iter().enumerate() {
        let shard = read(&dir.join(format!("shard-{i:02}")));
        assert_eq!(
            shard.len() as u64,
            value["stripe_len"].as_u64().expect("stripe_len")
        );
        let sum = Sha256::digest(&shard);
        let want = base64_std(&sum);
        assert_eq!(digest.as_str(), Some(want.as_str()), "shard-{i:02}");
    }
}

#[test]
fn test_v1_shardset_mac_verifies_with_the_key_of_mackey_hex() {
    let key = v1_shardset_mac_key();
    let source = RecordingSource::new(key);
    let m = open(V1_SHARDSET_BODY.as_bytes(), &source, &PassThrough).expect("open");
    let f = m.fields();
    assert_eq!((f.version, f.k, f.n), (1, 3, 5));
    assert_eq!(f.ciphertext_len, 4296);
    assert_eq!(f.stripe_len, stripe_len(f.ciphertext_len, f.k));
    assert_eq!(source.names(), ["key_id_for", "key_for"]);
    // The writer gives the Go bytes again for the opened manifest.
    assert_eq!(
        seal_plaintext(m.fields(), &key),
        V1_SHARDSET_BODY.as_bytes()
    );
}

#[test]
fn test_v1_shardset_mac_fails_with_one_bit_of_the_key_changed() {
    let mut key = v1_shardset_mac_key();
    key[31] ^= 0x01;
    let source = RecordingSource::new(key);
    assert_error(
        open(V1_SHARDSET_BODY.as_bytes(), &source, &PassThrough),
        MAC_MISMATCH,
    );
}

/// Standard base64 with padding, written here so that the check of the
/// digests does not use the code under test.
fn base64_std(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let v = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[(v >> (18 - 6 * i) & 0x3f) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}
