//! The ported cases of `manifest_v2_test.go` of the Go package
//! `internal/manifest`: manifest version 2, authenticated by the pin.
//!
//! The Go tests encrypt with a file identity and read shard files after a
//! successful open. These tests use an opener and a sealer that pass the
//! bytes through (I-4). This crate reads no shard, and [`open`] gives no
//! manifest on a failure, so the Go check "no shard read" is the check that
//! `open` gave an error. The unit tests of `src/manifest/tests.rs` hold the
//! golden vector, the field offsets and the shape check of the v2
//! `macInput`.

mod common;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::{
    CountingOpener, GOLDEN_MAC_KEY, INCONSISTENT, MAC_KEY_ID_MISMATCH, MAC_MISMATCH, MALFORMED,
    PassThrough, RecordingSealer, RecordingSource, UNKNOWN_MAC_SOURCE, UNSUPPORTED_VERSION,
    V2_KEY_ID, V2_MAC_KEY, assert_error, golden_v2, golden35, rewrite, seal_body,
};
use envelope_manifest::{
    DIGEST_LEN, Error, Fields, MAC_KEY_ID_LEN, MAC_LEN, MAC_SOURCE_PIN, MAC_SOURCE_SCALAR, MacKey,
    VERSION, VERSION_PIN, open, seal,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// The JSON body of the v2 fixture of the Go tests: `golden_v2` with the
/// key id [`V2_KEY_ID`], sealed under [`V2_MAC_KEY`].
fn sealed_v2() -> Vec<u8> {
    seal_body(&golden_v2(&V2_KEY_ID), &V2_MAC_KEY)
}

/// A key source that expects the key id and the key of [`sealed_v2`].
fn v2_source() -> RecordingSource {
    RecordingSource::pin(&V2_KEY_ID, V2_MAC_KEY)
}

/// Sets the JSON member `key` of `body` to the standard base64 of `bytes`.
fn with_bytes(body: &[u8], key: &str, bytes: &[u8]) -> Vec<u8> {
    rewrite(body, |m| {
        m.insert(key.to_owned(), json!(STANDARD.encode(bytes)));
    })
}

#[test]
fn test_seal_open_v2_round_trip() {
    let fields = golden_v2(&V2_KEY_ID);
    let body = seal_body(&fields, &V2_MAC_KEY);
    let source = v2_source();
    let m = open(&body, &source, &PassThrough).expect("open");
    let got = m.fields();
    assert_eq!(got.version, VERSION_PIN);
    assert_eq!(got.mac_source, MAC_SOURCE_PIN);
    assert_eq!(got.mac_key_id, V2_KEY_ID);
    assert_eq!(
        (got.k, got.n, got.ciphertext_len, got.stripe_len),
        (fields.k, fields.n, fields.ciphertext_len, fields.stripe_len)
    );
    assert_eq!(got.digests, fields.digests);
    assert_eq!(m.mac().len(), MAC_LEN);
    // A new seal of the opened fields gives the same body.
    assert_eq!(seal_body(got, &V2_MAC_KEY), body);
}

#[test]
fn test_seal_v2_body_has_the_v2_fields_in_the_go_order() {
    let body = sealed_v2();
    let text = String::from_utf8(body).expect("UTF-8");
    assert!(
        text.starts_with(
            r#"{"version":2,"mac_source":1,"mac_key_id":"IiIiIiIiIiIiIiIiIiIiIg==","k":3,"#
        ),
        "{text}"
    );
}

#[test]
fn test_seal_v2_refuses_a_key_id_of_another_length_before_the_sealer() {
    for len in [0, 15, 17] {
        let fields = golden_v2(&vec![0x22; len]);
        let sealer = RecordingSealer::new();
        let error = seal(&fields, &MacKey::new(&V2_MAC_KEY), &sealer).unwrap_err();
        assert!(matches!(error, Error::Malformed), "{len}: {error:?}");
        assert!(sealer.body.borrow().is_none(), "{len}: sealer called");
    }
}

#[test]
fn test_seal_v2_refuses_an_unknown_source_before_the_shape_check() {
    // The check of the pin source is the first step of seal, as in Go.
    let mut fields = golden_v2(&[0x22; 3]);
    fields.mac_source = 99;
    let sealer = RecordingSealer::new();
    let error = seal(&fields, &MacKey::new(&V2_MAC_KEY), &sealer).unwrap_err();
    assert!(matches!(error, Error::UnknownMacSource), "{error:?}");
    assert!(sealer.body.borrow().is_none());
}

#[test]
fn test_open_v2_step_order_success_calls_key_id_for_before_key_for() {
    let source = v2_source();
    let opener = CountingOpener::new();
    let m = open(&sealed_v2(), &source, &opener).expect("open");
    assert_eq!(m.fields().version, VERSION_PIN);
    assert_eq!(opener.calls.get(), 1);
    assert_eq!(
        *source.calls.borrow(),
        [
            ("key_id_for", VERSION_PIN, MAC_SOURCE_PIN),
            ("key_for", VERSION_PIN, MAC_SOURCE_PIN)
        ]
    );
    assert_eq!(source.interactions(), 1);
}

#[test]
fn test_open_v2_step_order_version_3_calls_no_source() {
    let body = rewrite(&sealed_v2(), |m| {
        m.insert("version".to_owned(), json!(3));
    });
    let source = v2_source();
    let opener = CountingOpener::new();
    assert_error(open(&body, &source, &opener), UNSUPPORTED_VERSION);
    assert_eq!(opener.calls.get(), 1);
    assert!(source.names().is_empty(), "{:?}", source.names());
    assert_eq!(source.interactions(), 0);
}

#[test]
fn test_open_v2_step_order_malformed_15_byte_id_calls_no_source() {
    let body = with_bytes(&sealed_v2(), "mac_key_id", &V2_KEY_ID[..15]);
    let source = v2_source();
    assert_error(open(&body, &source, &PassThrough), MALFORMED);
    assert!(source.names().is_empty(), "{:?}", source.names());
}

#[test]
fn test_open_v2_step_order_unknown_mac_source_calls_no_source() {
    let body = rewrite(&sealed_v2(), |m| {
        m.insert("mac_source".to_owned(), json!(99));
    });
    let source = v2_source();
    assert_error(open(&body, &source, &PassThrough), UNKNOWN_MAC_SOURCE);
    assert!(source.names().is_empty(), "{:?}", source.names());
}

#[test]
fn test_open_v2_shape_check_comes_before_the_source_check() {
    // Go runs validateShape before knownMACSource.
    let body = rewrite(&with_bytes(&sealed_v2(), "mac_key_id", &[0x22; 15]), |m| {
        m.insert("mac_source".to_owned(), json!(99));
    });
    let source = v2_source();
    assert_error(open(&body, &source, &PassThrough), MALFORMED);
    assert!(source.names().is_empty(), "{:?}", source.names());
}

#[test]
fn test_open_v2_step_order_key_id_mismatch_calls_no_key_for() {
    let source = RecordingSource::pin(&[0x99; MAC_KEY_ID_LEN], V2_MAC_KEY);
    assert_error(
        open(&sealed_v2(), &source, &PassThrough),
        MAC_KEY_ID_MISMATCH,
    );
    assert_eq!(source.names(), ["key_id_for"]);
    assert_eq!(source.interactions(), 0);
}

#[test]
fn test_open_v2_step_order_mac_mismatch_after_key_for() {
    let source = RecordingSource::pin(&V2_KEY_ID, [0x33; MAC_LEN]);
    assert_error(open(&sealed_v2(), &source, &PassThrough), MAC_MISMATCH);
    assert_eq!(source.names(), ["key_id_for", "key_for"]);
}

#[test]
fn test_open_v2_step_order_inconsistent_stripe_len_is_last() {
    let mut fields = golden_v2(&V2_KEY_ID);
    fields.stripe_len += 1;
    let body = seal_body(&fields, &V2_MAC_KEY);
    let source = v2_source();
    assert_error(open(&body, &source, &PassThrough), INCONSISTENT);
    assert_eq!(source.names(), ["key_id_for", "key_for"]);
}

#[test]
fn test_open_v2_mutated_mac_source_fails_the_mac() {
    // The scalar source is a known source, so the check of the key source
    // passes and the MAC decides.
    let body = rewrite(&sealed_v2(), |m| {
        m.insert("mac_source".to_owned(), json!(MAC_SOURCE_SCALAR));
    });
    let source = v2_source();
    assert_error(open(&body, &source, &PassThrough), MAC_MISMATCH);
    assert_eq!(
        *source.calls.borrow(),
        [
            ("key_id_for", VERSION_PIN, MAC_SOURCE_SCALAR),
            ("key_for", VERSION_PIN, MAC_SOURCE_SCALAR)
        ]
    );
}

#[test]
fn test_open_v2_mutated_mac_key_id_fails_the_mac() {
    let mut changed = V2_KEY_ID;
    changed[0] ^= 0xff;
    let body = with_bytes(&sealed_v2(), "mac_key_id", &changed);
    // The key id check is a usability aid: a source that expects the
    // changed id passes it, and the MAC gives the verdict.
    let source = RecordingSource::pin(&changed, V2_MAC_KEY);
    assert_error(open(&body, &source, &PassThrough), MAC_MISMATCH);
    assert_eq!(source.names(), ["key_id_for", "key_for"]);
}

#[test]
fn test_open_v2_mac_key_id_of_another_length_is_malformed() {
    for len in [0, 15, 17] {
        let mut id = vec![0; len];
        let common = len.min(MAC_KEY_ID_LEN);
        id[..common].copy_from_slice(&V2_KEY_ID[..common]);
        if len == 17 {
            id[16] = 0xff;
        }
        let body = with_bytes(&sealed_v2(), "mac_key_id", &id);
        let source = v2_source();
        assert_error(open(&body, &source, &PassThrough), MALFORMED);
        assert!(source.names().is_empty(), "{len}: {:?}", source.names());
    }
}

#[test]
fn test_open_v2_without_a_key_id_member_is_malformed() {
    let body = rewrite(&sealed_v2(), |m| {
        m.remove("mac_key_id");
    });
    let source = v2_source();
    assert_error(open(&body, &source, &PassThrough), MALFORMED);
    assert!(source.names().is_empty(), "{:?}", source.names());
}

#[test]
fn test_open_v1_body_with_version_2_is_malformed() {
    // A v1 body has no key id. Version 2 needs 16 bytes.
    let body = rewrite(&seal_body(&golden35(), &GOLDEN_MAC_KEY), |m| {
        m.insert("version".to_owned(), json!(VERSION_PIN));
    });
    let source = RecordingSource::new(GOLDEN_MAC_KEY);
    assert_error(open(&body, &source, &PassThrough), MALFORMED);
    assert!(source.names().is_empty(), "{:?}", source.names());
}

#[test]
fn test_open_v2_key_id_of_the_source_with_another_length_is_a_mismatch() {
    // The compare refuses ids of different lengths. An empty id is the id
    // of a source with no pin.
    for len in [0, 15, 17] {
        let source = RecordingSource::pin(&vec![0x22; len], V2_MAC_KEY);
        assert_error(
            open(&sealed_v2(), &source, &PassThrough),
            MAC_KEY_ID_MISMATCH,
        );
        assert_eq!(source.names(), ["key_id_for"], "{len}");
    }
}

#[test]
fn test_open_v2_key_id_that_differs_in_the_last_byte_is_a_mismatch() {
    let mut want = V2_KEY_ID;
    want[MAC_KEY_ID_LEN - 1] ^= 0x01;
    let source = RecordingSource::pin(&want, V2_MAC_KEY);
    assert_error(
        open(&sealed_v2(), &source, &PassThrough),
        MAC_KEY_ID_MISMATCH,
    );
    assert_eq!(source.names(), ["key_id_for"]);
}

#[test]
fn test_open_v2_key_id_for_error_is_returned_unchanged() {
    let mut source = v2_source();
    source.fail_key_id_for = true;
    let error = open(&sealed_v2(), &source, &PassThrough).unwrap_err();
    assert!(matches!(error, Error::Other(_)), "{error:?}");
    assert_eq!(source.names(), ["key_id_for"]);
}

#[test]
fn test_v1_mac_does_not_validate_v2_body() {
    let key = [0x5a; MAC_LEN];
    let v1 = seal_body(&golden35(), &key);
    let v2 = seal_body(&golden_v2(&common::golden_v2_key_id()), &key);
    let mac = |body: &[u8]| {
        let value: Value = serde_json::from_slice(body).expect("JSON");
        value["mac"].clone()
    };
    assert_ne!(mac(&v1), mac(&v2));

    // The v2 body with the v1 MAC.
    let body = rewrite(&v2, |m| {
        m.insert("mac".to_owned(), mac(&v1));
    });
    let source = RecordingSource::pin(&common::golden_v2_key_id(), key);
    assert_error(open(&body, &source, &PassThrough), MAC_MISMATCH);

    // The v1 body with the v2 MAC.
    let body = rewrite(&v1, |m| {
        m.insert("mac".to_owned(), mac(&v2));
    });
    let source = RecordingSource::new(key);
    assert_error(open(&body, &source, &PassThrough), MAC_MISMATCH);
}

#[test]
fn test_open_rejects_recipient_only_forgery() {
    // A party with only the recipient string seals a v2 manifest under a
    // key of its choice. It can copy the key id, because the key id is not
    // secret. The MAC under the pin key refuses the manifest.
    let (k, n) = (2, 3);
    let stripe = [0xab; 32];
    let digests: Vec<Vec<u8>> = (0..n).map(|_| Sha256::digest(stripe).to_vec()).collect();
    let key_id = [0xcd; MAC_KEY_ID_LEN];
    let pin_key = [0x11; MAC_LEN];
    let forger_key = [0x22; MAC_LEN];
    assert_ne!(pin_key, forger_key);
    let fields = Fields {
        version: VERSION_PIN,
        mac_source: MAC_SOURCE_PIN,
        mac_key_id: key_id.to_vec(),
        k,
        n,
        ciphertext_len: k * 32,
        stripe_len: 32,
        digests,
    };
    assert_eq!(fields.digests[0].len(), DIGEST_LEN);
    let body = seal_body(&fields, &forger_key);

    let source = RecordingSource::pin(&key_id, pin_key);
    assert_error(open(&body, &source, &PassThrough), MAC_MISMATCH);
    assert_eq!(source.names(), ["key_id_for", "key_for"]);
}

#[test]
fn test_open_key_id_mismatch_has_zero_interactions() {
    let source = RecordingSource::pin(&[0xee; MAC_KEY_ID_LEN], V2_MAC_KEY);
    let error = open(&sealed_v2(), &source, &PassThrough).unwrap_err();
    assert!(matches!(error, Error::MacKeyIdMismatch), "{error:?}");
    assert!(!matches!(error, Error::MacMismatch));
    assert_eq!(source.interactions(), 0);
    assert_eq!(source.names(), ["key_id_for"]);
}

#[test]
fn test_open_v1_with_a_hardware_bundle_stub_has_zero_interactions() {
    // A source that also has a pin opens a v1 manifest with the v1 key and
    // no v2 call.
    let body = seal_body(&golden35(), &GOLDEN_MAC_KEY);
    let mut source = RecordingSource::new(GOLDEN_MAC_KEY);
    source.key_id = Vec::new();
    let m = open(&body, &source, &PassThrough).expect("open");
    assert_eq!(m.fields().version, VERSION);
    assert_eq!(source.interactions(), 0);
    assert_eq!(
        *source.calls.borrow(),
        [
            ("key_id_for", VERSION, MAC_SOURCE_SCALAR),
            ("key_for", VERSION, MAC_SOURCE_SCALAR)
        ]
    );
}
