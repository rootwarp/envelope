//! The ported v1 cases of `manifest_test.go`, `manifest_v2_test.go` and
//! `seal_plaintext_test.go` of the Go package `internal/manifest`.
//!
//! The Go tests encrypt with a file identity. These tests use an opener and
//! a sealer that pass the bytes through (I-4). The order of the checks of
//! `open` is the same.

mod common;

use common::{
    CountingOpener, Failing, GOLDEN_MAC_KEY, INCONSISTENT, MAC_KEY_ID_MISMATCH, MAC_MISMATCH,
    MALFORMED, PassThrough, RecordingSealer, RecordingSource, UNKNOWN_MAC_SOURCE,
    UNSUPPORTED_VERSION, WrongIdentity, append_member, assert_error, golden35, open_body, rewrite,
    seal_body, shaped,
};
use envelope_manifest::{
    Error, MAC_LEN, MAC_SOURCE_PIN, MAC_SOURCE_SCALAR, MacKey, VERSION, VERSION_PIN, open, seal,
    stripe_len,
};
use serde_json::{Value, json};

const OTHER_KEY: [u8; MAC_LEN] = [0x33; MAC_LEN];

/// The MAC of `golden35` under the golden key, as the Go vector gives it.
const GOLDEN_MAC_B64: &str = "uBIiAwk/XgDE+LxSkhSjh7MgbbS1lg9itop0zrgxzIQ=";

#[test]
fn test_seal_open_round_trip() {
    let fields = golden35();
    let body = seal_body(&fields, &GOLDEN_MAC_KEY);
    let m = open_body(&body, &GOLDEN_MAC_KEY).expect("open");
    let got = m.fields();
    assert_eq!(got.version, VERSION);
    assert_eq!(got.mac_source, MAC_SOURCE_SCALAR);
    assert!(got.mac_key_id.is_empty());
    assert_eq!(got.k, fields.k);
    assert_eq!(got.n, fields.n);
    assert_eq!(got.ciphertext_len, fields.ciphertext_len);
    assert_eq!(got.stripe_len, fields.stripe_len);
    assert_eq!(got.digests, fields.digests);
    assert_eq!(
        m.mac(),
        common::hex("b8122203093f5e00c4f8bc529214a387b3206db4b5960f62b68a74ceb831cc84")
    );
}

#[test]
fn test_seal_gives_the_body_to_the_sealer_and_returns_its_blob() {
    let sealer = RecordingSealer::new();
    let blob = seal(&golden35(), &MacKey::new(&GOLDEN_MAC_KEY), &sealer).expect("seal");
    assert_eq!(blob, [0x01]);
    let body = sealer.body.borrow().clone().expect("sealer got a body");
    let value: Value = serde_json::from_slice(&body).expect("JSON");
    assert_eq!(value["mac"], json!(GOLDEN_MAC_B64));
}

#[test]
fn test_seal_sealer_error_is_returned_unchanged() {
    let error = seal(&golden35(), &MacKey::new(&GOLDEN_MAC_KEY), &Failing).unwrap_err();
    assert_eq!(error.to_string(), WrongIdentity.to_string());
    let Error::Other(inner) = error else {
        panic!("want Error::Other");
    };
    assert!(inner.downcast_ref::<WrongIdentity>().is_some());
}

/// A change of one field of the write input.
type Change = fn(&mut envelope_manifest::Fields);

#[test]
fn test_seal_refuses_bad_fields_before_the_sealer() {
    let cases: &[(&str, Change)] = &[
        ("k = n", |f| f.k = f.n),
        ("short digest", |f| {
            f.digests[0].pop();
        }),
        ("missing digest", |f| {
            f.digests.pop();
        }),
        ("negative ciphertext_len", |f| f.ciphertext_len = -1),
        ("mac_source on v1", |f| f.mac_source = MAC_SOURCE_PIN),
        ("mac_key_id on v1", |f| f.mac_key_id = vec![0; 16]),
    ];
    for (name, change) in cases {
        let mut fields = golden35();
        change(&mut fields);
        let sealer = RecordingSealer::new();
        let error = seal(&fields, &MacKey::new(&GOLDEN_MAC_KEY), &sealer).unwrap_err();
        assert!(matches!(error, Error::Malformed), "{name}: {error:?}");
        assert!(sealer.body.borrow().is_none(), "{name}: sealer called");
    }
}

#[test]
fn test_seal_refuses_version_pin_with_mac_source_scalar() {
    let mut fields = golden35();
    fields.version = VERSION_PIN;
    fields.mac_source = MAC_SOURCE_SCALAR;
    fields.mac_key_id = vec![0x22; 16];
    let sealer = RecordingSealer::new();
    let error = seal(&fields, &MacKey::new(&[0x11; MAC_LEN]), &sealer).unwrap_err();
    assert_eq!(error.to_string(), UNKNOWN_MAC_SOURCE);
    assert!(sealer.body.borrow().is_none());
}

#[test]
fn test_seal_version_pin_is_not_supported_yet() {
    // This build writes version 1 only. A v2 body with a v1 MAC input would
    // never open, so seal refuses it before it computes a MAC.
    let mut fields = golden35();
    fields.version = VERSION_PIN;
    fields.mac_source = MAC_SOURCE_PIN;
    fields.mac_key_id = vec![0x22; 16];
    let sealer = RecordingSealer::new();
    let error = seal(&fields, &MacKey::new(&[0x11; MAC_LEN]), &sealer).unwrap_err();
    assert_eq!(error.to_string(), UNSUPPORTED_VERSION);
    assert!(sealer.body.borrow().is_none());
}

#[test]
fn test_open_rejects_reordered_digests() {
    let body = rewrite(&seal_body(&golden35(), &GOLDEN_MAC_KEY), |m| {
        let digests = m["digests"].as_array_mut().expect("digests");
        digests.swap(0, 1);
    });
    assert_error(open_body(&body, &GOLDEN_MAC_KEY), MAC_MISMATCH);
}

#[test]
fn test_open_rejects_altered_digest_byte() {
    let mut fields = golden35();
    fields.digests[0][0] ^= 0xff;
    let altered = seal_body(&fields, &GOLDEN_MAC_KEY);
    let altered: Value = serde_json::from_slice(&altered).expect("JSON");
    let body = rewrite(&seal_body(&golden35(), &GOLDEN_MAC_KEY), |m| {
        m["digests"] = altered["digests"].clone();
    });
    assert_error(open_body(&body, &GOLDEN_MAC_KEY), MAC_MISMATCH);
}

#[test]
fn test_open_rejects_altered_mac_byte() {
    let body = seal_body(&golden35(), &GOLDEN_MAC_KEY);
    let text = String::from_utf8(body).expect("UTF-8");
    let body = text.replace(GOLDEN_MAC_B64, &GOLDEN_MAC_B64.replacen('u', "v", 1));
    assert_error(open_body(body.as_bytes(), &GOLDEN_MAC_KEY), MAC_MISMATCH);
}

#[test]
fn test_open_rejects_foreign_mac_key() {
    let body = seal_body(&golden35(), &GOLDEN_MAC_KEY);
    assert_error(open_body(&body, &OTHER_KEY), MAC_MISMATCH);
}

#[test]
fn test_open_rejects_each_changed_field_by_mac() {
    let sealed = seal_body(&golden35(), &GOLDEN_MAC_KEY);
    let cases: &[(&str, Value)] = &[
        ("k", json!(2)),
        ("n", json!(4)),
        ("ciphertext_len", json!(1_048_575)),
        ("stripe_len", json!(349_525)),
        ("version", json!(1)),
    ];
    for (key, value) in cases {
        let body = rewrite(&sealed, |m| {
            m.insert((*key).to_owned(), value.clone());
            if *key == "n" {
                m["digests"].as_array_mut().expect("digests").pop();
            }
        });
        let result = open_body(&body, &GOLDEN_MAC_KEY);
        if *key == "version" {
            assert!(result.is_ok(), "the same version keeps the MAC");
        } else {
            assert_error(result, MAC_MISMATCH);
        }
    }
}

#[test]
fn test_open_rejects_dropped_digest_before_mac() {
    let sealed = seal_body(&golden35(), &GOLDEN_MAC_KEY);
    let body = rewrite(&sealed, |m| {
        m["digests"].as_array_mut().expect("digests").pop();
    });
    let source = RecordingSource::new(GOLDEN_MAC_KEY);
    assert_error(open(&body, &source, &PassThrough), MALFORMED);
    assert!(source.names().is_empty(), "{:?}", source.names());

    let body = rewrite(&sealed, |m| {
        m["digests"].as_array_mut().expect("digests").pop();
        m.insert("n".to_owned(), json!(4));
    });
    assert_error(open_body(&body, &GOLDEN_MAC_KEY), MAC_MISMATCH);
}

#[test]
fn test_open_inconsistent_is_not_mac_mismatch() {
    let mut fields = golden35();
    fields.stripe_len += 1;
    let body = seal_body(&fields, &GOLDEN_MAC_KEY);
    let source = RecordingSource::new(GOLDEN_MAC_KEY);
    assert_error(open(&body, &source, &PassThrough), INCONSISTENT);
    assert_eq!(source.names(), ["key_id_for", "key_for"]);
}

#[test]
fn test_open_stripe_len_equal_to_the_ceiling_is_consistent() {
    for ciphertext_len in [0, 1, 2, 3, 4, 299_999, 300_000, 300_001] {
        let mut fields = shaped(3, 5);
        fields.ciphertext_len = ciphertext_len;
        fields.stripe_len = stripe_len(ciphertext_len, 3);
        let body = seal_body(&fields, &GOLDEN_MAC_KEY);
        assert!(
            open_body(&body, &GOLDEN_MAC_KEY).is_ok(),
            "ciphertext_len {ciphertext_len}"
        );
        fields.stripe_len -= 1;
        if fields.stripe_len >= 0 {
            let body = seal_body(&fields, &GOLDEN_MAC_KEY);
            assert_error(open_body(&body, &GOLDEN_MAC_KEY), INCONSISTENT);
        }
    }
}

#[test]
fn test_open_rejects_version_bump_before_any_key_call() {
    let sealed = seal_body(&golden35(), &GOLDEN_MAC_KEY);
    for version in [0, 2, 3, u32::MAX] {
        let body = rewrite(&sealed, |m| {
            m.insert("version".to_owned(), json!(version));
        });
        let source = RecordingSource::new(GOLDEN_MAC_KEY);
        let opener = CountingOpener::new();
        assert_error(open(&body, &source, &opener), UNSUPPORTED_VERSION);
        assert_eq!(opener.calls.get(), 1, "version {version}");
        assert!(source.names().is_empty(), "version {version}");
    }
}

#[test]
fn test_open_version_check_comes_before_the_shape_check() {
    let body = br#"{"version":3,"k":-1}"#;
    let source = RecordingSource::new(GOLDEN_MAC_KEY);
    assert_error(open(body, &source, &PassThrough), UNSUPPORTED_VERSION);
    let body = br#"{"version":1,"k":-1}"#;
    assert_error(open(body, &source, &PassThrough), MALFORMED);
    assert!(source.names().is_empty());
}

#[test]
fn test_open_opener_error_is_returned_unchanged_before_any_key_call() {
    let body = seal_body(&golden35(), &GOLDEN_MAC_KEY);
    let source = RecordingSource::new(GOLDEN_MAC_KEY);
    let error = open(&body, &source, &Failing).unwrap_err();
    assert_eq!(error.to_string(), WrongIdentity.to_string());
    let Error::Other(inner) = error else {
        panic!("want Error::Other");
    };
    assert!(inner.downcast_ref::<WrongIdentity>().is_some());
    assert!(source.names().is_empty());
}

#[test]
fn test_open_key_id_for_comes_before_key_for() {
    let body = seal_body(&golden35(), &GOLDEN_MAC_KEY);
    let source = RecordingSource::new(GOLDEN_MAC_KEY);
    let m = open(&body, &source, &PassThrough).expect("open");
    assert_eq!(m.fields().version, VERSION);
    assert_eq!(
        *source.calls.borrow(),
        [
            ("key_id_for", VERSION, MAC_SOURCE_SCALAR),
            ("key_for", VERSION, MAC_SOURCE_SCALAR)
        ]
    );
}

#[test]
fn test_open_key_id_mismatch_calls_no_key_for() {
    let body = seal_body(&golden35(), &GOLDEN_MAC_KEY);
    let mut source = RecordingSource::new(GOLDEN_MAC_KEY);
    source.key_id = vec![0xee; 16];
    assert_error(open(&body, &source, &PassThrough), MAC_KEY_ID_MISMATCH);
    assert_eq!(source.names(), ["key_id_for"]);
}

#[test]
fn test_open_key_id_for_error_is_returned_unchanged() {
    let body = seal_body(&golden35(), &GOLDEN_MAC_KEY);
    let mut source = RecordingSource::new(GOLDEN_MAC_KEY);
    source.fail_key_id_for = true;
    let error = open(&body, &source, &PassThrough).unwrap_err();
    assert!(matches!(error, Error::Other(_)), "{error:?}");
    assert_eq!(source.names(), ["key_id_for"]);
}

#[test]
fn test_open_key_for_error_is_returned_unchanged() {
    let body = seal_body(&golden35(), &GOLDEN_MAC_KEY);
    let mut source = RecordingSource::new(GOLDEN_MAC_KEY);
    source.fail_key_for = true;
    let error = open(&body, &source, &PassThrough).unwrap_err();
    assert!(matches!(error, Error::Other(_)), "{error:?}");
    assert_eq!(source.names(), ["key_id_for", "key_for"]);
}

#[test]
fn test_open_v1_body_with_mac_source_fields_is_malformed() {
    let sealed = seal_body(&golden35(), &GOLDEN_MAC_KEY);
    for (key, value) in [
        ("mac_source", json!(MAC_SOURCE_PIN)),
        ("mac_key_id", json!("AQEBAQEBAQEBAQEBAQEBAQ==")),
    ] {
        let body = rewrite(&sealed, |m| {
            m.insert(key.to_owned(), value);
        });
        let source = RecordingSource::new(GOLDEN_MAC_KEY);
        assert_error(open(&body, &source, &PassThrough), MALFORMED);
        assert!(source.names().is_empty(), "{key}");
    }
}

#[test]
fn test_unknown_top_level_key_is_inert() {
    let sealed = seal_body(&golden35(), &GOLDEN_MAC_KEY);
    let body = append_member(&sealed, r#""future_field":{"nested":true}"#);
    let m = open_body(&body, &GOLDEN_MAC_KEY).expect("open");
    assert_eq!(m.fields().digests, golden35().digests);
}

#[test]
fn test_duplicate_key_fails_mac() {
    // Go keeps the last duplicate, so k=9 does not match the MAC. Do not
    // refuse duplicates as malformed JSON.
    let mut fields = shaped(3, 16);
    fields.ciphertext_len = 48;
    fields.stripe_len = stripe_len(48, 3);
    let body = append_member(&seal_body(&fields, &GOLDEN_MAC_KEY), r#""k":9"#);
    assert_error(open_body(&body, &GOLDEN_MAC_KEY), MAC_MISMATCH);
}

#[test]
fn test_duplicate_key_with_the_sealed_value_last_opens() {
    let sealed = seal_body(&golden35(), &GOLDEN_MAC_KEY);
    let text = String::from_utf8(sealed).expect("UTF-8");
    let body = text.replacen(r#""k":3,"#, r#""k":9,"k":3,"#, 1);
    assert!(open_body(body.as_bytes(), &GOLDEN_MAC_KEY).is_ok());
}

#[test]
fn test_null_keeps_a_number_and_clears_a_byte_field() {
    let sealed = seal_body(&golden35(), &GOLDEN_MAC_KEY);
    // A null mac_source and mac_key_id are the zero values of v1.
    let body = append_member(&sealed, r#""mac_source":null,"mac_key_id":null"#);
    assert!(open_body(&body, &GOLDEN_MAC_KEY).is_ok());
    // Go keeps k = 3 across a null, so the MAC still matches.
    let body = append_member(&sealed, r#""k":null"#);
    assert!(open_body(&body, &GOLDEN_MAC_KEY).is_ok());
    // Go clears the MAC and the digests at a null.
    for member in [r#""mac":null"#, r#""digests":null"#] {
        let body = append_member(&sealed, member);
        assert_error(open_body(&body, &GOLDEN_MAC_KEY), MALFORMED);
    }
}

#[test]
fn test_float_into_integer_field_is_malformed() {
    let sealed = seal_body(&golden35(), &GOLDEN_MAC_KEY);
    for member in [r#""k":3.5"#, r#""k":1.0e6"#, r#""k":3.0"#] {
        let body = append_member(&sealed, member);
        assert_error(open_body(&body, &GOLDEN_MAC_KEY), MALFORMED);
    }
}

#[test]
fn test_negative_lengths_are_rejected_before_conversion() {
    let sealed = seal_body(&golden35(), &GOLDEN_MAC_KEY);
    for key in ["ciphertext_len", "stripe_len", "k", "n"] {
        let body = rewrite(&sealed, |m| {
            m.insert(key.to_owned(), json!(-1));
        });
        let source = RecordingSource::new(GOLDEN_MAC_KEY);
        assert_error(open(&body, &source, &PassThrough), MALFORMED);
        assert!(source.names().is_empty(), "{key}");
    }
}

#[test]
fn test_open_text_that_is_not_json_gives_the_go_syntax_error() {
    // The body of fixtures/malformed/manifest-json-garbage.
    let source = RecordingSource::new(GOLDEN_MAC_KEY);
    assert_error(
        open(b"this is not json", &source, &PassThrough),
        "invalid character 'h' in literal true (expecting 'r')",
    );
    assert_error(
        open(b"", &source, &PassThrough),
        "unexpected end of JSON input",
    );
    assert!(source.names().is_empty());
}

#[test]
fn test_open_bad_base64_gives_the_go_text() {
    let sealed = seal_body(&golden35(), &GOLDEN_MAC_KEY);
    let body = append_member(&sealed, r#""mac":"uBIi!""#);
    assert_error(
        open_body(&body, &GOLDEN_MAC_KEY),
        "illegal base64 data at input byte 4",
    );
}

#[test]
fn test_open_k_equal_to_n_is_malformed() {
    // The change of fixtures/malformed/manifest-k-equals-n.
    let sealed = seal_body(&shaped(2, 3), &GOLDEN_MAC_KEY);
    let text = String::from_utf8(sealed).expect("UTF-8");
    let body = text.replacen(r#""k":2,"n":3,"#, r#""k":3,"n":3,"#, 1);
    assert_error(open_body(body.as_bytes(), &GOLDEN_MAC_KEY), MALFORMED);
}

#[test]
fn test_open_key_with_a_different_case_is_the_field() {
    // Go matches a key with the Go fold when no exact key matches. Each
    // alias below has the result that the Go reader gives.
    let sealed = seal_body(&golden35(), &GOLDEN_MAC_KEY);
    let text = String::from_utf8(sealed.clone()).expect("UTF-8");
    let body = text.replacen(r#""k":3,"#, r#""K":3,"#, 1);
    assert!(open_body(body.as_bytes(), &GOLDEN_MAC_KEY).is_ok());
    let body = text.replacen(r#""k":3,"#, r#""\u212a":3,"#, 1);
    assert!(open_body(body.as_bytes(), &GOLDEN_MAC_KEY).is_ok());
    let other_mac = r#""MAC":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=""#;
    let cases: &[(&str, &str)] = &[
        (r#""K":5"#, MALFORMED),
        (r#""K":"x""#, MALFORMED),
        (r#""MAC_SOURCE":1"#, MALFORMED),
        (r#""Ciphertext_Len":-1"#, MALFORMED),
        (r#""Version":2"#, UNSUPPORTED_VERSION),
        (r#""Digests":[]"#, MALFORMED),
        (r#""\u017ftripe_len":7"#, MAC_MISMATCH),
        (other_mac, MAC_MISMATCH),
    ];
    for (member, want) in cases {
        let body = append_member(&sealed, member);
        assert_error(open_body(&body, &GOLDEN_MAC_KEY), want);
    }
}

#[test]
fn test_stripe_len_is_the_ceiling_of_the_division() {
    let cases: &[(i64, i64, i64)] = &[
        (0, 3, 0),
        (0, 1, 0),
        (1, 3, 1),
        (2, 3, 1),
        (3, 3, 1),
        (4, 3, 2),
        (9, 3, 3),
        (10, 3, 4),
        (100, 7, 15),
        (1_048_576, 3, 349_526),
        (1, 1, 1),
        (10, 1, 10),
    ];
    for &(ciphertext_len, k, want) in cases {
        assert_eq!(
            stripe_len(ciphertext_len, k),
            want,
            "stripe_len({ciphertext_len}, {k})"
        );
    }
}

#[test]
fn test_stripe_len_wraps_as_the_go_int64_does() {
    // Go adds k - 1 with a wrap. The result is negative and never equals a
    // stripe length that passed the shape check.
    assert_eq!(stripe_len(i64::MAX, 1), i64::MAX);
    assert_eq!(stripe_len(i64::MAX, 2), i64::MIN / 2);
    assert_eq!(
        stripe_len(i64::MAX, 255),
        (i64::MAX.wrapping_add(254)) / 255
    );
}

#[test]
fn test_open_huge_ciphertext_len_is_inconsistent_with_no_panic() {
    let mut fields = shaped(2, 3);
    fields.ciphertext_len = i64::MAX;
    fields.stripe_len = i64::MAX / 2 + 1;
    let body = seal_body(&fields, &GOLDEN_MAC_KEY);
    assert_error(open_body(&body, &GOLDEN_MAC_KEY), INCONSISTENT);
}

#[test]
fn test_error_texts_are_the_go_texts() {
    let cases: &[(Error, &str)] = &[
        (Error::UnsupportedVersion, UNSUPPORTED_VERSION),
        (Error::Malformed, MALFORMED),
        (Error::UnknownMacSource, UNKNOWN_MAC_SOURCE),
        (Error::MacKeyIdMismatch, MAC_KEY_ID_MISMATCH),
        (Error::MacMismatch, MAC_MISMATCH),
        (Error::Inconsistent, INCONSISTENT),
        (Error::Base64(7), "illegal base64 data at input byte 7"),
    ];
    for (error, want) in cases {
        assert_eq!(error.to_string(), *want);
    }
}
