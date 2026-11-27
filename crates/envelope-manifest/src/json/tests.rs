use std::fs;
use std::path::Path;

use super::*;
use crate::{DIGEST_LEN, Fields, MAC_LEN, MAC_SOURCE_PIN, VERSION, VERSION_PIN};

fn write_manifest(m: &Manifest) -> Vec<u8> {
    write(&m.fields, &m.mac)
}

fn golden(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/seal-plaintext")
        .join(name);
    fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn digests35() -> Vec<Vec<u8>> {
    (0..5u8)
        .map(|i| (0..32u8).map(|j| i * 32 + j).collect())
        .collect()
}

fn manifest(fields: Fields, mac: Vec<u8>) -> Manifest {
    Manifest { fields, mac }
}

fn fields35(version: u32, mac_source: u32, mac_key_id: Vec<u8>) -> Fields {
    Fields {
        version,
        mac_source,
        mac_key_id,
        k: 3,
        n: 5,
        ciphertext_len: 1_048_576,
        stripe_len: 349_526,
        digests: digests35(),
    }
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// The v1 body of the Go golden `seal-plaintext/v1.json`.
fn golden_v1() -> Manifest {
    manifest(
        fields35(VERSION, 0, Vec::new()),
        hex("b8122203093f5e00c4f8bc529214a387b3206db4b5960f62b68a74ceb831cc84"),
    )
}

/// Reads `body` and gives the error, or panics if it reads.
fn read_err(body: &[u8]) -> Error {
    match read(body) {
        Ok(m) => panic!("read {:?}: got {:?}", String::from_utf8_lossy(body), m),
        Err(e) => e,
    }
}

fn assert_malformed(body: &[u8]) {
    let error = read_err(body);
    assert!(
        matches!(error, Error::Malformed),
        "read {:?}: got {error:?}",
        String::from_utf8_lossy(body)
    );
}

#[test]
fn test_write_v1_equals_the_go_golden_byte_for_byte() {
    assert_eq!(
        String::from_utf8(write_manifest(&golden_v1())).expect("UTF-8"),
        String::from_utf8(golden("v1.json")).expect("UTF-8")
    );
}

#[test]
fn test_write_v2_fields_equal_the_go_golden_byte_for_byte() {
    // The v2 golden checks the two fields that a v1 body omits. The MAC is
    // the MAC of the golden. This test does not compute a v2 MAC.
    let key_id: Vec<u8> = (0xa0..0xb0).collect();
    let m = manifest(
        fields35(VERSION_PIN, MAC_SOURCE_PIN, key_id),
        hex("03e77824f1552e14c793750dab3d3694d49e572e023fca81375e5ad4c4040c48"),
    );
    assert_eq!(
        String::from_utf8(write_manifest(&m)).expect("UTF-8"),
        String::from_utf8(golden("v2.json")).expect("UTF-8")
    );
}

#[test]
fn test_write_omits_each_zero_field_alone() {
    let mut m = golden_v1();
    m.fields.mac_source = 7;
    let text = String::from_utf8(write_manifest(&m)).expect("UTF-8");
    assert!(
        text.starts_with(r#"{"version":1,"mac_source":7,"k":3,"#),
        "{text}"
    );

    let mut m = golden_v1();
    m.fields.mac_key_id = vec![0xfb];
    let text = String::from_utf8(write_manifest(&m)).expect("UTF-8");
    assert!(
        text.starts_with(r#"{"version":1,"mac_key_id":"+w==","k":3,"#),
        "{text}"
    );
}

#[test]
fn test_write_v1_has_no_mac_source_key() {
    let text = String::from_utf8(write_manifest(&golden_v1())).expect("UTF-8");
    assert!(!text.contains("\"mac_source\""), "{text}");
    assert!(!text.contains("\"mac_key_id\""), "{text}");
}

#[test]
fn test_write_digests_are_base64_strings() {
    let text = String::from_utf8(write_manifest(&golden_v1())).expect("UTF-8");
    assert!(
        text.contains(r#""digests":["AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","#),
        "{text}"
    );
}

#[test]
fn test_write_negative_and_large_numbers_in_decimal() {
    let mut m = golden_v1();
    m.fields.k = -1;
    m.fields.ciphertext_len = i64::MAX;
    m.fields.stripe_len = i64::MIN;
    m.fields.version = u32::MAX;
    let text = String::from_utf8(write_manifest(&m)).expect("UTF-8");
    assert!(
        text.starts_with(concat!(
            r#"{"version":4294967295,"k":-1,"n":5,"#,
            r#""ciphertext_len":9223372036854775807,"#,
            r#""stripe_len":-9223372036854775808,"#
        )),
        "{text}"
    );
}

#[test]
fn test_read_the_v1_golden_gives_each_field() {
    let m = read(&golden("v1.json")).expect("read");
    let want = golden_v1();
    assert_eq!(m.fields.version, VERSION);
    assert_eq!(m.fields.mac_source, 0);
    assert!(m.fields.mac_key_id.is_empty());
    assert_eq!(m.fields.k, 3);
    assert_eq!(m.fields.n, 5);
    assert_eq!(m.fields.ciphertext_len, 1_048_576);
    assert_eq!(m.fields.stripe_len, 349_526);
    assert_eq!(m.fields.digests, want.fields.digests);
    assert_eq!(m.mac, want.mac);
}

#[test]
fn test_read_then_write_gives_the_same_bytes() {
    for name in ["v1.json", "v2.json", "split-manifest.json"] {
        let body = golden(name);
        let m = read(&body).expect("read");
        assert_eq!(write_manifest(&m), body, "{name}");
    }
}

#[test]
fn test_read_the_v2_golden_gives_the_v2_fields() {
    let m = read(&golden("v2.json")).expect("read");
    assert_eq!(m.fields.version, VERSION_PIN);
    assert_eq!(m.fields.mac_source, MAC_SOURCE_PIN);
    assert_eq!(m.fields.mac_key_id, (0xa0..0xb0).collect::<Vec<u8>>());
}

#[test]
fn test_read_top_level_null_is_an_empty_manifest() {
    // Go json.Unmarshal of null into a struct changes nothing.
    let m = read(b" null ").expect("read");
    assert_eq!(m.fields.version, 0);
    assert_eq!(m.fields.k, 0);
    assert!(m.fields.digests.is_empty());
    assert!(m.mac.is_empty());
    let m = read(b"{}").expect("read");
    assert_eq!(m.fields.version, 0);
}

#[test]
fn test_read_top_level_value_that_is_not_an_object_is_malformed() {
    for body in [&b"[]"[..], b"1", b"\"x\"", b"true"] {
        assert_malformed(body);
    }
}

#[test]
fn test_read_unknown_keys_are_ignored() {
    let m =
        read(br#"{"k":3,"future_field":{"nested":[true,null,1.5]},"x":"\u0000"}"#).expect("read");
    assert_eq!(m.fields.k, 3);
}

#[test]
fn test_read_duplicate_key_keeps_the_last_value() {
    let m = read(br#"{"k":3,"n":5,"k":9}"#).expect("read");
    assert_eq!(m.fields.k, 9);
    assert_eq!(m.fields.n, 5);
}

#[test]
fn test_read_null_is_an_absent_field() {
    let m = read(
        br#"{"version":null,"mac_source":null,"mac_key_id":null,"k":null,"n":null,
        "ciphertext_len":null,"stripe_len":null,"digests":null,"mac":null}"#,
    )
    .expect("read");
    assert_eq!(m.fields.version, 0);
    assert_eq!(m.fields.mac_source, 0);
    assert!(m.fields.mac_key_id.is_empty());
    assert_eq!(m.fields.k, 0);
    assert_eq!(m.fields.n, 0);
    assert_eq!(m.fields.ciphertext_len, 0);
    assert_eq!(m.fields.stripe_len, 0);
    assert!(m.fields.digests.is_empty());
    assert!(m.mac.is_empty());

    let m = read(br#"{"digests":[null,"AA=="]}"#).expect("read");
    assert_eq!(m.fields.digests, vec![Vec::new(), vec![0]]);
}

#[test]
fn test_read_negative_numbers_are_kept_with_no_wrap() {
    let m = read(br#"{"k":-1,"n":-2,"ciphertext_len":-1,"stripe_len":-9223372036854775808}"#)
        .expect("read");
    assert_eq!(m.fields.k, -1);
    assert_eq!(m.fields.n, -2);
    assert_eq!(m.fields.ciphertext_len, -1);
    assert_eq!(m.fields.stripe_len, i64::MIN);
}

#[test]
fn test_read_number_limits_of_each_go_type() {
    let m = read(br#"{"version":4294967295,"mac_source":4294967295,"k":9223372036854775807}"#)
        .expect("read");
    assert_eq!(m.fields.version, u32::MAX);
    assert_eq!(m.fields.mac_source, u32::MAX);
    assert_eq!(m.fields.k, i64::MAX);
}

#[test]
fn test_read_number_that_is_not_an_integer_in_range_is_malformed() {
    for body in [
        &br#"{"k":3.5}"#[..],
        br#"{"k":1.0e6}"#,
        br#"{"k":3.0}"#,
        br#"{"k":1e2}"#,
        br#"{"k":9223372036854775808}"#,
        br#"{"ciphertext_len":-9223372036854775809}"#,
        br#"{"version":-1}"#,
        br#"{"version":4294967296}"#,
        br#"{"mac_source":-1}"#,
        br#"{"mac_source":4294967296}"#,
        br#"{"stripe_len":18446744073709551616}"#,
        br#"{"n":1e400}"#,
    ] {
        assert_malformed(body);
    }
}

#[test]
fn test_read_value_of_the_wrong_type_is_malformed() {
    for body in [
        &br#"{"k":"3"}"#[..],
        br#"{"version":true}"#,
        br#"{"n":[5]}"#,
        br#"{"ciphertext_len":{}}"#,
        br#"{"mac":5}"#,
        br#"{"mac":{}}"#,
        br#"{"mac":["AA=="]}"#,
        br#"{"mac":[256]}"#,
        br#"{"mac":[-1]}"#,
        br#"{"mac":[1.0]}"#,
        br#"{"mac":[-0]}"#,
        br#"{"mac_key_id":[true]}"#,
        br#"{"digests":"AA=="}"#,
        br#"{"digests":{}}"#,
        br#"{"digests":[1]}"#,
        br#"{"digests":[["AA=="]]}"#,
        br#"{"digests":[[[0]]]}"#,
        br#"{"version":-0}"#,
    ] {
        assert_malformed(body);
    }
}

#[test]
fn test_read_bad_base64_gives_the_go_text() {
    let cases: &[(&[u8], &str)] = &[
        (br#"{"mac":"AA!A"}"#, "illegal base64 data at input byte 2"),
        (br#"{"mac":"AAA"}"#, "illegal base64 data at input byte 0"),
        (
            br#"{"mac_key_id":"A==="}"#,
            "illegal base64 data at input byte 1",
        ),
        (
            br#"{"digests":["AAAA","AAAAA"]}"#,
            "illegal base64 data at input byte 4",
        ),
        (br#"{"mac":"AA!A"}"#, "illegal base64 data at input byte 2"),
    ];
    for (body, want) in cases {
        let error = read_err(body);
        assert!(matches!(error, Error::Base64(_)), "{error:?}");
        assert_eq!(error.to_string(), *want);
    }
}

#[test]
fn test_read_base64_with_an_escaped_line_feed_is_accepted() {
    // Go unquotes the string first, and its base64 reader ignores the line
    // feed.
    let m = read(br#"{"mac":"AA\n=="}"#).expect("read");
    assert_eq!(m.mac, vec![0]);
}

#[test]
fn test_read_first_error_in_text_order_wins() {
    // Go reports the first error of the text, and keeps it when a later
    // value of the same key is correct.
    let error = read_err(br#"{"mac_key_id":"!","k":"3","mac":"!!"}"#);
    assert_eq!(error.to_string(), "illegal base64 data at input byte 0");
    let error = read_err(br#"{"k":"3","digests":["!"]}"#);
    assert!(matches!(error, Error::Malformed), "{error:?}");
    let error = read_err(br#"{"mac":"!!","version":"1"}"#);
    assert_eq!(error.to_string(), "illegal base64 data at input byte 0");
    let error = read_err(br#"{"digests":["AA==",7,"!"]}"#);
    assert!(matches!(error, Error::Malformed), "{error:?}");
    let error = read_err(br#"{"digests":["AA==","!",7]}"#);
    assert_eq!(error.to_string(), "illegal base64 data at input byte 0");
}

#[test]
fn test_read_syntax_error_gives_the_go_text() {
    let error = read_err(b"this is not json");
    assert!(matches!(error, Error::Syntax(_)), "{error:?}");
    assert_eq!(
        error.to_string(),
        "invalid character 'h' in literal true (expecting 'r')"
    );
    // The syntax check runs before the decoder: an error late in the text
    // wins over a type error early in the text.
    let error = read_err(br#"{"k":"3","n":5,}"#);
    assert_eq!(
        error.to_string(),
        "invalid character '}' looking for beginning of object key string"
    );
}

#[test]
fn test_read_key_with_a_different_case_sets_the_field() {
    // Go matches the exact name first, and then the name with the Go fold.
    let m = read(
        br#"{"K":3,"N":5,"Version":1,"MAC_SOURCE":2,"Mac_Key_Id":"AA==","CIPHERTEXT_LEN":7,"Stripe_Len":8,"DIGESTS":["AQ=="],"MAC":"Ag=="}"#,
    )
    .expect("read");
    assert_eq!(m.fields.k, 3);
    assert_eq!(m.fields.n, 5);
    assert_eq!(m.fields.version, 1);
    assert_eq!(m.fields.mac_source, 2);
    assert_eq!(m.fields.mac_key_id, vec![0]);
    assert_eq!(m.fields.ciphertext_len, 7);
    assert_eq!(m.fields.stripe_len, 8);
    assert_eq!(m.fields.digests, vec![vec![1]]);
    assert_eq!(m.mac, vec![2]);
}

#[test]
fn test_read_kelvin_sign_and_long_s_fold_to_ascii_as_in_go() {
    // U+212A folds to K and U+017F folds to S in the Go fold.
    let m = read(br#"{"\u212a":4,"\u017ftripe_len":9,"mac_\u017fource":1}"#).expect("read");
    assert_eq!(m.fields.k, 4);
    assert_eq!(m.fields.stripe_len, 9);
    assert_eq!(m.fields.mac_source, 1);
    let m = read("{\"\u{212a}\":4}".as_bytes()).expect("read");
    assert_eq!(m.fields.k, 4);
    // Other letters with a mark do not fold to ASCII.
    let m = read("{\"\u{137}\":4,\"\u{130}\":5,\"k\u{301}\":6}".as_bytes()).expect("read");
    assert_eq!(m.fields.k, 0);
}

#[test]
fn test_read_alias_and_exact_key_apply_in_text_order() {
    let m = read(br#"{"k":3,"K":5}"#).expect("read");
    assert_eq!(m.fields.k, 5);
    let m = read(br#"{"K":5,"k":3}"#).expect("read");
    assert_eq!(m.fields.k, 3);
    let error = read_err(br#"{"k":3,"K":"x"}"#);
    assert!(matches!(error, Error::Malformed), "{error:?}");
}

#[test]
fn test_read_escaped_key_is_unquoted_before_the_match() {
    let m = read(br#"{"\u006b":2,"\u006E":3}"#).expect("read");
    assert_eq!(m.fields.k, 2);
    assert_eq!(m.fields.n, 3);
}

#[test]
fn test_read_bytes_that_are_not_utf8_are_the_replacement_character() {
    // Go unquotes a byte that is not UTF-8 as U+FFFD. In an unknown key the
    // byte has no effect. In a byte field, base64 fails at its offset.
    let m = read(b"{\"k\":3,\"x\":\"\xff\xfe\"}").expect("read");
    assert_eq!(m.fields.k, 3);
    let error = read_err(b"{\"mac\":\"AAAA\xe2\x82AA==\"}");
    assert_eq!(error.to_string(), "illegal base64 data at input byte 4");
    // A key that is not UTF-8 matches no field.
    let m = read(b"{\"\xffk\":3}").expect("read");
    assert_eq!(m.fields.k, 0);
}

#[test]
fn test_read_lone_surrogate_escape_is_the_replacement_character() {
    let m =
        read(br#"{"k":3,"x":"\ud800","y":"\udc00\uDBFF","z":"\ud800\ud83d\ude00"}"#).expect("read");
    assert_eq!(m.fields.k, 3);
    let error = read_err(br#"{"mac":"AA\ud800=="}"#);
    assert_eq!(error.to_string(), "illegal base64 data at input byte 2");
    let error = read_err(br#"{"mac":"AA\\ud800=="}"#);
    assert_eq!(error.to_string(), "illegal base64 data at input byte 2");
}

#[test]
fn test_replace_lone_surrogates_follows_the_go_unquote() {
    let cases: &[(&str, &str)] = &[
        (r#""\ud800""#, r#""\ufffd""#),
        (r#""\udfff""#, r#""\ufffd""#),
        (r#""\ud83d\ude00""#, r#""\ud83d\ude00""#),
        (r#""\ud800\ud83d\ude00""#, r#""\ufffd\ud83d\ude00""#),
        (r#""\ud800\u0041""#, r#""\ufffd\u0041""#),
        (r#""\\ud800""#, r#""\\ud800""#),
        (r#"{"\ud800":"\"\ud800"}"#, r#"{"\ufffd":"\"\ufffd"}"#),
        (r#""\u00e9\uD7FF\uE000""#, r#""\u00e9\uD7FF\uE000""#),
    ];
    for (input, want) in cases {
        assert_eq!(replace_lone_surrogates(input), *want, "input {input}");
    }
}

#[test]
fn test_read_value_of_an_unknown_key_is_not_decoded() {
    // Go skips the value of an unknown key. Only the syntax check sees it.
    for depth in [127, 128, 200, 9_999] {
        let mut body = b"{\"k\":3,\"x\":".to_vec();
        body.extend(std::iter::repeat_n(b'[', depth));
        body.extend(std::iter::repeat_n(b']', depth));
        body.push(b'}');
        assert_eq!(read(&body).expect("read").fields.k, 3, "depth {depth}");
    }
    let m = read(br#"{"x":1e400,"k":3,"y":-0,"z":[1e999,{"a":"\ud800"}]}"#).expect("read");
    assert_eq!(m.fields.k, 3);
}

#[test]
fn test_read_minus_zero_is_zero_in_a_signed_field() {
    // Go strconv.ParseInt reads -0 as 0. ParseUint refuses it.
    let m = read(br#"{"k":-0,"n":-0,"ciphertext_len":-0,"stripe_len":-0}"#).expect("read");
    assert_eq!(
        (
            m.fields.k,
            m.fields.n,
            m.fields.ciphertext_len,
            m.fields.stripe_len
        ),
        (0, 0, 0, 0)
    );
    assert_malformed(br#"{"mac_source":-0}"#);
    assert_malformed(br#"{"k":-0.0}"#);
}

#[test]
fn test_read_value_of_a_known_key_that_serde_json_refuses_is_malformed() {
    // Go gives a type error for each of these values.
    let mut deep = b"{\"digests\":".to_vec();
    deep.extend(std::iter::repeat_n(b'[', 200));
    deep.extend(std::iter::repeat_n(b']', 200));
    deep.push(b'}');
    for body in [&br#"{"k":1e400}"#[..], br#"{"mac":[1e400]}"#, &deep] {
        assert!(scanner::check_valid(body).is_ok());
        assert_malformed(body);
    }
}

#[test]
fn test_read_byte_field_as_an_array_of_numbers() {
    // Go reads a []byte from a JSON array of numbers in 0..=255.
    let m =
        read(br#"{"mac":[0,1,255],"mac_key_id":[],"digests":[[7,8],"AA==",[]]}"#).expect("read");
    assert_eq!(m.mac, vec![0, 1, 255]);
    assert!(m.fields.mac_key_id.is_empty());
    assert_eq!(m.fields.digests, vec![vec![7, 8], vec![0], Vec::new()]);
}

#[test]
fn test_read_null_inside_an_array_of_byte_numbers_is_malformed() {
    // Known difference: Go keeps the old byte of a reused slice at that
    // position. This reader refuses the body.
    assert_malformed(br#"{"mac":[1,null]}"#);
    assert_malformed(br#"{"digests":[[null]]}"#);
}

#[test]
fn test_read_digest_lengths_are_not_checked_by_the_reader() {
    let m = read(br#"{"digests":["AA==",""],"mac":""}"#).expect("read");
    assert_eq!(m.fields.digests, vec![vec![0], Vec::new()]);
    assert!(m.mac.is_empty());
    assert_eq!(DIGEST_LEN, 32);
    assert_eq!(MAC_LEN, 32);
}

#[test]
fn test_read_duplicate_key_with_a_bad_first_value_keeps_the_error() {
    for (body, want) in [
        (
            &br#"{"k":"x","k":3}"#[..],
            "manifest failed shape validation",
        ),
        (
            br#"{"version":1.0,"version":1}"#,
            "manifest failed shape validation",
        ),
        (
            br#"{"digests":"!!","digests":["AA=="]}"#,
            "manifest failed shape validation",
        ),
        (
            br#"{"mac":"!","mac":"AA=="}"#,
            "illegal base64 data at input byte 0",
        ),
    ] {
        assert_eq!(read_err(body).to_string(), want);
    }
}

#[test]
fn test_read_null_keeps_a_number_and_clears_a_byte_field() {
    // Go: null into an integer changes nothing, null into a slice sets nil.
    let m = read(
        br#"{"k":3,"k":null,"mac_source":1,"mac_source":null,"version":2,"Version":null,
        "mac":"AA==","mac":null,"mac_key_id":"AA==","MAC_KEY_ID":null,
        "digests":["AA=="],"digests":null}"#,
    )
    .expect("read");
    assert_eq!(m.fields.k, 3);
    assert_eq!(m.fields.mac_source, 1);
    assert_eq!(m.fields.version, 2);
    assert!(m.mac.is_empty());
    assert!(m.fields.mac_key_id.is_empty());
    assert!(m.fields.digests.is_empty());
}
