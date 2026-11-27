use super::*;

/// The value of `maxNestingDepth` in `scanner.go` of Go 1.26.6.
const GO_MAX_DEPTH: usize = 10_000;

/// Gives the text of the error of `check_valid`, or `None` for valid JSON.
fn syntax_text(input: &[u8]) -> Option<String> {
    check_valid(input).err().map(|e| e.to_string())
}

#[test]
fn test_check_valid_manifest_bodies_pass() {
    for input in [
        &b"{}"[..],
        b"null",
        b" \t\r\n{ \"a\" : [ 1 , -0.5e+3 , true , false , null , \"x\\u00e9\\n\" ] } \n",
        b"{\"version\":1,\"k\":3,\"digests\":[\"AA==\"],\"mac\":\"\"}",
        b"[]",
        b"[[]]",
        b"0",
        b"-0",
        b"12.5E-7",
        b"\"\\\"\\\\\\/\\b\\f\\n\\r\\t\"",
        b"\"\xff\xfe\"",
    ] {
        assert_eq!(
            syntax_text(input),
            None,
            "input {:?}",
            String::from_utf8_lossy(input)
        );
    }
}

#[test]
fn test_check_valid_text_that_is_not_json_gives_the_go_text() {
    // The body of fixtures/malformed/manifest-json-garbage.
    assert_eq!(
        syntax_text(b"this is not json").as_deref(),
        Some("invalid character 'h' in literal true (expecting 'r')")
    );
}

#[test]
fn test_check_valid_each_scanner_state_gives_the_go_text() {
    // Each expected text is the output of encoding/json of Go 1.26.6 for the
    // same input.
    let cases: &[(&[u8], &str)] = &[
        (b"", "unexpected end of JSON input"),
        (b" ", "unexpected end of JSON input"),
        (b"\"abc", "unexpected end of JSON input"),
        (b"{", "unexpected end of JSON input"),
        (b"[1,", "unexpected end of JSON input"),
        (b"-", "invalid character ' ' in numeric literal"),
        (b"-x", "invalid character 'x' in numeric literal"),
        (
            b"1.",
            "invalid character ' ' after decimal point in numeric literal",
        ),
        (
            b"1e",
            "invalid character ' ' in exponent of numeric literal",
        ),
        (
            b"1e+",
            "invalid character ' ' in exponent of numeric literal",
        ),
        (
            b"t",
            "invalid character ' ' in literal true (expecting 'r')",
        ),
        (
            b"tx",
            "invalid character 'x' in literal true (expecting 'r')",
        ),
        (
            b"trx",
            "invalid character 'x' in literal true (expecting 'u')",
        ),
        (
            b"trux",
            "invalid character 'x' in literal true (expecting 'e')",
        ),
        (
            b"fx",
            "invalid character 'x' in literal false (expecting 'a')",
        ),
        (
            b"fax",
            "invalid character 'x' in literal false (expecting 'l')",
        ),
        (
            b"falx",
            "invalid character 'x' in literal false (expecting 's')",
        ),
        (
            b"falsx",
            "invalid character 'x' in literal false (expecting 'e')",
        ),
        (
            b"nx",
            "invalid character 'x' in literal null (expecting 'u')",
        ),
        (
            b"nux",
            "invalid character 'x' in literal null (expecting 'l')",
        ),
        (
            b"nul",
            "invalid character ' ' in literal null (expecting 'l')",
        ),
        (b"\"\\", "invalid character ' ' in string escape code"),
        (b"\"\\x\"", "invalid character 'x' in string escape code"),
        (
            b"\"\\u",
            "invalid character ' ' in \\u hexadecimal character escape",
        ),
        (
            b"\"\\u0g",
            "invalid character 'g' in \\u hexadecimal character escape",
        ),
        (
            b"\"\\u00g",
            "invalid character 'g' in \\u hexadecimal character escape",
        ),
        (
            b"\"\\u000g",
            "invalid character 'g' in \\u hexadecimal character escape",
        ),
        (b"\"a\nb\"", "invalid character '\\n' in string literal"),
        (b"x", "invalid character 'x' looking for beginning of value"),
        (
            b"[x]",
            "invalid character 'x' looking for beginning of value",
        ),
        (
            b"[1,]",
            "invalid character ']' looking for beginning of value",
        ),
        (
            b"{x",
            "invalid character 'x' looking for beginning of object key string",
        ),
        (
            b"{\"a\":1,}",
            "invalid character '}' looking for beginning of object key string",
        ),
        (b"{\"a\" 1}", "invalid character '1' after object key"),
        (
            b"{\"a\":1 2}",
            "invalid character '2' after object key:value pair",
        ),
        (b"[1 2]", "invalid character '2' after array element"),
        (b"{\"a\":1}x", "invalid character 'x' after top-level value"),
        (b"{} {}", "invalid character '{' after top-level value"),
        (b"01", "invalid character '1' after top-level value"),
        (
            b"1.x",
            "invalid character 'x' after decimal point in numeric literal",
        ),
        (
            b"1ex",
            "invalid character 'x' in exponent of numeric literal",
        ),
        (
            b"{\"k\":3.}",
            "invalid character '}' after decimal point in numeric literal",
        ),
    ];
    for (input, want) in cases {
        assert_eq!(
            syntax_text(input).as_deref(),
            Some(*want),
            "input {:?}",
            String::from_utf8_lossy(input)
        );
    }
}

#[test]
fn test_check_valid_error_after_top_level_value_is_kept_to_the_end() {
    // Go records the error at the bad byte and keeps it. A valid byte after
    // it does not clear it.
    assert_eq!(
        syntax_text(b"{}x ").as_deref(),
        Some("invalid character 'x' after top-level value")
    );
}

#[test]
fn test_check_valid_quotes_each_byte_kind_as_go_does() {
    // `{` and one byte: each byte that cannot start an object key gives the
    // Go text with the byte in the quote of Go.
    let cases: &[(u8, &str)] = &[
        (0x00, "'\\x00'"),
        (0x07, "'\\a'"),
        (0x08, "'\\b'"),
        (0x0b, "'\\v'"),
        (0x0c, "'\\f'"),
        (0x1f, "'\\x1f'"),
        (b'!', "'!'"),
        (b'\'', "'\\''"),
        (b'\\', "'\\\\'"),
        (b'~', "'~'"),
        (0x7f, "'\\x7f'"),
        (0x80, "'\\u0080'"),
        (0x9f, "'\\u009f'"),
        (0xa0, "'\\u00a0'"),
        (0xa1, "'\u{a1}'"),
        (0xad, "'\\u00ad'"),
        (0xd7, "'\u{d7}'"),
        (0xff, "'\u{ff}'"),
    ];
    for (byte, quoted) in cases {
        let want = format!("invalid character {quoted} looking for beginning of object key string");
        assert_eq!(
            syntax_text(&[b'{', *byte]).as_deref(),
            Some(want.as_str()),
            "byte {byte:#04x}"
        );
    }
}

#[test]
fn test_check_valid_quotes_control_bytes_in_a_string_as_go_does() {
    assert_eq!(
        syntax_text(b"\"\t\"").as_deref(),
        Some("invalid character '\\t' in string literal")
    );
    assert_eq!(
        syntax_text(b"\"\r\"").as_deref(),
        Some("invalid character '\\r' in string literal")
    );
    assert_eq!(
        syntax_text(b"[\"\x00\"]").as_deref(),
        Some("invalid character '\\x00' in string literal")
    );
    assert_eq!(
        syntax_text(b"{\"\"\"").as_deref(),
        Some("invalid character '\"' after object key")
    );
}

#[test]
fn test_check_valid_nesting_at_the_go_limit_passes() {
    let mut input = vec![b'['; GO_MAX_DEPTH];
    input.extend(std::iter::repeat_n(b']', GO_MAX_DEPTH));
    assert_eq!(syntax_text(&input), None);
}

#[test]
fn test_check_valid_nesting_over_the_go_limit_fails() {
    let mut input = vec![b'['; GO_MAX_DEPTH + 1];
    input.extend(std::iter::repeat_n(b']', GO_MAX_DEPTH + 1));
    assert_eq!(
        syntax_text(&input).as_deref(),
        Some("invalid character '[' exceeded max depth")
    );
    let mut input = b"{\"a\":".repeat(GO_MAX_DEPTH);
    input.push(b'{');
    assert_eq!(
        syntax_text(&input).as_deref(),
        Some("invalid character '{' exceeded max depth")
    );
}

/// Gives the key and the value text of each top-level member.
fn member_texts(input: &str) -> Vec<(&str, &str)> {
    check_valid(input.as_bytes())
        .expect("valid JSON")
        .iter()
        .map(|m| (&input[m.key.clone()], &input[m.value.clone()]))
        .collect()
}

#[test]
fn test_check_valid_records_each_top_level_member_in_text_order() {
    assert_eq!(
        member_texts(r#" { "a" :1 , "b\"":[1,{"c":2}] ,"a":{"d":[]}} "#),
        [
            (r#""a" "#, "1 "),
            (r#""b\"""#, r#"[1,{"c":2}] "#),
            (r#""a""#, r#"{"d":[]}"#),
        ]
    );
    assert_eq!(
        member_texts(r#"{"x":"}","y":null}"#),
        [(r#""x""#, r#""}""#), (r#""y""#, "null")]
    );
}

#[test]
fn test_check_valid_records_no_member_outside_a_top_level_object() {
    for input in ["{}", " { } ", "[]", r#"[{"a":1}]"#, "null", "1", r#""a""#] {
        assert!(member_texts(input).is_empty(), "input {input}");
    }
}
