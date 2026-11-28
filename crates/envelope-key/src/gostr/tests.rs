//! The cases of `strconv/quote_test.go` and of the binary crate for the copy
//! of `strconv.Quote` and `strings.TrimSpace`.

use super::*;

/// `quotetests` of Go `strconv/quote_test.go`, column `out`.
#[test]
fn test_quote_table_of_go() {
    let cases: &[(&[u8], &str)] = &[
        (b"\x07\x08\x0c\r\n\t\x0b", r#""\a\b\f\r\n\t\v""#),
        (b"\\", r#""\\""#),
        (b"abc\xffdef", r#""abc\xffdef""#),
        ("\u{263a}".as_bytes(), "\"\u{263a}\""),
        ("\u{10ffff}".as_bytes(), r#""\U0010ffff""#),
        (b"\x04", r#""\x04""#),
        (
            "!\u{00a0}!\u{2000}!\u{3000}!".as_bytes(),
            "\"!\\u00a0!\\u2000!\\u3000!\"",
        ),
        (b"\x7f", r#""\x7f""#),
    ];
    for (input, want) in cases {
        assert_eq!(quote(input), *want, "quote({input:?})");
    }
}

#[test]
fn test_quote_of_bytes_that_are_not_utf8() {
    let cases: &[(&[u8], &str)] = &[
        (b"", r#""""#),
        (b"\xff", r#""\xff""#),
        (b"\xa0", r#""\xa0""#),
        ("\u{e9}\x01\"\\".as_bytes(), r#""é\x01\"\\""#),
        // A truncated sequence gives one escape for each byte.
        (b"\xe2\x82A", r#""\xe2\x82A""#),
        // A surrogate is not valid UTF-8.
        (b"\xed\xa0\x80", r#""\xed\xa0\x80""#),
        ("'".as_bytes(), r#""'""#),
    ];
    for (input, want) in cases {
        assert_eq!(quote(input), *want, "quote({input:?})");
    }
}

/// The output of Go `strconv.Quote` of go1.26.6 for one character. The
/// tables of Go and of Rust differ for some of these characters.
#[test]
fn test_quote_uses_the_printable_tables_of_go() {
    let cases: &[(&str, &str)] = &[
        ("\u{34f}", "\"\u{34f}\""),
        ("\u{fe0f}", "\"\u{fe0f}\""),
        ("\u{1fae9}", "\"\\U0001fae9\""),
        ("\u{200b}", "\"\\u200b\""),
        ("\u{ad}", "\"\\u00ad\""),
        ("\u{e000}", "\"\\ue000\""),
        ("\u{feff}", "\"\\ufeff\""),
        ("\u{e0001}", "\"\\U000e0001\""),
        ("\u{301}", "\"\u{301}\""),
        ("\u{1f600}", "\"\u{1f600}\""),
        ("\u{61c}", "\"\\u061c\""),
        ("\u{2028}", "\"\\u2028\""),
        ("\u{10fffd}", "\"\\U0010fffd\""),
        ("\u{30000}", "\"\u{30000}\""),
        ("\u{1d173}", "\"\\U0001d173\""),
        // In a printable range of IS_PRINT_32, and in IS_NOT_PRINT_32.
        ("\u{1000c}", "\"\\U0001000c\""),
    ];
    for (input, want) in cases {
        assert_eq!(quote(input.as_bytes()), *want, "quote({input:?})");
    }
}

#[test]
fn test_trim_space_removes_unicode_space_at_both_ends() {
    let cases: &[(&[u8], &[u8])] = &[
        (b"", b""),
        (b" \t\n\x0b\x0c\r", b""),
        (b"  age1  ", b"age1"),
        (b"\x0bage1", b"age1"),
        ("\u{a0}age1\u{3000}".as_bytes(), b"age1"),
        ("\u{85}x\u{2028}".as_bytes(), b"x"),
        (b"a b", b"a b"),
        // An invalid byte is not a space, and the trim stops there.
        (b" \xff x \xff ", b"\xff x \xff"),
        (b"\xe2\x82 ", b"\xe2\x82"),
        // U+200B is not white space in Go or in Rust.
        ("\u{200b}x".as_bytes(), "\u{200b}x".as_bytes()),
    ];
    for (input, want) in cases {
        assert_eq!(trim_space(input), *want, "trim_space({input:?})");
    }
}

/// The binary crate has the same tables. The two copies must not drift, so
/// the test compares the tables of the two files.
#[test]
fn test_printable_tables_equal_the_tables_of_the_binary_crate() {
    let tables = |source: &'static str| {
        let at = source
            .find("/// The ranges of printable characters below U+10000.")
            .expect("the first table");
        &source[at..]
    };
    let binary = include_str!("../../../envelope/src/isprint.rs");
    let own = include_str!("../isprint.rs");
    assert_eq!(tables(own), tables(binary));
}
