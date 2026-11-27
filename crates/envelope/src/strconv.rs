//! The parts of the Go packages `strconv` and `strings` that the parser copies.
//!
//! The Go binary parses its arguments with `urfave/cli` v3.12.0. That library
//! uses `strings.TrimSpace`, `strconv.ParseInt` with base 0, `strconv.ParseBool`
//! and the `%q` verb, which is `strconv.Quote`. The messages of the parser
//! contain the output of these functions, so the port copies them.

use std::fmt;

use crate::isprint::{IS_NOT_PRINT_16, IS_NOT_PRINT_32, IS_PRINT_16, IS_PRINT_32};

/// The reason that [`parse_int`] refuses a value. The text is the text of Go
/// `strconv.ErrSyntax` and `strconv.ErrRange`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NumErrorKind {
    Syntax,
    Range,
}

/// A failed integer conversion. `Display` gives the text of the Go
/// `*strconv.NumError` that `strconv.ParseInt` returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NumError {
    num: Vec<u8>,
    kind: NumErrorKind,
}

impl fmt::Display for NumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = match self.kind {
            NumErrorKind::Syntax => "invalid syntax",
            NumErrorKind::Range => "value out of range",
        };
        write!(
            f,
            "strconv.ParseInt: parsing {}: {reason}",
            quote(&self.num)
        )
    }
}

const BASE_BINARY: u64 = 2;
const BASE_OCTAL: u64 = 8;
const BASE_DECIMAL: u64 = 10;
const BASE_HEX: u64 = 16;

/// Parses a signed 64-bit integer as Go `strconv.ParseInt(s, 0, 64)` does.
///
/// Base 0 accepts a sign, the prefixes `0b`, `0o`, `0x` and `0` (octal), and an
/// underscore between two digits.
///
/// # Errors
///
/// Returns a [`NumError`] with the input if the input is not an integer, or if
/// the value is out of the range of `i64`.
pub(crate) fn parse_int(s: &[u8]) -> Result<i64, NumError> {
    let error = |kind| NumError {
        num: s.to_vec(),
        kind,
    };
    let (negative, digits) = match s.split_first() {
        None => return Err(error(NumErrorKind::Syntax)),
        Some((b'+', rest)) => (false, rest),
        Some((b'-', rest)) => (true, rest),
        Some(_) => (false, s),
    };
    let magnitude = match parse_uint(digits) {
        Ok(n) => n,
        // Go continues with the largest value, which is out of range below.
        Err(NumErrorKind::Range) => u64::MAX,
        Err(kind) => return Err(error(kind)),
    };
    if negative {
        if magnitude > i64::MIN.unsigned_abs() {
            return Err(error(NumErrorKind::Range));
        }
        Ok(0_i64.wrapping_sub_unsigned(magnitude))
    } else {
        i64::try_from(magnitude).map_err(|_| error(NumErrorKind::Range))
    }
}

/// Parses an unsigned 64-bit integer as Go `strconv.ParseUint(s, 0, 64)` does.
fn parse_uint(s: &[u8]) -> Result<u64, NumErrorKind> {
    let Some(&first) = s.first() else {
        return Err(NumErrorKind::Syntax);
    };
    let (base, digits) = if first == b'0' {
        let prefix = if s.len() >= b"0x0".len() {
            Some(lower(s[1]))
        } else {
            None
        };
        match prefix {
            Some(b'b') => (BASE_BINARY, &s[b"0b".len()..]),
            Some(b'o') => (BASE_OCTAL, &s[b"0o".len()..]),
            Some(b'x') => (BASE_HEX, &s[b"0x".len()..]),
            _ => (BASE_OCTAL, &s[b"0".len()..]),
        }
    } else {
        (BASE_DECIMAL, s)
    };

    // The smallest number such that cutoff * base > u64::MAX.
    let cutoff = u64::MAX / base + 1;
    let mut underscores = false;
    let mut n: u64 = 0;
    for &c in digits {
        let d = match c {
            b'_' => {
                underscores = true;
                continue;
            }
            b'0'..=b'9' => c - b'0',
            _ if lower(c).is_ascii_lowercase() => lower(c) - b'a' + 10,
            _ => return Err(NumErrorKind::Syntax),
        };
        if u64::from(d) >= base {
            return Err(NumErrorKind::Syntax);
        }
        if n >= cutoff {
            return Err(NumErrorKind::Range);
        }
        n = (n * base)
            .checked_add(u64::from(d))
            .ok_or(NumErrorKind::Range)?;
    }
    if underscores && !underscore_ok(s) {
        return Err(NumErrorKind::Syntax);
    }
    Ok(n)
}

/// Reports if each underscore in `s` separates two digits, as Go `underscoreOK` does.
/// A base prefix counts as a digit.
fn underscore_ok(s: &[u8]) -> bool {
    #[derive(PartialEq)]
    enum Saw {
        Start,
        Digit,
        Underscore,
        Other,
    }
    let s = match s.split_first() {
        Some((b'+' | b'-', rest)) => rest,
        _ => s,
    };
    let mut saw = Saw::Start;
    let mut hex = false;
    let mut rest = s;
    if s.len() >= b"0x".len() && s[0] == b'0' && matches!(lower(s[1]), b'b' | b'o' | b'x') {
        saw = Saw::Digit;
        hex = lower(s[1]) == b'x';
        rest = &s[b"0x".len()..];
    }
    for &c in rest {
        if c.is_ascii_digit() || hex && matches!(lower(c), b'a'..=b'f') {
            saw = Saw::Digit;
            continue;
        }
        if c == b'_' {
            if saw != Saw::Digit {
                return false;
            }
            saw = Saw::Underscore;
            continue;
        }
        if saw == Saw::Underscore {
            return false;
        }
        saw = Saw::Other;
    }
    saw != Saw::Underscore
}

/// The lower-case form of an ASCII letter. Go `strconv` uses the same bit trick.
fn lower(c: u8) -> u8 {
    c | (b'x' - b'X')
}

/// Parses a boolean as Go `strconv.ParseBool` does. Returns `None` for each
/// other value.
pub(crate) fn parse_bool(s: &[u8]) -> Option<bool> {
    match s {
        b"1" | b"t" | b"T" | b"true" | b"TRUE" | b"True" => Some(true),
        b"0" | b"f" | b"F" | b"false" | b"FALSE" | b"False" => Some(false),
        _ => None,
    }
}

/// Quotes `s` as Go `strconv.Quote` does, that is the `%q` verb for a string.
///
/// Each byte that is not valid UTF-8 becomes `\xNN`. A character that is not
/// printable becomes an escape. The output is always valid UTF-8.
pub(crate) fn quote(s: &[u8]) -> String {
    let mut out = String::with_capacity(s.len() + b"\"\"".len());
    out.push('"');
    for chunk in s.utf8_chunks() {
        for c in chunk.valid().chars() {
            push_escaped(&mut out, c);
        }
        // Go decodes one invalid byte at a time. Each byte after the first byte
        // of an invalid sequence is a continuation byte, which cannot start a
        // valid rune. Thus, one escape for each byte gives the Go output.
        for b in chunk.invalid() {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    out.push('"');
    out
}

/// Appends `c` as Go `appendEscapedRune` does for a double quote.
fn push_escaped(out: &mut String, c: char) {
    if c == '"' || c == '\\' {
        out.push('\\');
        out.push(c);
        return;
    }
    if is_print(c) {
        out.push(c);
        return;
    }
    let code = u32::from(c);
    match c {
        '\u{07}' => out.push_str("\\a"),
        '\u{08}' => out.push_str("\\b"),
        '\u{0c}' => out.push_str("\\f"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\u{0b}' => out.push_str("\\v"),
        _ if code < u32::from(b' ') || code == 0x7f => out.push_str(&format!("\\x{code:02x}")),
        _ if code < 0x10000 => out.push_str(&format!("\\u{code:04x}")),
        _ => out.push_str(&format!("\\U{code:08x}")),
    }
}

/// Reports if Go `strconv.IsPrint` is true for `c`: a letter, a mark, a number,
/// a punctuation character, a symbol or the ASCII space. The function is a
/// copy of the Go function, on the tables of go1.26.6 in [`crate::isprint`].
/// Thus, the answer does not depend on the Unicode version of Rust.
fn is_print(c: char) -> bool {
    let r = u32::from(c);
    if r <= 0xff {
        // ASCII from the space to DEL-1, and Latin-1 from U+00A1, but the soft hyphen.
        return (0x20..=0x7e).contains(&r) || ((0xa1..=0xff).contains(&r) && r != 0xad);
    }
    if let Ok(rr) = u16::try_from(r) {
        return in_ranges(IS_PRINT_16, rr) && IS_NOT_PRINT_16.binary_search(&rr).is_err();
    }
    if !in_ranges(IS_PRINT_32, r) {
        return false;
    }
    match u16::try_from(r - 0x10000) {
        // From U+20000, each character in a range is printable.
        Err(_) => true,
        Ok(offset) => IS_NOT_PRINT_32.binary_search(&offset).is_err(),
    }
}

/// Reports if `x` is in one of the ranges of `ranges`. Each pair of `ranges`
/// is the first and the last value of a range, in increasing order.
fn in_ranges<T: Ord + Copy>(ranges: &[T], x: T) -> bool {
    // The first index i with ranges[i] >= x is the start or the end of the pair
    // that can hold x. The start of a pair is even and the end is odd.
    let i = ranges.partition_point(|&v| v < x);
    i < ranges.len() && ranges[i & !1] <= x && x <= ranges[i | 1]
}

/// Removes the leading and trailing white space, as Go `strings.TrimSpace` does.
///
/// The white space is the Unicode `White_Space` property, which Go
/// `unicode.IsSpace` and Rust `char::is_whitespace` both use. A byte that is not
/// valid UTF-8 is not white space, and the trim stops at it.
pub(crate) fn trim_space(s: &[u8]) -> &[u8] {
    let start = leading_space(s);
    let rest = &s[start..];
    &rest[..rest.len() - trailing_space(rest)]
}

/// The length in bytes of the white space at the start of `s`.
fn leading_space(s: &[u8]) -> usize {
    let mut len = 0;
    for chunk in s.utf8_chunks() {
        let valid = chunk.valid();
        let kept = valid.trim_start_matches(char::is_whitespace);
        len += valid.len() - kept.len();
        if !kept.is_empty() || !chunk.invalid().is_empty() {
            break;
        }
    }
    len
}

/// The length in bytes of the white space at the end of `s`.
fn trailing_space(s: &[u8]) -> usize {
    let chunks: Vec<_> = s.utf8_chunks().collect();
    let mut len = 0;
    for chunk in chunks.iter().rev() {
        if !chunk.invalid().is_empty() {
            break;
        }
        let valid = chunk.valid();
        let kept = valid.trim_end_matches(char::is_whitespace);
        len += valid.len() - kept.len();
        if !kept.is_empty() {
            break;
        }
    }
    len
}

/// Reports if Go `unicode.IsLetter(rune(b))` is true. The parser of
/// `urfave/cli` reads the second byte of an argument as a rune in this way, so
/// a byte from 0x80 to 0xff is a Latin-1 character.
pub(crate) fn is_letter(b: u8) -> bool {
    char::from(b).is_alphabetic()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX: i64 = i64::MAX;
    const MIN: i64 = i64::MIN;

    /// The base 0 cases of `parseInt64BaseTests` in Go `internal/strconv/atoi_test.go`.
    const BASE_ZERO: &[(&str, Result<i64, NumErrorKind>)] = &[
        ("", Err(NumErrorKind::Syntax)),
        ("0", Ok(0)),
        ("-0", Ok(0)),
        ("1", Ok(1)),
        ("-1", Ok(-1)),
        ("12345", Ok(12345)),
        ("-12345", Ok(-12345)),
        ("012345", Ok(0o12345)),
        ("-012345", Ok(-0o12345)),
        ("0x12345", Ok(0x12345)),
        ("-0X12345", Ok(-0x12345)),
        ("12345x", Err(NumErrorKind::Syntax)),
        ("-12345x", Err(NumErrorKind::Syntax)),
        ("98765432100", Ok(98765432100)),
        ("-98765432100", Ok(-98765432100)),
        ("9223372036854775807", Ok(MAX)),
        ("-9223372036854775807", Ok(-MAX)),
        ("9223372036854775808", Err(NumErrorKind::Range)),
        ("-9223372036854775808", Ok(MIN)),
        ("9223372036854775809", Err(NumErrorKind::Range)),
        ("-9223372036854775809", Err(NumErrorKind::Range)),
        ("-0x_1_2_3_4_5", Ok(-0x12345)),
        ("0x_1_2_3_4_5", Ok(0x12345)),
        ("-_0x12345", Err(NumErrorKind::Syntax)),
        ("_-0x12345", Err(NumErrorKind::Syntax)),
        ("_0x12345", Err(NumErrorKind::Syntax)),
        ("0x__12345", Err(NumErrorKind::Syntax)),
        ("0x1__2345", Err(NumErrorKind::Syntax)),
        ("0x1234__5", Err(NumErrorKind::Syntax)),
        ("0x12345_", Err(NumErrorKind::Syntax)),
        ("-0_1_2_3_4_5", Ok(-0o12345)),
        ("0_1_2_3_4_5", Ok(0o12345)),
        ("-_012345", Err(NumErrorKind::Syntax)),
        ("_-012345", Err(NumErrorKind::Syntax)),
        ("_012345", Err(NumErrorKind::Syntax)),
        ("0__12345", Err(NumErrorKind::Syntax)),
        ("01234__5", Err(NumErrorKind::Syntax)),
        ("012345_", Err(NumErrorKind::Syntax)),
        ("+0xf", Ok(0xf)),
        ("-0xf", Ok(-0xf)),
        ("0x+f", Err(NumErrorKind::Syntax)),
        ("0x-f", Err(NumErrorKind::Syntax)),
    ];

    #[test]
    fn test_parse_int_base_zero_table_of_go() {
        for (input, want) in BASE_ZERO {
            let got = parse_int(input.as_bytes()).map_err(|e| e.kind);
            assert_eq!(got, *want, "parse_int({input:?})");
        }
    }

    #[test]
    fn test_parse_int_prefixes_of_the_cli() {
        // The values that the Go binary takes for -k and -n (probe of the Go binary).
        let cases: &[(&str, Result<i64, NumErrorKind>)] = &[
            ("0b11", Ok(3)),
            ("0B11", Ok(3)),
            ("0o17", Ok(15)),
            ("0O17", Ok(15)),
            ("010", Ok(8)),
            ("1_0", Ok(10)),
            ("+4", Ok(4)),
            ("0x", Err(NumErrorKind::Syntax)),
            ("0b", Err(NumErrorKind::Syntax)),
            ("08", Err(NumErrorKind::Syntax)),
            ("0b2", Err(NumErrorKind::Syntax)),
            ("+", Err(NumErrorKind::Syntax)),
            ("-", Err(NumErrorKind::Syntax)),
            (" 4", Err(NumErrorKind::Syntax)),
            ("1.5", Err(NumErrorKind::Syntax)),
            ("abc", Err(NumErrorKind::Syntax)),
            ("99999999999999999999", Err(NumErrorKind::Range)),
            // The range error comes before the syntax error of a later byte, as in Go.
            ("99999999999999999999x", Err(NumErrorKind::Range)),
            ("0xffffffffffffffff", Err(NumErrorKind::Range)),
            ("18446744073709551616", Err(NumErrorKind::Range)),
        ];
        for (input, want) in cases {
            let got = parse_int(input.as_bytes()).map_err(|e| e.kind);
            assert_eq!(got, *want, "parse_int({input:?})");
        }
    }

    #[test]
    fn test_num_error_display_is_the_go_text() {
        let syntax = parse_int(b"abc").unwrap_err();
        assert_eq!(
            syntax.to_string(),
            r#"strconv.ParseInt: parsing "abc": invalid syntax"#
        );
        let range = parse_int(b"-99999999999999999999").unwrap_err();
        assert_eq!(
            range.to_string(),
            r#"strconv.ParseInt: parsing "-99999999999999999999": value out of range"#
        );
        let empty = parse_int(b"").unwrap_err();
        assert_eq!(
            empty.to_string(),
            r#"strconv.ParseInt: parsing "": invalid syntax"#
        );
    }

    /// `atobtests` of Go `internal/strconv/atob_test.go`.
    #[test]
    fn test_parse_bool_table_of_go() {
        let cases: &[(&str, Option<bool>)] = &[
            ("", None),
            ("asdf", None),
            ("0", Some(false)),
            ("f", Some(false)),
            ("F", Some(false)),
            ("FALSE", Some(false)),
            ("false", Some(false)),
            ("False", Some(false)),
            ("1", Some(true)),
            ("t", Some(true)),
            ("T", Some(true)),
            ("TRUE", Some(true)),
            ("true", Some(true)),
            ("True", Some(true)),
            ("tRUE", None),
            ("yes", None),
        ];
        for (input, want) in cases {
            assert_eq!(parse_bool(input.as_bytes()), *want, "parse_bool({input:?})");
        }
    }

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
    fn test_quote_values_of_the_go_binary() {
        // The Go binary printed these values in its usage errors.
        let cases: &[(&[u8], &str)] = &[
            (b"", r#""""#),
            (b"\xff", r#""\xff""#),
            (b"\xa0", r#""\xa0""#),
            ("\u{e9}\x01\"\\".as_bytes(), r#""é\x01\"\\""#),
            // A truncated sequence gives one escape for each byte.
            (b"\xe2\x82A", r#""\xe2\x82A""#),
            // A surrogate is not valid UTF-8.
            (b"\xed\xa0\x80", r#""\xed\xa0\x80""#),
            // A combining mark is printable, also at the start.
            ("\u{301}a".as_bytes(), "\"\u{301}a\""),
            ("\u{200b}".as_bytes(), "\"\\u200b\""),
            ("\u{e000}".as_bytes(), "\"\\ue000\""),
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
            (b"  -out  ", b"-out"),
            (b"\x0b-out", b"-out"),
            ("\u{a0}-out\u{3000}".as_bytes(), b"-out"),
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

    #[test]
    fn test_is_letter_reads_the_byte_as_a_latin1_rune() {
        for b in [
            b'a', b'Z', 0xaa, 0xb5, 0xba, 0xc0, 0xc3, 0xd6, 0xd8, 0xf6, 0xf8, 0xff,
        ] {
            assert!(is_letter(b), "byte {b:#x} is a letter");
        }
        for b in [b'0', b'-', b'=', b'_', 0x80, 0xa0, 0xb0, 0xd7, 0xf7] {
            assert!(!is_letter(b), "byte {b:#x} is not a letter");
        }
    }
}
