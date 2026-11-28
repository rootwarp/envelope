//! The parts of the Go packages `strconv` and `strings` that the text of
//! `ErrBadRecipient` needs: `strconv.Quote`, which is the `%q` verb for a
//! string, and `strings.TrimSpace`.
//!
//! The functions are copies of the functions of `crates/envelope/src/strconv.rs`
//! of the binary crate. `envelope-key` cannot depend on the binary crate
//! (D5, D8). The functions read bytes, because a Go string is bytes and an
//! argument of the operator can hold bytes that are not UTF-8.

use crate::isprint::{IS_NOT_PRINT_16, IS_NOT_PRINT_32, IS_PRINT_16, IS_PRINT_32};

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

#[cfg(test)]
mod tests;
