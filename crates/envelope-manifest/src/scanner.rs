//! A port of the syntax check of the Go package `encoding/json`.
//!
//! The Go function `json.Unmarshal` scans the full input with `checkValid`
//! before it decodes a value. The first byte that the scanner refuses gives a
//! `json.SyntaxError`, and the Go function `Open` returns that error
//! unchanged. Thus a body that is not JSON gives the Go text, for example
//! `invalid character 'h' in literal true (expecting 'r')`.
//!
//! The port is the state machine of `scanner.go` of Go 1.26.6. Each state is
//! one variant of [`Step`], and each Go state function is one arm of
//! [`Scanner::step`]. The port tells if the input is valid, and it records
//! where each member of a top-level object starts and ends. The decoder
//! then reads the members in the order of the text, as Go does.

use std::ops::Range;

use crate::error::SyntaxError;

/// The largest nesting depth that the Go scanner accepts.
pub(crate) const MAX_NESTING_DEPTH: usize = 10_000;

/// One member of the top-level object: the byte ranges of its key and of
/// its value in the text.
///
/// The key range is the string literal with its quotes. Each range can have
/// space at its end, and each range is a complete JSON value.
pub(crate) struct Member {
    pub(crate) key: Range<usize>,
    pub(crate) value: Range<usize>,
}

/// Scans `data` as the Go function `checkValid` does, and gives the members
/// of the top-level object in the order of the text. If the top-level value
/// is not an object, the list is empty.
///
/// # Errors
///
/// Gives the Go [`SyntaxError`] of the first byte that cannot continue the
/// JSON text, or of the end of a text that stops too early.
pub(crate) fn check_valid(data: &[u8]) -> Result<Vec<Member>, SyntaxError> {
    let mut scanner = Scanner::new();
    for (pos, &c) in data.iter().enumerate() {
        scanner.pos = pos;
        scanner.step(c)?;
    }
    scanner.pos = data.len();
    scanner.eof()?;
    Ok(scanner.members)
}

/// The state of the scanner: the Go state function that takes the next byte.
enum Step {
    BeginValueOrEmpty,
    BeginValue,
    BeginStringOrEmpty,
    BeginString,
    EndValue,
    EndTop,
    InString,
    InStringEsc,
    InStringEscU,
    InStringEscU1,
    InStringEscU12,
    InStringEscU123,
    Neg,
    One,
    Zero,
    Dot,
    Dot0,
    E,
    ESign,
    E0,
    T,
    Tr,
    Tru,
    F,
    Fa,
    Fal,
    Fals,
    N,
    Nu,
    Nul,
}

/// The kind of the composite value that the scanner is inside.
enum Parse {
    /// Before the colon of an object member.
    ObjectKey,
    /// After the colon of an object member.
    ObjectValue,
    /// Inside an array.
    ArrayValue,
}

/// The Go `scanner` without the result codes that `checkValid` ignores, and
/// with the record of the top-level members.
struct Scanner {
    step: Step,
    end_top: bool,
    parse_state: Vec<Parse>,
    /// The offset of the byte that the scanner takes now.
    pos: usize,
    /// The start of the key of the top-level member that is open.
    key_start: Option<usize>,
    /// The key range and the value start of the top-level member that is
    /// open, after its colon.
    open_member: Option<(Range<usize>, usize)>,
    members: Vec<Member>,
}

impl Scanner {
    fn new() -> Scanner {
        Scanner {
            step: Step::BeginValue,
            end_top: false,
            parse_state: Vec::new(),
            pos: 0,
            key_start: None,
            open_member: None,
            members: Vec::new(),
        }
    }

    /// Tells if the scanner is directly inside the top-level object.
    fn at_top_object(&self) -> bool {
        self.parse_state.len() == 1
    }

    /// The Go `eof`: the scanner takes one space, and the text must then be
    /// complete. The space can give its own error, for example in a number.
    fn eof(&mut self) -> Result<(), SyntaxError> {
        if self.end_top {
            return Ok(());
        }
        self.step(b' ')?;
        if self.end_top {
            return Ok(());
        }
        Err(SyntaxError::unexpected_end())
    }

    fn step(&mut self, c: u8) -> Result<(), SyntaxError> {
        match self.step {
            Step::BeginValueOrEmpty => {
                if is_space(c) {
                    return Ok(());
                }
                if c == b']' {
                    return self.end_value(c);
                }
                self.begin_value(c)
            }
            Step::BeginValue => self.begin_value(c),
            Step::BeginStringOrEmpty => {
                if is_space(c) {
                    return Ok(());
                }
                if c == b'}' {
                    if let Some(last) = self.parse_state.last_mut() {
                        *last = Parse::ObjectValue;
                    }
                    return self.end_value(c);
                }
                self.begin_string(c)
            }
            Step::BeginString => self.begin_string(c),
            Step::EndValue => self.end_value(c),
            Step::EndTop => end_top(c),
            Step::InString => match c {
                b'"' => self.next(Step::EndValue),
                b'\\' => self.next(Step::InStringEsc),
                0x00..=0x1f => Err(invalid(c, "in string literal")),
                _ => Ok(()),
            },
            Step::InStringEsc => match c {
                b'b' | b'f' | b'n' | b'r' | b't' | b'\\' | b'/' | b'"' => self.next(Step::InString),
                b'u' => self.next(Step::InStringEscU),
                _ => Err(invalid(c, "in string escape code")),
            },
            Step::InStringEscU => self.hex_digit(c, Step::InStringEscU1),
            Step::InStringEscU1 => self.hex_digit(c, Step::InStringEscU12),
            Step::InStringEscU12 => self.hex_digit(c, Step::InStringEscU123),
            Step::InStringEscU123 => self.hex_digit(c, Step::InString),
            Step::Neg => match c {
                b'0' => self.next(Step::Zero),
                b'1'..=b'9' => self.next(Step::One),
                _ => Err(invalid(c, "in numeric literal")),
            },
            Step::One => {
                if c.is_ascii_digit() {
                    return Ok(());
                }
                self.zero(c)
            }
            Step::Zero => self.zero(c),
            Step::Dot => {
                if c.is_ascii_digit() {
                    return self.next(Step::Dot0);
                }
                Err(invalid(c, "after decimal point in numeric literal"))
            }
            Step::Dot0 => match c {
                b'0'..=b'9' => Ok(()),
                b'e' | b'E' => self.next(Step::E),
                _ => self.end_value(c),
            },
            Step::E => {
                if c == b'+' || c == b'-' {
                    return self.next(Step::ESign);
                }
                self.e_sign(c)
            }
            Step::ESign => self.e_sign(c),
            Step::E0 => {
                if c.is_ascii_digit() {
                    return Ok(());
                }
                self.end_value(c)
            }
            Step::T => self.literal(c, b'r', Step::Tr, "in literal true (expecting 'r')"),
            Step::Tr => self.literal(c, b'u', Step::Tru, "in literal true (expecting 'u')"),
            Step::Tru => self.literal(c, b'e', Step::EndValue, "in literal true (expecting 'e')"),
            Step::F => self.literal(c, b'a', Step::Fa, "in literal false (expecting 'a')"),
            Step::Fa => self.literal(c, b'l', Step::Fal, "in literal false (expecting 'l')"),
            Step::Fal => self.literal(c, b's', Step::Fals, "in literal false (expecting 's')"),
            Step::Fals => self.literal(c, b'e', Step::EndValue, "in literal false (expecting 'e')"),
            Step::N => self.literal(c, b'u', Step::Nu, "in literal null (expecting 'u')"),
            Step::Nu => self.literal(c, b'l', Step::Nul, "in literal null (expecting 'l')"),
            Step::Nul => self.literal(c, b'l', Step::EndValue, "in literal null (expecting 'l')"),
        }
    }

    fn next(&mut self, step: Step) -> Result<(), SyntaxError> {
        self.step = step;
        Ok(())
    }

    /// The Go `stateBeginValue`.
    fn begin_value(&mut self, c: u8) -> Result<(), SyntaxError> {
        if is_space(c) {
            return Ok(());
        }
        match c {
            b'{' => {
                self.step = Step::BeginStringOrEmpty;
                self.push_parse_state(c, Parse::ObjectKey)
            }
            b'[' => {
                self.step = Step::BeginValueOrEmpty;
                self.push_parse_state(c, Parse::ArrayValue)
            }
            b'"' => self.next(Step::InString),
            b'-' => self.next(Step::Neg),
            b'0' => self.next(Step::Zero),
            b't' => self.next(Step::T),
            b'f' => self.next(Step::F),
            b'n' => self.next(Step::N),
            b'1'..=b'9' => self.next(Step::One),
            _ => Err(invalid(c, "looking for beginning of value")),
        }
    }

    /// The Go `stateBeginString`.
    fn begin_string(&mut self, c: u8) -> Result<(), SyntaxError> {
        if is_space(c) {
            return Ok(());
        }
        if c == b'"' {
            if self.at_top_object() {
                self.key_start = Some(self.pos);
            }
            return self.next(Step::InString);
        }
        Err(invalid(c, "looking for beginning of object key string"))
    }

    /// The Go `stateEndValue`: the end of a value inside or at the top.
    fn end_value(&mut self, c: u8) -> Result<(), SyntaxError> {
        let Some(parse) = self.parse_state.last() else {
            self.step = Step::EndTop;
            self.end_top = true;
            return end_top(c);
        };
        if is_space(c) {
            self.step = Step::EndValue;
            return Ok(());
        }
        match parse {
            Parse::ObjectKey => {
                if c == b':' {
                    if self.at_top_object()
                        && let Some(start) = self.key_start.take()
                    {
                        self.open_member = Some((start..self.pos, self.pos + 1));
                    }
                    self.set_parse_state(Parse::ObjectValue);
                    return self.next(Step::BeginValue);
                }
                Err(invalid(c, "after object key"))
            }
            Parse::ObjectValue => {
                if (c == b',' || c == b'}') && self.at_top_object() {
                    self.close_member();
                }
                if c == b',' {
                    self.set_parse_state(Parse::ObjectKey);
                    return self.next(Step::BeginString);
                }
                if c == b'}' {
                    self.pop_parse_state();
                    return Ok(());
                }
                Err(invalid(c, "after object key:value pair"))
            }
            Parse::ArrayValue => {
                if c == b',' {
                    return self.next(Step::BeginValue);
                }
                if c == b']' {
                    self.pop_parse_state();
                    return Ok(());
                }
                Err(invalid(c, "after array element"))
            }
        }
    }

    /// The Go `state0`: after the integer part of a number.
    fn zero(&mut self, c: u8) -> Result<(), SyntaxError> {
        match c {
            b'.' => self.next(Step::Dot),
            b'e' | b'E' => self.next(Step::E),
            _ => self.end_value(c),
        }
    }

    /// The Go `stateESign`: the first digit of an exponent.
    fn e_sign(&mut self, c: u8) -> Result<(), SyntaxError> {
        if c.is_ascii_digit() {
            return self.next(Step::E0);
        }
        Err(invalid(c, "in exponent of numeric literal"))
    }

    /// One hexadecimal digit of a `\u` escape.
    fn hex_digit(&mut self, c: u8, then: Step) -> Result<(), SyntaxError> {
        if c.is_ascii_hexdigit() {
            return self.next(then);
        }
        Err(invalid(c, "in \\u hexadecimal character escape"))
    }

    /// One byte of the literal `true`, `false` or `null`.
    fn literal(
        &mut self,
        c: u8,
        want: u8,
        then: Step,
        context: &'static str,
    ) -> Result<(), SyntaxError> {
        if c == want {
            return self.next(then);
        }
        Err(invalid(c, context))
    }

    /// The Go `pushParseState`. Go appends first and then compares, so the
    /// error comes at depth `MAX_NESTING_DEPTH + 1`.
    fn push_parse_state(&mut self, c: u8, parse: Parse) -> Result<(), SyntaxError> {
        self.parse_state.push(parse);
        if self.parse_state.len() <= MAX_NESTING_DEPTH {
            return Ok(());
        }
        Err(invalid(c, "exceeded max depth"))
    }

    /// Records the open top-level member. Its value ends at the comma or
    /// the brace at `pos`. An empty object has no open member.
    fn close_member(&mut self) {
        if let Some((key, value_start)) = self.open_member.take() {
            self.members.push(Member {
                key,
                value: value_start..self.pos,
            });
        }
    }

    fn set_parse_state(&mut self, parse: Parse) {
        if let Some(last) = self.parse_state.last_mut() {
            *last = parse;
        }
    }

    /// The Go `popParseState`.
    fn pop_parse_state(&mut self) {
        self.parse_state.pop();
        if self.parse_state.is_empty() {
            self.step = Step::EndTop;
            self.end_top = true;
        } else {
            self.step = Step::EndValue;
        }
    }
}

/// The Go `stateEndTop`: only space can follow the top-level value.
fn end_top(c: u8) -> Result<(), SyntaxError> {
    if is_space(c) {
        return Ok(());
    }
    Err(invalid(c, "after top-level value"))
}

/// The Go `isSpace`: the four space bytes of JSON.
fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r' | b'\n')
}

fn invalid(c: u8, context: &'static str) -> SyntaxError {
    SyntaxError::invalid_character(c, context)
}

#[cfg(test)]
mod tests;
