//! The JSON body of a manifest: a writer by hand, and a reader with
//! `serde_json::Value` (AD-10).
//!
//! The writer gives the bytes of Go `json.Marshal` of the Go `Manifest`
//! struct. The reader follows Go `json.Unmarshal` into that struct, with the
//! differences that `known-differences.md` lists.

use std::borrow::Cow;

use serde_json::Value;

use crate::b64;
use crate::error::Error;
use crate::manifest::{Fields, Manifest};
use crate::scanner;

/// Writes the JSON body of `fields` and `mac`, in the field order of the Go
/// struct.
///
/// `mac_source` and `mac_key_id` have the Go tag `omitempty`, so the body
/// leaves them out when they are zero or empty. The caller ran the shape
/// check, so each byte field has bytes and the digest list is not empty. Go
/// writes a nil list as `null`, and that case cannot occur here.
pub(crate) fn write(fields: &Fields, mac: &[u8]) -> Vec<u8> {
    let mut out = String::with_capacity(256 + 48 * fields.digests.len());
    out.push_str("{\"version\":");
    out.push_str(&fields.version.to_string());
    if fields.mac_source != 0 {
        out.push_str(",\"mac_source\":");
        out.push_str(&fields.mac_source.to_string());
    }
    if !fields.mac_key_id.is_empty() {
        out.push_str(",\"mac_key_id\":");
        push_bytes(&mut out, &fields.mac_key_id);
    }
    out.push_str(",\"k\":");
    out.push_str(&fields.k.to_string());
    out.push_str(",\"n\":");
    out.push_str(&fields.n.to_string());
    out.push_str(",\"ciphertext_len\":");
    out.push_str(&fields.ciphertext_len.to_string());
    out.push_str(",\"stripe_len\":");
    out.push_str(&fields.stripe_len.to_string());
    out.push_str(",\"digests\":[");
    for (i, digest) in fields.digests.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_bytes(&mut out, digest);
    }
    out.push_str("],\"mac\":");
    push_bytes(&mut out, mac);
    out.push('}');
    out.into_bytes()
}

/// Writes a byte field as a JSON string of standard base64. The base64
/// alphabet has no byte that JSON escapes.
fn push_bytes(out: &mut String, bytes: &[u8]) {
    out.push('"');
    out.push_str(&b64::encode(bytes));
    out.push('"');
}

/// Reads a JSON body into a manifest, as Go `json.Unmarshal` reads it into
/// the Go struct. The reader does no shape check.
///
/// The Go rules:
///
/// - The members are read in the order of the text. A key matches a field
///   by its exact name first, and then by the name with the Go fold.
/// - The value of an unknown key is not decoded.
/// - The first error of the text wins. A later correct value of the same
///   key does not remove it.
/// - A later value of a key replaces the earlier one. `null` keeps the value
///   of a number field, and clears a byte field and the digest list.
///
/// # Errors
///
/// - [`Error::Syntax`] with the text of the Go syntax error, if the body is
///   not JSON.
/// - [`Error::Malformed`] if the top-level value is not an object or
///   `null`, or if a value of a field has the wrong type or range.
/// - [`Error::Base64`] if a byte field is not base64.
pub(crate) fn read(body: &[u8]) -> Result<Manifest, Error> {
    // Go scans the full text before it decodes, so a syntax error anywhere
    // wins over each other error.
    let members = scanner::check_valid(body).map_err(Error::Syntax)?;
    let mut manifest = empty_manifest();
    match body.iter().find(|c| !c.is_ascii_whitespace()) {
        Some(b'{') => {}
        // Go json.Unmarshal of null into a struct changes nothing.
        Some(b'n') => return Ok(manifest),
        _ => return Err(Error::Malformed),
    }
    for member in &members {
        let key: String = serde_json::from_str(&go_text(&body[member.key.clone()]))
            .map_err(|_| Error::Malformed)?;
        let Some(field) = Field::matching(&key) else {
            continue;
        };
        let raw = &body[member.value.clone()];
        // serde_json refuses a number out of the f64 range and a nesting
        // depth over 128. In a field, Go refuses each such value as a type
        // error.
        let value: Value = serde_json::from_str(&go_text(raw)).map_err(|_| Error::Malformed)?;
        field.store(&mut manifest, raw, &value)?;
    }
    Ok(manifest)
}

/// The manifest of an empty object: each field is zero or empty.
fn empty_manifest() -> Manifest {
    Manifest {
        fields: Fields {
            version: 0,
            mac_source: 0,
            mac_key_id: Vec::new(),
            k: 0,
            n: 0,
            ciphertext_len: 0,
            stripe_len: 0,
            digests: Vec::new(),
        },
        mac: Vec::new(),
    }
}

/// Gives the text of one JSON value as Go unquotes it: a byte that is not
/// UTF-8 and a lone surrogate escape become U+FFFD. serde_json refuses both,
/// so the text gets the change first. A byte from 0x80 is always inside a
/// string, because the scanner accepted the text.
fn go_text(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    replace_lone_surrogates(&text).into_owned()
}

/// A field of the Go struct `Manifest`.
enum Field {
    Version,
    MacSource,
    MacKeyId,
    K,
    N,
    CiphertextLen,
    StripeLen,
    Digests,
    Mac,
}

/// The JSON name of each field, in the order of the Go struct and of
/// [`Field::at`].
const NAMES: [&str; 9] = [
    "version",
    "mac_source",
    "mac_key_id",
    "k",
    "n",
    "ciphertext_len",
    "stripe_len",
    "digests",
    "mac",
];

impl Field {
    /// Gives the field of a key: the field with the exact name, else the
    /// field whose name is equal to the key after the Go fold.
    fn matching(key: &str) -> Option<Field> {
        if let Some(index) = NAMES.iter().position(|name| *name == key) {
            return Some(Field::at(index));
        }
        let folded = go_fold(key)?;
        NAMES
            .iter()
            .position(|name| go_fold(name).as_deref() == Some(folded.as_str()))
            .map(Field::at)
    }

    /// The field at `index` of [`NAMES`].
    fn at(index: usize) -> Field {
        match index {
            0 => Field::Version,
            1 => Field::MacSource,
            2 => Field::MacKeyId,
            3 => Field::K,
            4 => Field::N,
            5 => Field::CiphertextLen,
            6 => Field::StripeLen,
            7 => Field::Digests,
            _ => Field::Mac,
        }
    }

    /// Decodes one value into the field, as Go decodes it into the struct
    /// field. `raw` is the text of the value.
    fn store(&self, manifest: &mut Manifest, raw: &[u8], value: &Value) -> Result<(), Error> {
        let fields = &mut manifest.fields;
        match self {
            Field::Version => store_uint32(&mut fields.version, value),
            Field::MacSource => store_uint32(&mut fields.mac_source, value),
            Field::MacKeyId => store_bytes(&mut fields.mac_key_id, value),
            Field::K => store_int64(&mut fields.k, raw, value),
            Field::N => store_int64(&mut fields.n, raw, value),
            Field::CiphertextLen => store_int64(&mut fields.ciphertext_len, raw, value),
            Field::StripeLen => store_int64(&mut fields.stripe_len, raw, value),
            Field::Digests => store_digests(&mut fields.digests, value),
            Field::Mac => store_bytes(&mut manifest.mac, value),
        }
    }
}

/// The Go function `foldName` for a key that can match an ASCII name: an
/// ASCII letter becomes upper case, and U+017F and U+212A become `S` and
/// `K`. Go folds each other character outside ASCII to a character outside
/// ASCII, so such a key matches no field and the function gives `None`.
fn go_fold(key: &str) -> Option<String> {
    key.chars()
        .map(|c| match c {
            '\u{17f}' => Some('S'),
            '\u{212a}' => Some('K'),
            c if c.is_ascii() => Some(c.to_ascii_uppercase()),
            _ => None,
        })
        .collect()
}
/// The escape of U+FFFD, the Unicode replacement character.
const REPLACEMENT_ESCAPE: &str = "\\ufffd";

/// Replaces each `\\u` escape of a lone UTF-16 surrogate with the escape of
/// U+FFFD, as the Go function `unquote` of `encoding/json` does.
///
/// A high surrogate followed by the escape of a low surrogate is a pair, and
/// stays. Each other surrogate escape is lone. After a lone high surrogate,
/// the next escape is read again, so it can start a pair. The scanner
/// accepted `text`, so each escape is complete.
fn replace_lone_surrogates(text: &str) -> Cow<'_, str> {
    let bytes = text.as_bytes();
    let mut out = String::new();
    // The start of the text that is not yet in `out`.
    let mut copied = 0;
    let mut in_string = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => in_string = !in_string,
            b'\\' if in_string => {
                if bytes[i + 1] != b'u' {
                    i += 2;
                    continue;
                }
                let unit = hex4(bytes, i + 2);
                if !(0xd800..0xe000).contains(&unit) {
                    i += 6;
                    continue;
                }
                let pair = (0xd800..0xdc00).contains(&unit)
                    && bytes.get(i + 6..i + 8) == Some(b"\\u")
                    && (0xdc00..0xe000).contains(&hex4(bytes, i + 8));
                if pair {
                    i += 12;
                    continue;
                }
                out.push_str(&text[copied..i]);
                out.push_str(REPLACEMENT_ESCAPE);
                i += 6;
                copied = i;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    if copied == 0 {
        return Cow::Borrowed(text);
    }
    out.push_str(&text[copied..]);
    Cow::Owned(out)
}

/// The value of the four hexadecimal digits at `at`, or a value outside the
/// surrogate range if they are not there.
fn hex4(bytes: &[u8], at: usize) -> u32 {
    bytes
        .get(at..at + 4)
        .and_then(|digits| std::str::from_utf8(digits).ok())
        .and_then(|digits| u32::from_str_radix(digits, 16).ok())
        .unwrap_or(0)
}

/// Decodes a Go `uint32` field. `null` keeps the old value.
fn store_uint32(field: &mut u32, value: &Value) -> Result<(), Error> {
    match value {
        Value::Null => Ok(()),
        Value::Number(number) => {
            *field = number
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or(Error::Malformed)?;
            Ok(())
        }
        _ => Err(Error::Malformed),
    }
}

/// Decodes a Go `int` or `int64` field. `null` keeps the old value.
///
/// serde_json reads `-0` as a float, and Go `strconv.ParseInt` reads it as
/// 0. A number with a fraction or an exponent is a float for both, and Go
/// refuses it for an integer field.
fn store_int64(field: &mut i64, raw: &[u8], value: &Value) -> Result<(), Error> {
    match value {
        Value::Null => Ok(()),
        Value::Number(_) if raw.trim_ascii() == b"-0" => {
            *field = 0;
            Ok(())
        }
        Value::Number(number) => {
            *field = number.as_i64().ok_or(Error::Malformed)?;
            Ok(())
        }
        _ => Err(Error::Malformed),
    }
}

/// Decodes a Go `[]byte` field. `null` clears it.
fn store_bytes(field: &mut Vec<u8>, value: &Value) -> Result<(), Error> {
    *field = match value {
        Value::Null => Vec::new(),
        _ => byte_value(value)?,
    };
    Ok(())
}

/// Decodes the Go `[][]byte` field of the digests. `null` clears it, and a
/// `null` element is an empty digest.
fn store_digests(field: &mut Vec<Vec<u8>>, value: &Value) -> Result<(), Error> {
    *field = match value {
        Value::Null => Vec::new(),
        Value::Array(elements) => elements
            .iter()
            .map(|element| match element {
                Value::Null => Ok(Vec::new()),
                _ => byte_value(element),
            })
            .collect::<Result<_, _>>()?,
        _ => return Err(Error::Malformed),
    };
    Ok(())
}

/// The bytes of a value that is not `null`: a base64 string, or an array of
/// numbers in 0..=255 as Go reads it into a `[]byte`.
///
/// Go decodes an array into the old slice, and a `null` element keeps the
/// old byte at that position. This reader refuses a `null` element
/// (known-differences.md).
fn byte_value(value: &Value) -> Result<Vec<u8>, Error> {
    match value {
        Value::String(text) => b64::decode(text.as_bytes()).map_err(Error::Base64),
        Value::Array(elements) => elements
            .iter()
            .map(|element| {
                element
                    .as_u64()
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or(Error::Malformed)
            })
            .collect(),
        _ => Err(Error::Malformed),
    }
}

#[cfg(test)]
mod tests;
