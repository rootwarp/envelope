//! Standard base64 with padding, as the Go package `encoding/json` writes
//! and reads a byte field.
//!
//! The writer is the `base64` crate. The reader is a port of
//! `base64.StdEncoding.Decode` of Go 1.26.6, because the Go reader has three
//! rules that the crate does not have:
//!
//! - It ignores each carriage return and each line feed, also in the padding.
//! - It accepts padding bits that are not zero.
//! - Its error gives the offset of the bad byte with the Go rules.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

/// The pad byte of standard base64.
const PAD: u8 = b'=';

/// Writes `bytes` as standard base64 with padding, as Go `json.Marshal`
/// writes a `[]byte`.
pub(crate) fn encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// Reads standard base64 with padding, as Go `json.Unmarshal` reads a
/// `[]byte`.
///
/// # Errors
///
/// Gives the offset of the Go `base64.CorruptInputError`.
pub(crate) fn decode(text: &[u8]) -> Result<Vec<u8>, usize> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut si = 0;
    while si < text.len() {
        si = decode_quantum(&mut out, text, si)?;
    }
    Ok(out)
}

/// The Go `decodeQuantum`: decodes the next group of four characters from
/// `si`, appends its bytes to `out` and gives the next offset.
fn decode_quantum(out: &mut Vec<u8>, src: &[u8], mut si: usize) -> Result<usize, usize> {
    let mut dbuf = [0u8; 4];
    let mut dlen = 4;
    let mut j = 0;
    while j < dbuf.len() {
        let Some(&c) = src.get(si) else {
            if j == 0 {
                return Ok(si);
            }
            // With padding, a group must have four characters.
            return Err(si - j);
        };
        si += 1;
        if let Some(value) = sextet(c) {
            dbuf[j] = value;
            j += 1;
            continue;
        }
        if c == b'\n' || c == b'\r' {
            continue;
        }
        if c != PAD {
            return Err(si - 1);
        }
        // The first pad byte.
        match j {
            0 | 1 => return Err(si - 1),
            2 => {
                // A group of two characters needs a second pad byte.
                si = skip_line_breaks(src, si);
                match src.get(si) {
                    None => return Err(src.len()),
                    Some(&next) if next != PAD => return Err(si - 1),
                    Some(_) => si += 1,
                }
            }
            _ => {}
        }
        si = skip_line_breaks(src, si);
        if si < src.len() {
            // Bytes after the padding.
            return Err(si);
        }
        dlen = j;
        break;
    }
    let value = u32::from(dbuf[0]) << 18
        | u32::from(dbuf[1]) << 12
        | u32::from(dbuf[2]) << 6
        | u32::from(dbuf[3]);
    let [_, b0, b1, b2] = value.to_be_bytes();
    out.extend_from_slice(&[b0, b1, b2][..dlen - 1]);
    Ok(si)
}

/// Gives the offset of the first byte from `si` that is not a carriage
/// return or a line feed.
fn skip_line_breaks(src: &[u8], mut si: usize) -> usize {
    while matches!(src.get(si), Some(b'\n' | b'\r')) {
        si += 1;
    }
    si
}

/// Gives the 6-bit value of a character of the standard alphabet.
fn sextet(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
