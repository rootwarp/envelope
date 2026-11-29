//! The bech32 key strings of age.
//!
//! The Go source is `internal/bech32` of `filippo.io/age` v1.3.1. The `bech32`
//! crate computes the checksum and converts the 5-bit groups (AD-2). This
//! module adds the rules of the Go decoder that the crate does not have:
//!
//! - The Go decoder has no length limit. [`AgeBech32`] is the bech32 checksum
//!   with no length limit.
//! - The Go decoder does its checks in a fixed sequence. This module does the
//!   first three checks itself, so that each refused string gets the reason
//!   that the Go decoder gives.
//! - The Go decoder refuses more than 4 padding bits and padding bits that are
//!   not zero.
//! - The Go decoder reads a Kelvin sign in the data part as the letter `k`.
//!
//! A reason holds no part of the input string, because an identity string is
//! a secret (I-17).

use core::fmt;

use bech32::primitives::decode::{
    CharError, CheckedHrpstring, CheckedHrpstringError, PaddingError, UncheckedHrpstringError,
};
use bech32::{Bech32, ByteIterExt, Checksum, Fe32IterExt, Hrp};

use crate::Secret;
use crate::error::Malformed;

/// The bech32 checksum with no length limit, as `filippo.io/age` uses it. A
/// hybrid key string is longer than the 1023 characters of [`Bech32`].
pub(crate) enum AgeBech32 {}

impl Checksum for AgeBech32 {
    type MidstateRepr = <Bech32 as Checksum>::MidstateRepr;
    type CorrectionField = <Bech32 as Checksum>::CorrectionField;
    const ROOT_GENERATOR: Self::CorrectionField = <Bech32 as Checksum>::ROOT_GENERATOR;
    const ROOT_EXPONENTS: core::ops::RangeInclusive<usize> = <Bech32 as Checksum>::ROOT_EXPONENTS;
    const CODE_LENGTH: usize = usize::MAX;
    const CHECKSUM_LENGTH: usize = <Bech32 as Checksum>::CHECKSUM_LENGTH;
    const GENERATOR_SH: [Self::MidstateRepr; 5] = <Bech32 as Checksum>::GENERATOR_SH;
    const TARGET_RESIDUE: Self::MidstateRepr = <Bech32 as Checksum>::TARGET_RESIDUE;
}

/// The separator between the human-readable part and the data part.
const SEPARATOR: char = '1';

/// The number of characters of the checksum after the separator.
const CHECKSUM_CHARS: usize = 6;

/// The Kelvin sign U+212A. `strings.ToLower` of Go changes it to the letter
/// `k`. Go 1.26 changes no other character outside ASCII into the bech32
/// charset (a check of each code point).
const KELVIN_SIGN: char = '\u{212A}';

/// Decodes a bech32 string with the rules of the Go decoder, and gives the
/// result of `use_data` for the decoded string.
///
/// The Go decoder lowercases the string before it reads the data part. Thus
/// it reads a Kelvin sign in the data part as the letter `k`. This function
/// does the same in a copy that is cleared on drop.
///
/// # Errors
///
/// Gives the reason of the first check that fails, in the sequence of the Go
/// decoder: case, separator, human-readable part, data part, checksum,
/// padding. Then gives the error of `use_data`.
pub(crate) fn decode_with<R>(
    s: &str,
    use_data: impl FnOnce(&CheckedHrpstring<'_>) -> Result<R, Malformed>,
) -> Result<R, Malformed> {
    if is_mixed_case(s) {
        return Err(Malformed::MixedCase);
    }
    // The positions are in the bytes of the input, as in the Go decoder.
    let separator = match s.rfind(SEPARATOR) {
        Some(pos) if pos >= 1 && pos + 1 + CHECKSUM_CHARS <= s.len() => pos,
        _ => return Err(Malformed::Separator),
    };
    if !s[..separator].bytes().all(|b| (33..=126).contains(&b)) {
        return Err(Malformed::HrpCharacter);
    }
    // A Kelvin sign is now in the data part only. It counts as uppercase, so
    // the string has no lowercase letter, and `K` keeps one case for the crate.
    let mapped = s.contains(KELVIN_SIGN).then(|| {
        let mut copy = Secret::new(String::with_capacity(s.len()));
        copy.expose_mut()
            .extend(s.chars().map(|c| if c == KELVIN_SIGN { 'K' } else { c }));
        copy
    });
    let text = mapped.as_ref().map_or(s, |copy| copy.expose().as_str());
    let checked = CheckedHrpstring::new::<AgeBech32>(text).map_err(reason)?;
    checked.validate_segwit_padding().map_err(|e| match e {
        PaddingError::TooMuch => Malformed::ExcessPadding,
        _ => Malformed::NonZeroPadding,
    })?;
    use_data(&checked)
}

/// Tells if `s` has mixed case, as `strings.ToLower(s) != s &&
/// strings.ToUpper(s) != s` of Go does.
///
/// Go uses the simple case mapping of its Unicode tables, and Rust uses the
/// full case mapping of its tables. The two differ for some characters
/// outside ASCII, for example U+00DF. No such character maps into the bech32
/// charset, so both decoders refuse each string that has one. Only the reason
/// can be different.
fn is_mixed_case(s: &str) -> bool {
    let lowercase_changes = s.chars().any(|c| !c.to_lowercase().eq([c]));
    let uppercase_changes = s.chars().any(|c| !c.to_uppercase().eq([c]));
    lowercase_changes && uppercase_changes
}

/// Gives the reason for an error of the crate. [`decode_with`] finds each
/// case error and each separator error before the crate runs.
fn reason(error: CheckedHrpstringError) -> Malformed {
    match error {
        CheckedHrpstringError::Parse(UncheckedHrpstringError::Char(CharError::InvalidChar(_))) => {
            Malformed::DataCharacter
        }
        // The crate refuses a human-readable part of more than 83 characters.
        // The Go decoder accepts it and then refuses its type.
        CheckedHrpstringError::Parse(UncheckedHrpstringError::Hrp(_)) => Malformed::Type,
        CheckedHrpstringError::Checksum(_) => Malformed::Checksum,
        _ => Malformed::Separator,
    }
}

/// Decodes a key string into `out`. The human-readable part must be equal to
/// `hrp`, also in case, as in the Go parsers. The data must have the length of
/// `out`.
///
/// # Errors
///
/// Gives the reason of [`decode_with`], then [`Malformed::Type`] for a
/// different human-readable part, then [`Malformed::KeyLength`] for a
/// different length.
pub(crate) fn decode_key(s: &str, hrp: Hrp, out: &mut [u8]) -> Result<(), Malformed> {
    decode_with(s, |checked| {
        if checked.hrp().as_str() != hrp.as_str() {
            return Err(Malformed::Type);
        }
        let bytes = checked.byte_iter();
        if bytes.len() != out.len() {
            return Err(Malformed::KeyLength);
        }
        for (dst, byte) in out.iter_mut().zip(bytes) {
            *dst = byte;
        }
        Ok(())
    })
}

/// Gives the human-readable part of a bech32 string, with its case. This is
/// the first result of `bech32.Decode` of the Go decoder of Envelope.
///
/// A caller uses the part to find the class of a recipient string before it
/// parses the string. The part of a key string is public, but the function
/// does not copy the data part.
///
/// # Errors
///
/// Gives the reason of the first check of the Go decoder that fails. A part of
/// more than 83 characters gives [`Malformed::Type`]: the Go decoder accepts
/// it, but no key type of age has such a part.
pub fn decode_hrp(s: &str) -> Result<String, Malformed> {
    decode_with(s, |checked| Ok(checked.hrp().as_str().to_owned()))
}

/// Writes the lowercase bech32 string of `data` to `w`.
///
/// # Errors
///
/// Gives the error of `w`.
pub(crate) fn write_lower(w: &mut impl fmt::Write, hrp: Hrp, data: &[u8]) -> fmt::Result {
    bech32::encode_lower_to_fmt::<AgeBech32, _>(w, hrp, data).map_err(|_| fmt::Error)
}

/// Gives the uppercase bech32 string of the secret `data`.
///
/// The string has its full capacity before the first character, so it does
/// not move to new memory. Each character goes directly into the string. The
/// encoders of the crate copy the string into a stack buffer that nothing
/// clears, so this function does not use them. The iterators of the crate
/// hold some bits of `data` on the stack while they run.
pub(crate) fn to_upper_secret(hrp: Hrp, data: &[u8]) -> Secret<String> {
    let len = bech32::encoded_length::<AgeBech32>(hrp, data)
        .expect("the checksum of age has no length limit");
    let mut out = Secret::new(String::with_capacity(len));
    let chars = data
        .iter()
        .copied()
        .bytes_to_fes()
        .with_checksum::<AgeBech32>(&hrp)
        .chars();
    out.expose_mut()
        .extend(chars.map(|c| c.to_ascii_uppercase()));
    debug_assert_eq!(out.expose().len(), len, "the capacity is the full length");
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Gives the human-readable part and the data of `s`.
    fn decode_all(s: &str) -> Result<(Hrp, Vec<u8>), Malformed> {
        decode_with(s, |checked| {
            Ok((checked.hrp(), checked.byte_iter().collect()))
        })
    }

    /// Encodes as the Go encoder does: an uppercase human-readable part gives
    /// an uppercase string.
    fn encode(hrp: Hrp, data: &[u8]) -> String {
        if hrp.as_str().bytes().any(|b| b.is_ascii_uppercase()) {
            to_upper_secret(hrp, data).expose().to_string()
        } else {
            let mut out = String::new();
            write_lower(&mut out, hrp, data).expect("write to a String");
            out
        }
    }

    /// Gives the bech32 string of the 5-bit groups `fes`, with a correct
    /// bech32 checksum. An uppercase `hrp` gives an uppercase string.
    pub(crate) fn with_checksum(hrp: &str, fes: &[u8]) -> String {
        let parsed = Hrp::parse(hrp).expect("test hrp");
        let s: String = fes
            .iter()
            .map(|&v| bech32::Fe32::try_from(v).expect("5-bit value"))
            .with_checksum::<Bech32>(&parsed)
            .chars()
            .collect();
        if hrp.bytes().any(|b| b.is_ascii_uppercase()) {
            s.to_ascii_uppercase()
        } else {
            s
        }
    }

    /// Gives the 5-bit groups of the bech32 characters `chars`, in either
    /// case.
    pub(crate) fn groups(chars: &str) -> Vec<u8> {
        chars
            .chars()
            .map(|c| {
                bech32::Fe32::from_char(c)
                    .expect("bech32 character")
                    .to_u8()
            })
            .collect()
    }

    #[test]
    fn test_age_bech32_constants_are_consistent() {
        AgeBech32::sanity_check();
    }

    // The cases of TestBech32 in internal/bech32/bech32_test.go.
    const VALID: &[&str] = &[
        "A12UEL5L",
        "a12uel5l",
        "an83characterlonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1tt5tgs",
        "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
        "11qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc8247j",
        "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
    ];

    const INVALID: &[(&str, Malformed)] = &[
        (
            "split1checkupstagehandshakeupstreamerranterredcaperred2y9e2w",
            Malformed::Checksum,
        ),
        (
            "s lit1checkupstagehandshakeupstreamerranterredcaperredp8hs2p",
            Malformed::HrpCharacter,
        ),
        ("split1cheo2y9e2w", Malformed::DataCharacter),
        ("split1a2y9w", Malformed::Separator),
        (
            "1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
            Malformed::Separator,
        ),
        (
            "spl\u{7f}t1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
            Malformed::HrpCharacter,
        ),
        // The BIP 173 invalid vectors.
        ("pzry9x0s0muk", Malformed::Separator),
        ("1pzry9x0s0muk", Malformed::Separator),
        ("x1b4n0q5v", Malformed::DataCharacter),
        ("li1dgmt3", Malformed::Separator),
        // The Go case ends with the byte 0xff, which a Rust string cannot
        // hold. The character U+00FF is not in the charset either.
        ("de1lg7wt\u{ff}", Malformed::DataCharacter),
        ("A1G7SGD8", Malformed::Checksum),
        ("10a06t8", Malformed::Separator),
        ("1qzzfhee", Malformed::Separator),
    ];

    #[test]
    fn test_bech32_valid_strings_round_trip() {
        for &s in VALID {
            let (hrp, data) = decode_all(s).unwrap_or_else(|e| panic!("{s}: {e:?}"));
            assert_eq!(encode(hrp, &data), s);
        }
    }

    #[test]
    fn test_bech32_flipped_bit_is_refused() {
        for &s in VALID.iter().chain([&LONG]) {
            let pos = s.rfind('1').expect("separator") + 1;
            let mut bytes = s.as_bytes().to_vec();
            bytes[pos] ^= 1;
            let flipped = String::from_utf8(bytes).expect("ASCII");
            assert!(decode_all(&flipped).is_err(), "{flipped} decodes");
        }
    }

    #[test]
    fn test_bech32_invalid_strings_give_go_reason() {
        for &(s, want) in INVALID {
            assert_eq!(decode_all(s).map(|_| ()), Err(want), "{s:?}");
        }
    }

    /// The long case of TestBech32: the Go decoder accepts it, but BIP 173
    /// does not (age issue 453). The hybrid key strings need it.
    const LONG: &str = "long10pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7rc0pu8s7qfcsvr0";

    #[test]
    fn test_bech32_long_string_has_no_length_limit() {
        assert!(LONG.len() > 1023, "{}", LONG.len());
        let (hrp, data) = decode_all(LONG).expect("long string decodes");
        assert_eq!(hrp.as_str(), "long");
        assert_eq!(encode(hrp, &data), LONG);
    }

    #[test]
    fn test_bech32_long_data_round_trips() {
        let data = [0xa5u8; 1000];
        let s = encode(Hrp::parse_unchecked("long"), &data);
        assert_eq!(decode_all(&s).map(|(_, d)| d), Ok(data.to_vec()));
    }

    #[test]
    fn test_decode_mixed_case_is_refused_first() {
        // The data part also has a character that is not in the charset. The
        // Go decoder finds the mixed case first.
        assert_eq!(decode_all("Abc1qpzryo"), Err(Malformed::MixedCase));
        assert_eq!(decode_all("abc1qpzrY9x8gf"), Err(Malformed::MixedCase));
    }

    #[test]
    fn test_decode_separator_needs_six_characters_after_it() {
        assert_eq!(decode_all("a1qqqqq"), Err(Malformed::Separator));
        assert_eq!(decode_all("a1qqqqqq"), Err(Malformed::Checksum));
    }

    #[test]
    fn test_decode_bech32m_checksum_is_refused() {
        // A valid bech32m string. The Go decoder knows only bech32.
        assert_eq!(
            decode_all("abc14w46h2at4w46h2at4w46h2at4w46h2at958ngu"),
            Err(Malformed::Checksum)
        );
    }

    #[test]
    fn test_decode_padding_of_five_bits_is_refused() {
        // 9 groups are 45 bits: 5 bytes and 5 bits of padding.
        let s = with_checksum("age", &[0; 9]);
        assert_eq!(decode_all(&s), Err(Malformed::ExcessPadding));
    }

    #[test]
    fn test_decode_padding_of_four_bits_is_accepted() {
        // 52 groups are 260 bits: 32 bytes and 4 bits of padding.
        let s = with_checksum("age", &[0; 52]);
        assert_eq!(decode_all(&s).map(|(_, d)| d.len()), Ok(32));
    }

    #[test]
    fn test_decode_non_zero_padding_is_refused() {
        let mut fes = [0u8; 52];
        fes[51] = 0b0001;
        let s = with_checksum("age", &fes);
        assert_eq!(decode_all(&s), Err(Malformed::NonZeroPadding));
    }

    #[test]
    fn test_decode_long_hrp_is_wrong_type() {
        // The Go decoder accepts this case of TestBech32. The crate refuses a
        // human-readable part of more than 83 characters. No key type has
        // such a part, so both refuse the string as a key.
        let s = "an84characterslonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1569pvx";
        assert_eq!(decode_all(s), Err(Malformed::Type));
    }

    #[test]
    fn test_decode_key_compares_hrp_with_case() {
        let s = with_checksum("AGE", &[0; 52]);
        let mut out = [0u8; 32];
        assert_eq!(
            decode_key(&s, Hrp::parse_unchecked("age"), &mut out),
            Err(Malformed::Type)
        );
    }

    #[test]
    fn test_decode_key_wrong_length_is_refused() {
        let mut out = [0u8; 32];
        for groups in [50, 53] {
            let s = with_checksum("age", &vec![0; groups]);
            assert_eq!(
                decode_key(&s, Hrp::parse_unchecked("age"), &mut out),
                Err(Malformed::KeyLength),
                "{groups} groups"
            );
        }
    }

    #[test]
    fn test_decode_key_fills_out() {
        let data: Vec<u8> = (0..32).collect();
        let hrp = Hrp::parse_unchecked("age");
        let s = encode(hrp, &data);
        let mut out = [0u8; 32];
        decode_key(&s, hrp, &mut out).expect("decode");
        assert_eq!(out.as_slice(), data);
    }

    // The classifier of recipient strings reads the human-readable part with
    // its case: Go compares `age` and `age1pq` with the case.
    #[test]
    fn test_decode_hrp_gives_the_part_with_its_case() {
        for hrp in ["age", "AGE", "age1pq", "age1envtest", "AGE-SECRET-KEY-"] {
            let s = with_checksum(hrp, &[0; 52]);
            assert_eq!(decode_hrp(&s).as_deref(), Ok(hrp), "{s}");
        }
        let (hrp, _) = decode_all(LONG).expect("long string decodes");
        assert_eq!(decode_hrp(LONG), Ok(hrp.as_str().to_owned()));
    }

    #[test]
    fn test_decode_hrp_gives_the_reason_of_the_go_decoder() {
        for &(s, want) in INVALID {
            assert_eq!(decode_hrp(s), Err(want), "{s:?}");
        }
        let mut s = with_checksum("age1envtest", &[0; 52]).into_bytes();
        let last = s.len() - 1;
        s[last] = if s[last] == b'q' { b'p' } else { b'q' };
        let flipped = String::from_utf8(s).expect("ASCII");
        assert_eq!(decode_hrp(&flipped), Err(Malformed::Checksum));
        let mut fes = [0u8; 52];
        fes[51] = 0b0001;
        assert_eq!(
            decode_hrp(&with_checksum("age1envtest", &fes)),
            Err(Malformed::NonZeroPadding)
        );
    }

    /// The Kelvin sign U+212A. Go lowercases it to the letter `k`.
    const KELVIN: char = '\u{212A}';

    /// Gives an uppercase string that has the letter K in its data part.
    fn upper_with_k() -> String {
        let s = with_checksum("ABC", &groups("KQKQQQPZ"));
        assert!(s["ABC1".len()..].contains('K'), "{s}");
        s
    }

    #[test]
    fn test_decode_kelvin_sign_is_letter_k() {
        let s = upper_with_k();
        let kelvin = format!(
            "ABC1{}",
            s["ABC1".len()..].replace('K', &KELVIN.to_string())
        );
        assert_eq!(decode_all(&kelvin), decode_all(&s));
        assert!(decode_all(&s).is_ok());
    }

    #[test]
    fn test_decode_kelvin_sign_counts_as_uppercase() {
        // Go: strings.ToLower changes the Kelvin sign, and strings.ToUpper
        // changes the lowercase letters.
        let s = upper_with_k()
            .to_ascii_lowercase()
            .replacen('k', &KELVIN.to_string(), 1);
        assert_eq!(decode_all(&s), Err(Malformed::MixedCase));
    }

    #[test]
    fn test_decode_kelvin_sign_in_hrp_is_refused() {
        let s = upper_with_k().replacen("ABC", &format!("AB{KELVIN}"), 1);
        assert_eq!(decode_all(&s), Err(Malformed::HrpCharacter));
    }

    #[test]
    fn test_decode_non_ascii_lowercase_letter_in_uppercase_string_is_mixed_case() {
        // Go: strings.ToUpper changes the letter U+00E9, and strings.ToLower
        // changes the ASCII letters.
        let s = format!("{}\u{e9}", upper_with_k());
        assert_eq!(decode_all(&s), Err(Malformed::MixedCase));
    }

    #[test]
    fn test_to_upper_secret_equals_the_crate_encoder() {
        let hrp = Hrp::parse_unchecked("AGE-SECRET-KEY-");
        let data: Vec<u8> = (0..32).map(|i| i * 7).collect();
        let mut want = String::new();
        bech32::encode_upper_to_fmt::<AgeBech32, _>(&mut want, hrp, &data).expect("encode");
        assert_eq!(*to_upper_secret(hrp, &data).expose(), want);
    }

    #[test]
    fn test_secret_encoder_uses_no_buffer_of_the_crate() {
        // The encoders of the crate copy the string into a stack buffer that
        // nothing clears. Only the lowercase encoder for public keys and the
        // length function can stay.
        let source = include_str!("bech.rs");
        let production = &source[..source.find("#[cfg(test)]").expect("test module")];
        for (at, _) in production.match_indices("bech32::encode") {
            let rest = &production[at + "bech32::encode".len()..];
            assert!(
                rest.starts_with("_lower_to_fmt") || rest.starts_with("d_length"),
                "a crate encoder at byte {at}: {}",
                &rest[..rest.len().min(30)]
            );
        }
    }
}
