//! The X25519 keys of age: the recipient and the identity, and their strings.
//!
//! The Go source is `x25519.go` of `filippo.io/age` v1.3.1, the key parts
//! only. A recipient string is the lowercase bech32 string of the 32-byte
//! public key with the human-readable part `age`. An identity string is the
//! uppercase bech32 string of the 32-byte scalar with the human-readable part
//! `AGE-SECRET-KEY-`. Each parser compares the human-readable part with its
//! case, as the Go parsers do. Thus a lowercase identity string and an
//! uppercase recipient string are refused.

use core::fmt;
use core::str::FromStr;

use bech32::Hrp;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::bech;
use crate::error::KeyError;

/// The length of a scalar and of a public key.
const KEY_LEN: usize = 32;

/// The human-readable part of a recipient string.
const RECIPIENT_HRP: Hrp = Hrp::parse_unchecked("age");

/// The human-readable part of an identity string.
const IDENTITY_HRP: Hrp = Hrp::parse_unchecked("AGE-SECRET-KEY-");

// The identity clears its scalar on drop only if the type of its field does
// (AD-6). The `zeroize` feature of `x25519-dalek` gives that property to
// StaticSecret. Without the feature, or with a field type that does not clear
// on drop, this item does not compile.
const _: fn(&Identity) = |identity| {
    fn clears_on_drop<T: ZeroizeOnDrop>(_: &T) {}
    clears_on_drop(&identity.secret);
};

/// An X25519 public key. Files that are encrypted to it can be decrypted with
/// the matching [`Identity`].
///
/// Two recipients are equal if their 32 bytes are equal, as in the Go
/// library. The comparison of the curve crate ignores bit 255, so two
/// different recipient strings can give one point.
#[derive(Debug, Clone)]
pub struct Recipient {
    public: PublicKey,
}

impl PartialEq for Recipient {
    fn eq(&self, other: &Recipient) -> bool {
        self.public.as_bytes() == other.public.as_bytes()
    }
}

impl Eq for Recipient {}

impl FromStr for Recipient {
    type Err = KeyError;

    /// Parses a recipient string. This is `ParseX25519Recipient` of the Go
    /// library.
    ///
    /// # Errors
    ///
    /// Gives [`KeyError::MalformedRecipient`] for a string that is not
    /// a lowercase bech32 string of 32 bytes with the human-readable part
    /// `age`.
    fn from_str(s: &str) -> Result<Recipient, KeyError> {
        let mut public = [0u8; KEY_LEN];
        bech::decode_key(s, RECIPIENT_HRP, &mut public).map_err(KeyError::MalformedRecipient)?;
        Ok(Recipient {
            public: PublicKey::from(public),
        })
    }
}

impl fmt::Display for Recipient {
    /// Writes the recipient string, as `String` of the Go library does.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        bech::write_lower(f, RECIPIENT_HRP, self.public.as_bytes())
    }
}

/// An X25519 secret key. It decrypts the files that are encrypted to its
/// [`Recipient`].
///
/// The identity is a secret (AD-6). It has no `Clone`. Its `Debug` output
/// shows no key byte. The scalar is cleared when the identity is dropped.
///
/// The curve crate takes the scalar by value. Thus a parse or a generation
/// leaves copies of the scalar on the stack, in `StaticSecret::from` and in
/// the base point multiplication, and nothing clears them. The safe API of
/// the crate has no other way to make a key.
///
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<envelope_age::x25519::Identity>();
/// ```
pub struct Identity {
    secret: StaticSecret,
    public: PublicKey,
}

impl Identity {
    /// Makes a new identity from 32 bytes of the random source of the system
    /// (AD-15). This is `GenerateX25519Identity` of the Go library.
    ///
    /// # Errors
    ///
    /// Gives [`KeyError::Random`] if the random source fails.
    pub fn generate() -> Result<Identity, KeyError> {
        Identity::generate_with(getrandom::fill)
    }

    /// Makes a new identity from the bytes that `fill` writes.
    fn generate_with(
        fill: impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error>,
    ) -> Result<Identity, KeyError> {
        let mut scalar = Zeroizing::new([0u8; KEY_LEN]);
        fill(scalar.as_mut_slice()).map_err(KeyError::Random)?;
        Ok(Identity::from_scalar(&scalar))
    }

    fn from_scalar(scalar: &[u8; KEY_LEN]) -> Identity {
        let secret = StaticSecret::from(*scalar);
        let public = PublicKey::from(&secret);
        Identity { secret, public }
    }

    /// Gives the recipient of the identity.
    pub fn to_recipient(&self) -> Recipient {
        Recipient {
            public: self.public,
        }
    }

    /// Gives the identity string, the line that `keygen` writes. This is
    /// `String` of the Go library.
    ///
    /// The string is a secret. Its memory is cleared when it is dropped.
    pub fn to_identity_string(&self) -> Zeroizing<String> {
        bech::to_upper_secret(IDENTITY_HRP, self.secret.as_bytes())
    }

    /// Gives the 32-byte scalar, as the identity string holds it. The
    /// manifest MAC key of format v1 comes from this scalar.
    ///
    /// The value is a borrow, so that the scalar has one copy only.
    pub fn scalar(&self) -> &[u8; KEY_LEN] {
        self.secret.as_bytes()
    }
}

impl FromStr for Identity {
    type Err = KeyError;

    /// Parses an identity string. This is `ParseX25519Identity` of the Go
    /// library.
    ///
    /// # Errors
    ///
    /// Gives [`KeyError::MalformedSecretKey`] for a string that is not an
    /// uppercase bech32 string of 32 bytes with the human-readable part
    /// `AGE-SECRET-KEY-`. The error holds no part of the string.
    fn from_str(s: &str) -> Result<Identity, KeyError> {
        let mut scalar = Zeroizing::new([0u8; KEY_LEN]);
        bech::decode_key(s, IDENTITY_HRP, scalar.as_mut_slice())
            .map_err(KeyError::MalformedSecretKey)?;
        Ok(Identity::from_scalar(&scalar))
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bech::tests::{groups, with_checksum};
    use crate::error::Malformed;

    /// The scalar of the test identity: the bytes 1 to 32.
    fn test_scalar() -> [u8; KEY_LEN] {
        core::array::from_fn(|i| u8::try_from(i + 1).expect("small"))
    }

    fn test_identity() -> Identity {
        Identity::from_scalar(&test_scalar())
    }

    /// Gives the identity string with the separator. The source never holds
    /// the full prefix of an identity line (scripts/check-rust-discipline.sh
    /// R2).
    fn identity_line(data: &str) -> String {
        format!("{}1{data}", IDENTITY_HRP.as_str())
    }

    fn parse_identity(s: &str) -> Result<Identity, KeyError> {
        s.parse::<Identity>()
    }

    fn parse_recipient(s: &str) -> Result<Recipient, KeyError> {
        s.parse::<Recipient>()
    }

    // TestX25519RoundTrip in recipients_test.go, the key string part.
    #[test]
    fn test_x25519_round_trip() {
        let identity = Identity::generate().expect("generate");
        let recipient = identity.to_recipient();

        let r1 = parse_recipient(&recipient.to_string()).expect("parse recipient");
        assert_eq!(r1.to_string(), recipient.to_string());
        let line = identity.to_identity_string();
        let i1 = parse_identity(&line).expect("parse identity");
        // The messages print no key, so that no test log holds a secret.
        assert!(
            *i1.to_identity_string() == *line,
            "the identity string differs"
        );
        assert!(i1.scalar() == identity.scalar(), "the scalar differs");
        assert_eq!(i1.to_recipient(), recipient);
    }

    #[test]
    fn test_generate_uses_the_random_bytes() {
        let identity = Identity::generate_with(|buf| {
            buf.copy_from_slice(&test_scalar());
            Ok(())
        })
        .expect("generate");
        assert!(*identity.scalar() == test_scalar(), "the scalar differs");
    }

    #[test]
    fn test_generate_random_failure_gives_random_error() {
        let err = Identity::generate_with(|_| Err(getrandom::Error::UNSUPPORTED))
            .expect_err("the random source fails");
        assert_eq!(err, KeyError::Random(getrandom::Error::UNSUPPORTED));
    }

    #[test]
    fn test_generate_fills_each_byte() {
        // A byte that is zero in each of 16 identities has the probability
        // 2^-128. Thus a generator that fills only part of the scalar fails.
        let identities: Vec<Identity> = (0..16)
            .map(|_| Identity::generate().expect("generate"))
            .collect();
        for i in 0..KEY_LEN {
            assert!(
                identities.iter().any(|id| id.scalar()[i] != 0),
                "byte {i} is zero in each identity"
            );
        }
    }

    #[test]
    fn test_generate_gives_new_scalars() {
        let a = Identity::generate().expect("generate");
        let b = Identity::generate().expect("generate");
        assert!(a.scalar() != b.scalar(), "two identities are equal");
        assert!(*a.scalar() != [0u8; KEY_LEN], "the scalar is zero");
    }

    #[test]
    fn test_to_recipient_is_the_base_point_product() {
        let identity = test_identity();
        let want = x25519_dalek::x25519(test_scalar(), x25519_dalek::X25519_BASEPOINT_BYTES);
        assert_eq!(identity.to_recipient().public.as_bytes(), &want);
    }

    #[test]
    fn test_identity_string_is_uppercase_with_prefix() {
        let line = test_identity().to_identity_string();
        assert!(line.starts_with(&identity_line("")), "wrong prefix");
        assert_eq!(*line, line.to_ascii_uppercase());
        assert_eq!(line.len(), IDENTITY_HRP.len() + 1 + 52 + 6);
    }

    #[test]
    fn test_recipient_string_is_lowercase_with_prefix() {
        let s = test_identity().to_recipient().to_string();
        assert!(s.starts_with("age1"), "{s}");
        assert_eq!(s, s.to_ascii_lowercase());
        assert_eq!(s.len(), 3 + 1 + 52 + 6);
    }

    #[test]
    fn test_parse_identity_lowercase_is_unknown_type() {
        let line = test_identity().to_identity_string().to_ascii_lowercase();
        assert_eq!(
            parse_identity(&line).map(|_| ()),
            Err(KeyError::MalformedSecretKey(Malformed::Type))
        );
    }

    #[test]
    fn test_parse_recipient_uppercase_is_invalid_type() {
        let s = test_identity()
            .to_recipient()
            .to_string()
            .to_ascii_uppercase();
        assert_eq!(
            parse_recipient(&s).map(|_| ()),
            Err(KeyError::MalformedRecipient(Malformed::Type))
        );
    }

    #[test]
    fn test_parse_identity_wrong_checksum_is_refused() {
        let mut line = test_identity().to_identity_string().to_string();
        let last = line.pop().expect("not empty");
        line.push(if last == 'Q' { 'P' } else { 'Q' });
        assert_eq!(
            parse_identity(&line).map(|_| ()),
            Err(KeyError::MalformedSecretKey(Malformed::Checksum))
        );
    }

    #[test]
    fn test_parse_recipient_wrong_checksum_is_refused() {
        let mut s = test_identity().to_recipient().to_string();
        let last = s.pop().expect("not empty");
        s.push(if last == 'q' { 'p' } else { 'q' });
        assert_eq!(
            parse_recipient(&s).map(|_| ()),
            Err(KeyError::MalformedRecipient(Malformed::Checksum))
        );
    }

    /// Gives the recipient string of the 32 bytes `public`.
    fn recipient_string(public: &[u8; KEY_LEN]) -> String {
        let mut s = String::new();
        bech::write_lower(&mut s, RECIPIENT_HRP, public).expect("write to a String");
        s
    }

    #[test]
    fn test_recipient_all_zero_point_round_trips() {
        // Go parses each 32-byte point, also a low-order point.
        let s = recipient_string(&[0; KEY_LEN]);
        assert_eq!(parse_recipient(&s).expect("parse").to_string(), s);
    }

    #[test]
    fn test_recipient_eq_compares_the_bytes() {
        // Bit 255 is not part of the field element. Go compares the bytes.
        let mut high = [0u8; KEY_LEN];
        high[KEY_LEN - 1] = 0x80;
        let (zero_s, high_s) = (recipient_string(&[0; KEY_LEN]), recipient_string(&high));
        let zero = parse_recipient(&zero_s).expect("parse");
        let high = parse_recipient(&high_s).expect("parse");
        assert_eq!(high.to_string(), high_s);
        assert_ne!(zero, high);
        assert_eq!(zero, parse_recipient(&zero_s).expect("parse"));
    }

    #[test]
    fn test_parse_wrong_prefix_is_refused() {
        let key = [0u8; 52];
        for hrp in ["AGE-PLUGIN-X-", "AGE-SECRET-KEY-PQ-", "AGE"] {
            assert_eq!(
                parse_identity(&with_checksum(hrp, &key)).map(|_| ()),
                Err(KeyError::MalformedSecretKey(Malformed::Type)),
                "{hrp}"
            );
        }
        for hrp in ["age1pq", "agex", "ag"] {
            assert_eq!(
                parse_recipient(&with_checksum(hrp, &key)).map(|_| ()),
                Err(KeyError::MalformedRecipient(Malformed::Type)),
                "{hrp}"
            );
        }
        // A recipient string is not an identity string, and the reverse.
        let identity = test_identity();
        assert_eq!(
            parse_identity(&identity.to_recipient().to_string()).map(|_| ()),
            Err(KeyError::MalformedSecretKey(Malformed::Type))
        );
        assert_eq!(
            parse_recipient(&identity.to_identity_string()).map(|_| ()),
            Err(KeyError::MalformedRecipient(Malformed::Type))
        );
    }

    #[test]
    fn test_parse_wrong_length_is_refused() {
        // 50 groups are 31 bytes. 53 groups are 33 bytes.
        for n in [50, 53] {
            let key = vec![0u8; n];
            assert_eq!(
                parse_identity(&with_checksum(IDENTITY_HRP.as_str(), &key)).map(|_| ()),
                Err(KeyError::MalformedSecretKey(Malformed::KeyLength)),
                "{n}"
            );
            assert_eq!(
                parse_recipient(&with_checksum("age", &key)).map(|_| ()),
                Err(KeyError::MalformedRecipient(Malformed::KeyLength)),
                "{n}"
            );
        }
    }

    #[test]
    fn test_parse_mixed_case_is_refused() {
        let line = test_identity().to_identity_string();
        let mixed = format!("a{}", &line[1..]);
        assert_eq!(
            parse_identity(&mixed).map(|_| ()),
            Err(KeyError::MalformedSecretKey(Malformed::MixedCase))
        );
        let s = test_identity().to_recipient().to_string();
        let mixed = format!("A{}", &s[1..]);
        assert_eq!(
            parse_recipient(&mixed).map(|_| ()),
            Err(KeyError::MalformedRecipient(Malformed::MixedCase))
        );
    }

    #[test]
    fn test_identity_debug_prints_no_key() {
        let identity = test_identity();
        let debug = format!("{identity:?}");
        assert_eq!(debug, "Identity { .. }");
    }

    #[test]
    fn test_identity_is_not_clone() {
        // A compile-time test. The inherent constant exists only for a type
        // with Clone. For each other type, the path finds the constant of the
        // trait. If the identity gets Clone, the test does not compile.
        trait NotClone {
            const IS_CLONE: bool = false;
        }
        struct Probe<T>(core::marker::PhantomData<T>);
        impl<T> NotClone for Probe<T> {}
        impl<T: Clone> Probe<T> {
            const IS_CLONE: bool = true;
        }
        const { assert!(Probe::<Recipient>::IS_CLONE, "the probe finds Clone") };
        const { assert!(!Probe::<Identity>::IS_CLONE, "the identity has Clone") };
    }

    /// The marker that each refused string holds. No error text can hold it.
    const MARKER: &str = "MARKER";

    /// Gives refused key strings with the human-readable part `hrp`, one for
    /// each reason, and the reason. Each string holds [`MARKER`]. The strings
    /// have the case of `hrp`.
    fn marked_strings(hrp: &str) -> Vec<(String, Malformed)> {
        let upper = hrp.bytes().any(|b| b.is_ascii_uppercase());
        let case = |s: String| {
            if upper {
                s.to_ascii_uppercase()
            } else {
                s.to_ascii_lowercase()
            }
        };
        let marker = groups(MARKER);
        let padded = |n: usize, last: u8| {
            let mut fes = marker.clone();
            fes.resize(n, 0);
            fes[n - 1] = last;
            fes
        };
        let other_case = if upper { "q" } else { "Q" };
        vec![
            (
                format!("{}{other_case}", case(format!("{hrp}1{MARKER}"))),
                Malformed::MixedCase,
            ),
            (case(format!("{hrp}{MARKER}")), Malformed::Separator),
            (
                case(format!("{hrp} {MARKER}1QQQQQQ")),
                Malformed::HrpCharacter,
            ),
            (case(format!("{hrp}1{MARKER}BIO")), Malformed::DataCharacter),
            (case(format!("{hrp}1{MARKER}QQQQQQ")), Malformed::Checksum),
            (with_checksum(hrp, &padded(9, 0)), Malformed::ExcessPadding),
            (
                with_checksum(hrp, &padded(52, 1)),
                Malformed::NonZeroPadding,
            ),
            (
                with_checksum(&case(format!("{hrp}{MARKER}-")), &padded(52, 0)),
                Malformed::Type,
            ),
            (with_checksum(hrp, &padded(53, 0)), Malformed::KeyLength),
        ]
    }

    /// Asserts that the text of `err` holds no part of `input`: not the
    /// marker, and no 4 characters after the human-readable part `hrp`.
    fn assert_holds_no_input(err: &KeyError, input: &str, hrp: &str) {
        let rest = input.strip_prefix(hrp).unwrap_or(input);
        let data = rest[rest.rfind('1').map_or(0, |p| p + 1)..].to_ascii_lowercase();
        for text in [err.to_string(), format!("{err:?}")] {
            let text = text.to_ascii_lowercase();
            assert!(!text.contains("marker"), "{text}");
            for window in data.as_bytes().windows(4) {
                let window = core::str::from_utf8(window).expect("ASCII");
                assert!(!text.contains(window), "{text} holds {window}");
            }
        }
    }

    #[test]
    fn test_identity_errors_hold_no_part_of_the_input() {
        let hrp = IDENTITY_HRP.as_str();
        for (s, reason) in marked_strings(hrp) {
            assert!(s.contains(MARKER), "{reason:?}");
            let err = parse_identity(&s).expect_err("refused");
            assert_eq!(err, KeyError::MalformedSecretKey(reason), "{reason:?}");
            assert_holds_no_input(&err, &s, hrp);
        }
    }

    #[test]
    fn test_recipient_errors_hold_no_part_of_the_input() {
        let hrp = RECIPIENT_HRP.as_str();
        for (s, reason) in marked_strings(hrp) {
            assert!(s.to_ascii_uppercase().contains(MARKER), "{reason:?}");
            let err = parse_recipient(&s).expect_err("refused");
            assert_eq!(err, KeyError::MalformedRecipient(reason), "{reason:?}");
            assert_holds_no_input(&err, &s, hrp);
        }
    }
}
