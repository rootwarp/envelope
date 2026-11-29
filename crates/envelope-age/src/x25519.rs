//! The X25519 keys of age: the recipient and the identity, and their strings.
//!
//! The Go source is `x25519.go` of `filippo.io/age` v1.3.1. A recipient
//! string is the lowercase bech32 string of the 32-byte public key with the
//! human-readable part `age`. An identity string is the uppercase bech32
//! string of the 32-byte scalar with the human-readable part
//! `AGE-SECRET-KEY-`. Each parser compares the human-readable part with its
//! case, as the Go parsers do. Thus a lowercase identity string and an
//! uppercase recipient string are refused.
//!
//! The recipient wraps the file key into an `X25519` stanza, and the
//! identity unwraps the file key from it. The stanza has one argument, the
//! share of a new ephemeral scalar, and a 32-byte body. The wrap key is
//! HKDF-SHA256 of the shared secret with the salt `share ‖ recipient` and the
//! info `age-encryption.org/v1/X25519`. The body is the file key, sealed
//! with ChaCha20-Poly1305 and the zero nonce. A wrap to a low-order point,
//! which gives the all-zero shared secret, is refused.

use core::fmt;
use core::str::FromStr;

use bech32::Hrp;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::ZeroizeOnDrop;

use crate::Secret;
use crate::bech;
use crate::error::{EncryptError, InvalidStanza, KeyError, UnwrapError};
use crate::format::{self, Stanza};
use crate::primitives::{self, FileKey};

/// The length of a scalar and of a public key.
const KEY_LEN: usize = 32;

/// The type of an X25519 stanza.
const STANZA_TAG: &str = "X25519";

/// The HKDF info of the wrap key.
const WRAP_INFO: &[u8] = b"age-encryption.org/v1/X25519";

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

impl Recipient {
    /// Wraps `file_key` with an ephemeral scalar from `fill`, as
    /// `X25519Recipient.Wrap` of Go does.
    ///
    /// The scalar, the shared secret and the wrap key are cleared on drop.
    /// The crates of AD-2 leave copies that nothing clears:
    /// `StaticSecret::from` and the curve multiplication take the scalar by
    /// value, and HKDF-SHA256 of `hkdf` 0.13 drops its pseudorandom key and
    /// its expand block with no clear. The safe API of these crates has no
    /// other way.
    pub(crate) fn wrap_with(
        &self,
        file_key: &FileKey,
        fill: impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error>,
    ) -> Result<Stanza, EncryptError> {
        let mut scalar = Secret::new([0u8; KEY_LEN]);
        fill(scalar.expose_mut()).map_err(EncryptError::Random)?;
        let ephemeral = StaticSecret::from(*scalar.expose());
        let share = PublicKey::from(&ephemeral);
        let shared = ephemeral.diffie_hellman(&self.public);
        // A low-order point gives the all-zero shared secret. Go refuses it
        // in curve25519.X25519.
        if !shared.was_contributory() {
            return Err(EncryptError::LowOrderPoint);
        }
        let mut salt = [0u8; 2 * KEY_LEN];
        salt[..KEY_LEN].copy_from_slice(share.as_bytes());
        salt[KEY_LEN..].copy_from_slice(self.public.as_bytes());
        let key = primitives::hkdf_sha256(Some(&salt), shared.as_bytes(), WRAP_INFO);
        Ok(Stanza {
            tag: STANZA_TAG.to_owned(),
            args: vec![format::encode(share.as_bytes())],
            body: primitives::seal_file_key(key.expose(), file_key),
        })
    }
}

impl crate::Recipient for Recipient {
    /// Gives one `X25519` stanza and no label. The ephemeral scalar comes
    /// from the random source of the system (AD-15).
    ///
    /// # Errors
    ///
    /// Gives [`EncryptError::LowOrderPoint`] for a low-order recipient, and
    /// [`EncryptError::Random`] if the random source fails.
    fn wrap(&self, file_key: &FileKey) -> Result<(Vec<Stanza>, Vec<String>), EncryptError> {
        let stanza = self.wrap_with(file_key, getrandom::fill)?;
        Ok((vec![stanza], Vec::new()))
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
        let mut scalar = Secret::new([0u8; KEY_LEN]);
        fill(scalar.expose_mut()).map_err(KeyError::Random)?;
        Ok(Identity::from_scalar(scalar.expose()))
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
    /// The string is a [`Secret`]. Its memory is cleared when it is dropped,
    /// and its `Debug` output shows no part of it.
    pub fn to_identity_string(&self) -> Secret<String> {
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

impl Identity {
    /// Unwraps the file key from one stanza, as `X25519Identity.unwrap` of
    /// Go does, with its checks in the same sequence.
    fn unwrap_stanza(&self, stanza: &Stanza) -> Result<FileKey, UnwrapError> {
        if stanza.tag != STANZA_TAG {
            return Err(UnwrapError::NoMatch);
        }
        let invalid = UnwrapError::Invalid;
        let [share] = stanza.args.as_slice() else {
            return Err(invalid(InvalidStanza::ArgumentCount));
        };
        let share =
            format::decode(share.as_bytes()).ok_or(invalid(InvalidStanza::ShareEncoding))?;
        let share =
            <[u8; KEY_LEN]>::try_from(share).map_err(|_| invalid(InvalidStanza::ShareLength))?;
        let shared = self.secret.diffie_hellman(&PublicKey::from(share));
        // A low-order share gives the all-zero shared secret. Then the wrap
        // key does not depend on the identity.
        if !shared.was_contributory() {
            return Err(invalid(InvalidStanza::LowOrderShare));
        }
        let mut salt = [0u8; 2 * KEY_LEN];
        salt[..KEY_LEN].copy_from_slice(&share);
        salt[KEY_LEN..].copy_from_slice(self.public.as_bytes());
        let key = primitives::hkdf_sha256(Some(&salt), shared.as_bytes(), WRAP_INFO);
        primitives::open_file_key(key.expose(), &stanza.body)
    }
}

impl crate::Identity for Identity {
    /// Gives the file key of the first X25519 stanza that this identity
    /// opens. A stanza of a different type, and a stanza that the identity
    /// cannot open, give no error: the identity tries the next stanza.
    ///
    /// # Errors
    ///
    /// Gives [`UnwrapError::NoMatch`] if the identity opens no stanza. Gives
    /// [`UnwrapError::Invalid`] for the first X25519 stanza with a wrong
    /// argument count, a share that is not 32 bytes of canonical base64, a
    /// low-order share, or a body that is not 32 bytes.
    fn unwrap(&self, stanzas: &[Stanza]) -> Result<FileKey, UnwrapError> {
        for stanza in stanzas {
            match self.unwrap_stanza(stanza) {
                Err(UnwrapError::NoMatch) => {}
                result => return result,
            }
        }
        Err(UnwrapError::NoMatch)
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
        let mut scalar = Secret::new([0u8; KEY_LEN]);
        bech::decode_key(s, IDENTITY_HRP, scalar.expose_mut())
            .map_err(KeyError::MalformedSecretKey)?;
        Ok(Identity::from_scalar(scalar.expose()))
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
    use crate::Identity as _;
    use crate::bech::tests::{groups, with_checksum};
    use crate::error::Malformed;
    use crate::testkit::{other_stanza, wrap_x25519};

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
        let i1 = parse_identity(line.expose()).expect("parse identity");
        // The messages print no key, so that no test log holds a secret.
        assert!(
            *i1.to_identity_string().expose() == *line.expose(),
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
        assert!(
            line.expose().starts_with(&identity_line("")),
            "wrong prefix"
        );
        assert_eq!(*line.expose(), line.expose().to_ascii_uppercase());
        assert_eq!(line.expose().len(), IDENTITY_HRP.len() + 1 + 52 + 6);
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
        let line = test_identity()
            .to_identity_string()
            .expose()
            .to_ascii_lowercase();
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
        let mut line = test_identity().to_identity_string().expose().to_string();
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
            parse_recipient(identity.to_identity_string().expose()).map(|_| ()),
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
    fn test_debug_of_the_identity_string_shows_no_part_of_it() {
        let identity = test_identity();
        let line = identity.to_identity_string();
        // The human-readable part and the separator are public.
        let data = &line.expose()[IDENTITY_HRP.as_str().len() + 1..];
        for text in [format!("{line:?}"), format!("{line:#?}")] {
            assert!(text.contains("REDACTED"), "no redacted text");
            crate::secret::tests::assert_hides(&text, data.as_bytes());
            crate::secret::tests::assert_hides(&text, identity.scalar());
        }
    }

    #[test]
    fn test_parse_mixed_case_is_refused() {
        let line = test_identity().to_identity_string();
        let mixed = format!("a{}", &line.expose()[1..]);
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

    const FILE_KEY: [u8; 16] = [0x24; 16];

    fn stanza_for(identity: &Identity) -> Stanza {
        wrap_x25519(&FILE_KEY, identity.public.as_bytes(), [0x77; KEY_LEN])
    }

    fn unwrap(identity: &Identity, stanzas: &[Stanza]) -> Result<[u8; 16], UnwrapError> {
        identity.unwrap(stanzas).map(|key| *key.as_bytes())
    }

    fn other_identity() -> Identity {
        Identity::from_scalar(&[0x99; KEY_LEN])
    }

    #[test]
    fn test_unwrap_own_stanza_gives_the_file_key() {
        let identity = test_identity();
        assert_eq!(unwrap(&identity, &[stanza_for(&identity)]), Ok(FILE_KEY));
    }

    #[test]
    fn test_unwrap_skips_the_stanzas_of_other_types_and_recipients() {
        let identity = test_identity();
        let mut lowercase = stanza_for(&identity);
        lowercase.tag = "x25519".to_owned();
        let stanzas = [
            other_stanza(),
            lowercase,
            stanza_for(&other_identity()),
            stanza_for(&identity),
        ];
        assert_eq!(unwrap(&identity, &stanzas), Ok(FILE_KEY));
        assert_eq!(unwrap(&identity, &stanzas[..3]), Err(UnwrapError::NoMatch));
        assert_eq!(unwrap(&identity, &[]), Err(UnwrapError::NoMatch));
    }

    #[test]
    fn test_unwrap_stanza_of_another_recipient_is_no_match() {
        let stanza = stanza_for(&other_identity());
        assert_eq!(
            unwrap(&test_identity(), &[stanza]),
            Err(UnwrapError::NoMatch)
        );
    }

    /// Gives the reason of the error for a changed stanza of the identity,
    /// and checks that the error stops the search before a good stanza.
    fn invalid(change: impl Fn(&mut Stanza)) -> InvalidStanza {
        let identity = test_identity();
        let mut stanza = stanza_for(&identity);
        change(&mut stanza);
        match unwrap(&identity, &[stanza, stanza_for(&identity)]) {
            Err(UnwrapError::Invalid(reason)) => reason,
            other => panic!("want an invalid stanza, got {other:?}"),
        }
    }

    #[test]
    fn test_unwrap_wrong_argument_count_is_invalid() {
        assert_eq!(invalid(|s| s.args.clear()), InvalidStanza::ArgumentCount);
        assert_eq!(
            invalid(|s| s.args.push("extra".to_owned())),
            InvalidStanza::ArgumentCount
        );
    }

    #[test]
    fn test_unwrap_share_that_is_not_canonical_is_invalid() {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let change = |s: &mut Stanza| {
            let mut share = s.args[0].clone().into_bytes();
            // The last of 43 characters holds 2 bits of the key and 4 bits
            // that must be zero. Make the lowest of them 1.
            let last = share.last_mut().expect("share");
            let index = ALPHABET.iter().position(|c| c == last).expect("base64");
            *last = ALPHABET[index | 1];
            s.args[0] = String::from_utf8(share).expect("ASCII");
        };
        assert_eq!(invalid(change), InvalidStanza::ShareEncoding);
        assert_eq!(
            invalid(|s| s.args[0] = "AAA=".to_owned()),
            InvalidStanza::ShareEncoding
        );
    }

    #[test]
    fn test_unwrap_share_that_is_not_32_bytes_is_invalid() {
        for len in [0, 31, 33] {
            assert_eq!(
                invalid(|s| s.args[0] = format::encode(&vec![9; len])),
                InvalidStanza::ShareLength,
                "{len}"
            );
        }
    }

    #[test]
    fn test_unwrap_low_order_share_is_invalid() {
        // The zero point, the point 1 of order 4, and a point of order 8.
        // Each gives the all-zero shared secret.
        let mut one = [0u8; KEY_LEN];
        one[0] = 1;
        let order_8 =
            crate::testkit::hex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800");
        for point in [&[0u8; KEY_LEN][..], &one, &order_8] {
            assert_eq!(
                invalid(|s| s.args[0] = format::encode(point)),
                InvalidStanza::LowOrderShare
            );
        }
        // The low-order check comes before the body check, as in Go.
        assert_eq!(
            invalid(|s| {
                s.args[0] = format::encode(&[0; KEY_LEN]);
                s.body.pop();
            }),
            InvalidStanza::LowOrderShare
        );
    }

    #[test]
    fn test_unwrap_body_that_is_not_32_bytes_is_invalid() {
        assert_eq!(
            invalid(|s| {
                s.body.pop();
            }),
            InvalidStanza::BodyLength
        );
        assert_eq!(invalid(|s| s.body.push(0)), InvalidStanza::BodyLength);
        assert_eq!(invalid(|s| s.body.clear()), InvalidStanza::BodyLength);
    }

    #[test]
    fn test_unwrap_changed_body_is_no_match() {
        let identity = test_identity();
        let mut stanza = stanza_for(&identity);
        stanza.body[0] ^= 1;
        assert_eq!(unwrap(&identity, &[stanza]), Err(UnwrapError::NoMatch));
    }

    /// The directory of the Go-made known answer of a wrap and of a file.
    fn known_answer(name: &str) -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/age/x25519-known")
            .join(name)
    }

    /// The bytes of a hex file of the known answer.
    fn known_hex(name: &str) -> Vec<u8> {
        let text = std::fs::read_to_string(known_answer(name)).expect("read the hex file");
        crate::testkit::hex(text.trim_end())
    }

    /// The recipient of the key `name` of `fixtures/age/keys`.
    fn fixture_recipient(name: &str) -> Recipient {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/age/keys/recipients.txt");
        let text = std::fs::read_to_string(path).expect("read recipients.txt");
        text.lines()
            .find_map(|line| line.strip_prefix(&format!("{name} ")))
            .expect("the key is in recipients.txt")
            .parse()
            .expect("the recipient parses")
    }

    /// A random source that gives `bytes` and fails if the length differs.
    fn fixed(bytes: &[u8]) -> impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error> + '_ {
        move |buf| {
            assert_eq!(buf.len(), bytes.len(), "the length of the random bytes");
            buf.copy_from_slice(bytes);
            Ok(())
        }
    }

    fn marshal(stanza: &Stanza) -> Vec<u8> {
        let mut out = Vec::new();
        stanza.marshal(&mut |b| out.extend_from_slice(b));
        out
    }

    #[test]
    fn test_wrap_fixed_ephemeral_gives_the_go_stanza() {
        let file_key = <[u8; 16]>::try_from(known_hex("file-key.hex")).expect("16 bytes");
        let ephemeral = known_hex("ephemeral.hex");
        let stanza = fixture_recipient("a")
            .wrap_with(&FileKey::new(&file_key), fixed(&ephemeral))
            .expect("wrap");
        let want = std::fs::read(known_answer("stanza.txt")).expect("read stanza.txt");
        assert_eq!(
            String::from_utf8(marshal(&stanza)).expect("ASCII"),
            String::from_utf8(want).expect("ASCII")
        );
    }

    // TestX25519RoundTrip in recipients_test.go, the wrap part.
    #[test]
    fn test_wrap_round_trips_through_the_identity() {
        use crate::Recipient as _;
        let identity = Identity::generate().expect("generate");
        let file_key = [0x3c; 16];
        let (stanzas, labels) = identity
            .to_recipient()
            .wrap(&FileKey::new(&file_key))
            .expect("wrap");
        assert!(labels.is_empty(), "an X25519 recipient has no label");
        assert_eq!(stanzas.len(), 1);
        assert_eq!(stanzas[0].tag, STANZA_TAG);
        assert_eq!(stanzas[0].body.len(), 32);
        assert_eq!(unwrap(&identity, &stanzas), Ok(file_key));
        assert_eq!(
            unwrap(&other_identity(), &stanzas),
            Err(UnwrapError::NoMatch)
        );
    }

    #[test]
    fn test_wrap_gives_a_new_share_each_time() {
        use crate::Recipient as _;
        let recipient = test_identity().to_recipient();
        let key = FileKey::new(&[1; 16]);
        let (a, _) = recipient.wrap(&key).expect("wrap");
        let (b, _) = recipient.wrap(&key).expect("wrap");
        assert_ne!(a[0].args, b[0].args);
        assert_ne!(a[0].body, b[0].body);
    }

    #[test]
    fn test_wrap_matches_the_independent_wrap() {
        let identity = test_identity();
        let ephemeral = [0x77; KEY_LEN];
        let got = identity
            .to_recipient()
            .wrap_with(&FileKey::new(&FILE_KEY), fixed(&ephemeral))
            .expect("wrap");
        assert_eq!(got, stanza_for(&identity));
    }

    #[test]
    fn test_wrap_low_order_recipient_is_refused() {
        // The zero point and the point 1 give the all-zero shared secret.
        let mut one = [0u8; KEY_LEN];
        one[0] = 1;
        for point in [[0u8; KEY_LEN], one] {
            let recipient = Recipient {
                public: PublicKey::from(point),
            };
            assert_eq!(
                recipient.wrap_with(&FileKey::new(&FILE_KEY), fixed(&[0x77; KEY_LEN])),
                Err(EncryptError::LowOrderPoint)
            );
        }
    }

    #[test]
    fn test_wrap_random_failure_is_random_error() {
        let result = test_identity()
            .to_recipient()
            .wrap_with(&FileKey::new(&FILE_KEY), |_| {
                Err(getrandom::Error::UNSUPPORTED)
            });
        assert_eq!(
            result,
            Err(EncryptError::Random(getrandom::Error::UNSUPPORTED))
        );
    }

    #[test]
    fn test_unwrap_salt_has_the_share_first() {
        // A stanza with the salt in the other sequence opens with no
        // identity. Thus the identity puts the share first.
        let identity = test_identity();
        let ephemeral = [0x77; KEY_LEN];
        let share = x25519_dalek::x25519(ephemeral, x25519_dalek::X25519_BASEPOINT_BYTES);
        let shared = x25519_dalek::x25519(ephemeral, *identity.public.as_bytes());
        let mut salt = identity.public.as_bytes().to_vec();
        salt.extend_from_slice(&share);
        let key = primitives::hkdf_sha256(Some(&salt), &shared, WRAP_INFO);
        let stanza = Stanza {
            tag: STANZA_TAG.to_owned(),
            args: vec![format::encode(&share)],
            body: crate::testkit::seal(key.expose(), &[0; 12], &FILE_KEY),
        };
        assert_eq!(unwrap(&identity, &[stanza]), Err(UnwrapError::NoMatch));
    }
}
