//! The wrapper of each secret value of the workspace.
//!
//! A [`Secret`] holds a value that must not go to an output (I-17): a file
//! key, an identity string, a scalar, a seed, a MAC key or a plaintext. The
//! wrapper does these things:
//!
//! - It clears the value when it is dropped (AD-6).
//! - Its `Debug` output is the fixed text `Secret([REDACTED])`. Thus a
//!   `{:?}` in a log, an `expect`, a `panic!` or an `assert_eq!` shows no
//!   part of the value, and a type that derives `Debug` can hold it.
//! - It has no `Display`, no `Clone`, no `PartialEq`, no `Deref` and no
//!   `AsRef`. Only [`Secret::expose`] and [`Secret::expose_mut`] give the
//!   value, so a reader can find each place that reads it.
//!
//! The clippy configuration of the workspace (`clippy.toml`) refuses the
//! wrapper type of the `zeroize` crate, because its `Debug` output shows
//! the value. Rule R7 of `scripts/check-rust-discipline.sh` refuses its
//! name in each source file.

use core::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

/// A secret value that is cleared on drop and that never prints.
///
/// ```
/// use envelope_age::Secret;
///
/// let line = Secret::new(String::from("AGE-PLUGIN-EXAMPLE-1QYQSZQGP"));
/// assert_eq!(format!("{line:?}"), "Secret([REDACTED])");
/// assert!(line.expose().starts_with("AGE-"));
/// ```
///
/// The type has no `Display`, so `{}` does not compile:
///
/// ```compile_fail
/// let line = envelope_age::Secret::new(String::from("secret"));
/// let _ = format!("{line}");
/// ```
///
/// The type has no `Clone`. A copy of the value is explicit:
///
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<envelope_age::Secret<Vec<u8>>>();
/// ```
///
/// The type has no `Deref`, so a method of the value needs
/// [`Secret::expose`]:
///
/// ```compile_fail
/// let line = envelope_age::Secret::new(String::from("secret"));
/// let _ = line.len();
/// ```
pub struct Secret<T: Zeroize>(T);

impl<T: Zeroize> Secret<T> {
    /// Wraps `value`. The wrapper clears it when it is dropped.
    pub fn new(value: T) -> Secret<T> {
        Secret(value)
    }

    /// Gives the secret value. Each caller of this function reads the
    /// secret, so it must not put the value in an output.
    pub fn expose(&self) -> &T {
        &self.0
    }

    /// Gives the secret value for a change in place, for example to fill a
    /// buffer.
    pub fn expose_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T: Zeroize> Drop for Secret<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<T: Zeroize> Zeroize for Secret<T> {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<T: Zeroize> ZeroizeOnDrop for Secret<T> {}

impl<T: Zeroize> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([REDACTED])")
    }
}

/// Moves the bytes of `buf` into a new buffer of `capacity` bytes or more,
/// and gives the old buffer. The function clears the bytes of the old
/// buffer first, so the caller can drop it.
///
/// A `Vec` that grows past its capacity releases its old block with no
/// clear. A buffer that can hold a secret grows with this function, so no
/// copy of the secret stays in released memory.
pub(crate) fn regrow(buf: &mut Vec<u8>, capacity: usize) -> Vec<u8> {
    #[cfg(test)]
    REGROWS.with(|count| count.set(count.get() + 1));
    let mut grown = Vec::with_capacity(capacity.max(buf.len()));
    grown.extend_from_slice(buf);
    let mut old = core::mem::replace(buf, grown);
    old.as_mut_slice().zeroize();
    old
}

// The number of calls of `regrow` on this thread, for the tests that prove
// that a buffer of a secret grows through it.
#[cfg(test)]
thread_local! {
    static REGROWS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// The number of calls of [`regrow`] on this thread.
#[cfg(test)]
pub(crate) fn regrows() -> usize {
    REGROWS.with(core::cell::Cell::get)
}

/// Appends `bytes` to `buf`. If `buf` has no room, the bytes move to a
/// buffer of two times the capacity, or of the full length if that is
/// larger, and the old buffer is cleared before it is released.
pub(crate) fn extend_wiped(buf: &mut Vec<u8>, bytes: &[u8]) {
    let need = buf.len().saturating_add(bytes.len());
    if need > buf.capacity() {
        drop(regrow(buf, need.max(buf.capacity().saturating_mul(2))));
    }
    buf.extend_from_slice(bytes);
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The `Debug` text of each secret.
    const REDACTED: &str = "Secret([REDACTED])";

    /// Asserts that `text` holds no part of `secret`: no window of eight
    /// characters of the text of the secret, and no form of its bytes in
    /// decimal, hex or base64.
    pub(crate) fn assert_hides(text: &str, secret: &[u8]) {
        let mut forms = vec![
            format!("{secret:?}"),
            secret.iter().map(|b| format!("{b:02x}")).collect(),
            secret.iter().map(|b| format!("{b:02X}")).collect(),
            base64_std(secret),
        ];
        if let Ok(s) = core::str::from_utf8(secret) {
            forms.push(s.to_owned());
        }
        for form in forms.iter().filter(|form| !form.is_empty()) {
            let chars: Vec<char> = form.chars().collect();
            let width = chars.len().min(8);
            for window in chars.windows(width) {
                let part: String = window.iter().collect();
                assert!(!text.contains(&part), "the text holds a part of the secret");
            }
        }
    }

    /// Gives the standard base64 of `bytes`, with no padding.
    fn base64_std(bytes: &[u8]) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(bytes)
    }

    #[test]
    fn test_debug_of_a_secret_string_is_redacted() {
        let line = "AGE-PLUGIN-ENVTEST-1QYQSZQGPQYQSZQGPQYQSZQGPQYQSZQ";
        let secret = Secret::new(line.to_owned());
        for text in [format!("{secret:?}"), format!("{secret:#?}")] {
            assert_eq!(text, REDACTED);
            assert_hides(&text, line.as_bytes());
        }
    }

    #[test]
    fn test_debug_of_secret_bytes_is_redacted() {
        let bytes: Vec<u8> = (0x10..0x30).collect();
        let secret = Secret::new(bytes.clone());
        for text in [format!("{secret:?}"), format!("{secret:#?}")] {
            assert_eq!(text, REDACTED);
            assert_hides(&text, &bytes);
        }
    }

    #[test]
    fn test_debug_of_a_struct_that_derives_debug_is_redacted() {
        #[derive(Debug)]
        #[expect(dead_code, reason = "only the Debug output is read")]
        struct Holder {
            key: Secret<[u8; 4]>,
        }
        let holder = Holder {
            key: Secret::new([0xde, 0xad, 0xbe, 0xef]),
        };
        let text = format!("{holder:#?}");
        assert!(text.contains(REDACTED), "{text}");
        assert_hides(&text, &[0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn test_assert_hides_finds_each_form() {
        let secret = [0xde, 0xad, 0xbe, 0xef];
        for text in [
            format!("{secret:?}"),
            "deadbeef".to_owned(),
            "DEADBEEF".to_owned(),
            base64_std(&secret),
            "Secret(\"AGE-PLUGIN-X\")".to_owned(),
        ] {
            let bytes: &[u8] = if text.contains("AGE") {
                b"AGE-PLUGIN-X"
            } else {
                &secret
            };
            let result = std::panic::catch_unwind(|| assert_hides(&text, bytes));
            assert!(result.is_err(), "no failure for {text}");
        }
    }

    #[test]
    fn test_expose_gives_the_value_and_expose_mut_changes_it() {
        let mut secret = Secret::new(vec![1u8, 2]);
        secret.expose_mut().push(3);
        assert_eq!(secret.expose(), &[1, 2, 3]);
    }

    /// A value that records its clear, because the memory of a dropped
    /// value cannot be read in safe code.
    struct Probe<'a>(&'a core::cell::Cell<bool>);

    impl Zeroize for Probe<'_> {
        fn zeroize(&mut self) {
            self.0.set(true);
        }
    }

    #[test]
    fn test_drop_clears_the_value() {
        let cleared = core::cell::Cell::new(false);
        let secret = Secret::new(Probe(&cleared));
        assert!(!cleared.get());
        drop(secret);
        assert!(cleared.get(), "the drop did not clear the value");
    }

    #[test]
    fn test_zeroize_clears_the_value() {
        let cleared = core::cell::Cell::new(false);
        let mut secret = Secret::new(Probe(&cleared));
        secret.zeroize();
        assert!(cleared.get(), "zeroize did not clear the value");

        let mut bytes = Secret::new(vec![7u8; 4]);
        bytes.zeroize();
        assert!(bytes.expose().is_empty(), "the bytes stay");
    }

    #[test]
    fn test_regrow_moves_the_bytes_and_clears_the_old_buffer() {
        let mut buf = Vec::with_capacity(4);
        buf.extend_from_slice(b"key!");
        let old = regrow(&mut buf, 16);
        assert_eq!(buf, b"key!");
        assert!(buf.capacity() >= 16);
        assert_eq!(old.len(), 4, "the old buffer keeps its length");
        assert!(old.iter().all(|&b| b == 0), "the old buffer is not clear");
    }

    #[test]
    fn test_extend_wiped_appends_and_grows_to_the_full_length() {
        let mut buf = Vec::with_capacity(4);
        extend_wiped(&mut buf, b"ab");
        assert_eq!(buf.capacity(), 4, "no growth while there is room");
        extend_wiped(&mut buf, b"cd");
        assert_eq!(buf.capacity(), 4, "no growth at the exact capacity");
        extend_wiped(&mut buf, b"e");
        assert_eq!(buf, b"abcde");
        assert!(buf.capacity() >= 8, "the capacity doubles");
        extend_wiped(&mut buf, &[b'f'; 40]);
        assert_eq!(buf.len(), 45);
        assert!(buf.capacity() >= 45, "the capacity holds the full length");
    }

    #[test]
    fn test_secret_clears_on_drop_for_a_holder() {
        fn clears_on_drop<T: ZeroizeOnDrop>() {}
        clears_on_drop::<Secret<String>>();
        clears_on_drop::<Secret<Vec<u8>>>();
        clears_on_drop::<Secret<[u8; 32]>>();
    }
}
