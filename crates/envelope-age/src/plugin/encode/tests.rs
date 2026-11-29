use super::*;
use crate::error::{Malformed, PluginKeyError};

/// The names of the Go vectors (`fixtures/plugin-encode`), with the result
/// of Go `validPluginName`.
const NAMES: &[(&str, bool)] = &[
    ("a", true),
    ("Z", true),
    ("0", true),
    ("1", true),
    ("123", true),
    ("1a1", true),
    ("envtest", true),
    ("EnvTest", true),
    ("a+b", true),
    ("a-b", true),
    ("a.b", true),
    ("a_b", true),
    ("-", true),
    (".", true),
    (
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-._",
        true,
    ),
    ("", false),
    (" ", false),
    ("a b", false),
    (" a", false),
    ("a ", false),
    ("a/b", false),
    ("a\\b", false),
    ("a:b", false),
    ("a@b", false),
    ("a,b", false),
    ("a~b", false),
    ("a=b", false),
    ("a*b", false),
    ("a#b", false),
    ("~", false),
    ("!", false),
    ("a\tb", false),
    ("a\nb", false),
    ("a\x00b", false),
    ("a\x7fb", false),
    ("\u{e9}", false),
    ("a\u{212a}b", false),
    ("\u{ff41}", false),
];

#[test]
fn test_valid_plugin_name_gives_the_go_result() {
    for &(name, want) in NAMES {
        assert_eq!(valid_plugin_name(name), want, "{name:?}");
    }
}

#[test]
fn test_encode_identity_gives_an_uppercase_string() {
    let s = encode_identity("EnvTest", &[1]).expect("valid name");
    assert!(
        s.expose().starts_with("AGE-PLUGIN-ENVTEST-1"),
        "{}",
        s.expose().as_str()
    );
    assert_eq!(s.expose().to_ascii_uppercase(), *s.expose());
    assert_eq!(
        *encode_identity("envtest", &[1])
            .expect("valid name")
            .expose(),
        *s.expose()
    );
}

#[test]
fn test_encode_recipient_gives_a_lowercase_string() {
    let s = encode_recipient("EnvTest", &[1]).expect("valid name");
    assert!(s.starts_with("age1envtest1"), "{s}");
    assert_eq!(s.to_ascii_lowercase(), s);
}

#[test]
fn test_encode_invalid_name_gives_none() {
    for &(name, valid) in NAMES {
        assert_eq!(encode_identity(name, &[1]).is_some(), valid, "{name:?}");
        assert_eq!(encode_recipient(name, &[1]).is_some(), valid, "{name:?}");
    }
}

#[test]
fn test_encode_long_name_gives_none() {
    // The bech32 crate refuses a human-readable part of more than 83
    // characters. Go encodes it.
    assert!(encode_identity(&"a".repeat(71), &[1]).is_some());
    assert!(encode_identity(&"a".repeat(72), &[1]).is_none());
    assert!(encode_recipient(&"b".repeat(79), &[1]).is_some());
    assert!(encode_recipient(&"b".repeat(80), &[1]).is_none());
}

#[test]
fn test_parse_identity_gives_the_lowercase_name_and_the_data() {
    for data in [&[][..], &[0], &[1, 2, 3], &[0xff; 100]] {
        let s = encode_identity("Env.Test_1", data).expect("valid name");
        let (name, got) = parse_identity(s.expose()).expect("parse");
        assert_eq!(name, "env.test_1");
        assert_eq!(got.expose().as_slice(), data);
    }
}

#[test]
fn test_parse_recipient_gives_the_name_and_the_data() {
    for data in [&[][..], &[0], &[1, 2, 3], &[0xff; 100]] {
        let s = encode_recipient("env.test_1", data).expect("valid name");
        assert_eq!(
            parse_recipient(&s),
            Ok(("env.test_1".to_owned(), data.to_vec()))
        );
    }
}

#[test]
fn test_parse_identity_refuses_each_class() {
    let s = encode_identity("envtest", &[1, 2, 3]).expect("valid name");
    let recipient = encode_recipient("envtest", &[1, 2, 3]).expect("valid name");
    let cases = [
        (s.expose().to_ascii_lowercase(), PluginKeyError::NotIdentity),
        (recipient, PluginKeyError::NotIdentity),
        (
            s.expose()[..s.expose().len() - 1].to_owned(),
            PluginKeyError::IdentityEncoding(Malformed::Checksum),
        ),
        (
            format!("{}q", &s.expose()[..s.expose().len() - 1]),
            PluginKeyError::IdentityEncoding(Malformed::MixedCase),
        ),
        (
            String::new(),
            PluginKeyError::IdentityEncoding(Malformed::Separator),
        ),
    ];
    for (input, want) in cases {
        assert_eq!(parse_identity(&input).map(|_| ()), Err(want), "{input}");
    }
}

#[test]
fn test_parse_recipient_refuses_each_class() {
    let s = encode_recipient("envtest", &[1, 2, 3]).expect("valid name");
    let identity = encode_identity("envtest", &[1, 2, 3]).expect("valid name");
    let cases = [
        (s.to_ascii_uppercase(), PluginKeyError::NotRecipient),
        (identity.expose().to_string(), PluginKeyError::NotRecipient),
        (
            s[..s.len() - 1].to_owned(),
            PluginKeyError::RecipientEncoding(Malformed::Checksum),
        ),
        (
            "age1envtest".to_owned(),
            PluginKeyError::RecipientEncoding(Malformed::Checksum),
        ),
    ];
    for (input, want) in cases {
        assert_eq!(parse_recipient(&input).map(|_| ()), Err(want), "{input}");
    }
}

#[test]
fn test_parse_invalid_name_is_refused() {
    // The plugin encoders refuse these names, so the test makes the strings
    // with the bech32 helper of the crate tests.
    use crate::bech::tests::{groups, with_checksum};
    let data = groups("qypqx");
    for hrp in ["AGE-PLUGIN-", "AGE-PLUGIN--", "AGE-PLUGIN-A/B-"] {
        let s = with_checksum(hrp, &data);
        assert_eq!(
            parse_identity(&s).map(|_| ()),
            Err(PluginKeyError::Name),
            "{s}"
        );
    }
    for hrp in ["AGE-PLUGIN-ENVTEST", "AGE-PLUGINENVTEST-", "AGE-OTHER-X-"] {
        let s = with_checksum(hrp, &data);
        assert_eq!(
            parse_identity(&s).map(|_| ()),
            Err(PluginKeyError::NotIdentity),
            "{s}"
        );
    }
    for hrp in ["age1", "age1a/b", "age1a~b"] {
        let s = with_checksum(hrp, &data);
        assert_eq!(
            parse_recipient(&s).map(|_| ()),
            Err(PluginKeyError::Name),
            "{s}"
        );
    }
    for hrp in ["age", "age2envtest"] {
        let s = with_checksum(hrp, &data);
        assert_eq!(
            parse_recipient(&s).map(|_| ()),
            Err(PluginKeyError::NotRecipient),
            "{s}"
        );
    }
}

#[test]
fn test_parse_error_holds_no_input() {
    let marker = "MARKERNAME";
    let identity = encode_identity(marker, &[1]).expect("valid name");
    let recipient = encode_recipient(marker, &[1]).expect("valid name");
    let inputs = [
        identity.expose().to_ascii_lowercase(),
        identity.expose()[..identity.expose().len() - 1].to_owned(),
        recipient.to_ascii_uppercase(),
        recipient[..recipient.len() - 1].to_owned(),
    ];
    for input in inputs {
        let errors = [
            parse_identity(&input).map(|_| ()),
            parse_recipient(&input).map(|_| ()),
        ];
        for error in errors.into_iter().filter_map(Result::err) {
            for text in [error.to_string(), format!("{error:?}")] {
                assert!(!text.to_ascii_uppercase().contains(marker), "{text}");
            }
        }
    }
}

#[test]
fn test_debug_of_an_encoded_identity_shows_no_part_of_it() {
    let data: Vec<u8> = (0x40..0x60).collect();
    let identity = encode_identity("envtest", &data);
    let line = encode_identity("envtest", &data).expect("valid name");
    for text in [format!("{identity:?}"), format!("{identity:#?}")] {
        assert!(text.contains("REDACTED"), "no redacted text");
        // The human-readable part is public. The data part is the secret.
        let secret = &line.expose().as_bytes()["AGE-PLUGIN-ENVTEST-1".len()..];
        crate::secret::tests::assert_hides(&text, secret);
        crate::secret::tests::assert_hides(&text, &data);
    }
}

#[test]
fn test_debug_of_parsed_identity_data_shows_no_part_of_it() {
    let data: Vec<u8> = (0x40..0x60).collect();
    let line = encode_identity("envtest", &data).expect("valid name");
    let parsed = parse_identity(line.expose());
    for text in [format!("{parsed:?}"), format!("{parsed:#?}")] {
        assert!(text.contains("envtest"), "the name is public: {text}");
        assert!(text.contains("REDACTED"), "no redacted text");
        crate::secret::tests::assert_hides(&text, &data);
    }
}
