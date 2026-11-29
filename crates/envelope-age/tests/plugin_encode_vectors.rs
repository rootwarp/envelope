//! The plugin key strings against the vectors of `filippo.io/age/plugin`
//! v1.3.1 in `fixtures/plugin-encode`.
//!
//! The Go helper `TestGeneratePluginEncodeVectors` wrote the vectors, and
//! `TestPluginEncodeVectors` checks them against the library on each run.
//! Each encoding must be equal to the Go encoding byte for byte. Each parse
//! must give the Go result, or the error class of the Go error.
//!
//! One difference is known. The `bech32` crate refuses a human-readable part
//! of more than 83 characters, and Go has no limit. For such a part the Rust
//! encoder gives no string, and the Rust parser gives an encoding error.

use std::fs;
use std::path::Path;

use envelope_age::plugin::{
    encode_identity, encode_recipient, parse_identity, parse_recipient, valid_plugin_name,
};
use envelope_age::{Malformed, PluginKeyError};
use serde_json::Value;

/// The longest human-readable part that the `bech32` crate accepts.
const HRP_LIMIT: usize = 83;

fn vectors() -> Value {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/plugin-encode/vectors.json");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&text).expect("JSON")
}

fn list<'a>(vectors: &'a Value, key: &str) -> &'a [Value] {
    vectors[key].as_array().expect("a list")
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is not a string: {v}"))
}

/// Decodes lowercase hex.
fn hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// Gives the length of the human-readable part of a bech32 string.
fn hrp_len(s: &str) -> usize {
    s.rfind('1').expect("separator")
}

/// Gives the Go class of a parse error.
fn class(error: PluginKeyError) -> &'static str {
    match error {
        PluginKeyError::IdentityEncoding(_) | PluginKeyError::RecipientEncoding(_) => "encoding",
        PluginKeyError::NotIdentity | PluginKeyError::NotRecipient => "not-plugin",
        PluginKeyError::Name => "name",
    }
}

#[test]
fn test_valid_plugin_name_gives_the_go_result() {
    let vectors = vectors();
    let names = list(&vectors, "names");
    assert!(names.len() > 40, "{}", names.len());
    for v in names {
        let name = text(v, "name");
        let want = v["valid"].as_bool().expect("a bool");
        assert_eq!(valid_plugin_name(name), want, "{name:?}");
    }
}

#[test]
fn test_encoders_give_the_go_bytes() {
    let vectors = vectors();
    let cases = list(&vectors, "encode");
    let mut compared = 0;
    for v in cases {
        let (kind, name, data, want) = (
            text(v, "kind"),
            text(v, "name"),
            text(v, "data"),
            text(v, "encoding"),
        );
        let data = hex(data);
        let got = match kind {
            "identity" => encode_identity(name, &data).map(|s| s.expose().to_string()),
            "recipient" => encode_recipient(name, &data),
            other => panic!("unknown kind {other}"),
        };
        if want.is_empty() {
            assert_eq!(got, None, "{kind} {name:?}");
        } else if hrp_len(want) > HRP_LIMIT {
            assert_eq!(got, None, "{kind} {name:?}: the known difference");
        } else {
            assert_eq!(got.as_deref(), Some(want), "{kind} {name:?}");
            compared += 1;
        }
    }
    assert!(compared > 50, "{compared}");
}

#[test]
fn test_parsers_give_the_go_result() {
    let vectors = vectors();
    let cases = list(&vectors, "parse");
    let mut classes = std::collections::BTreeMap::<&str, usize>::new();
    for v in cases {
        let (kind, input, want_error) = (text(v, "kind"), text(v, "input"), text(v, "error"));
        let got = match kind {
            "identity" => parse_identity(input).map(|(name, data)| (name, data.expose().to_vec())),
            "recipient" => parse_recipient(input),
            other => panic!("unknown kind {other}"),
        };
        // The known difference: the Rust parser refuses a long part before
        // it reads the part, so the Go result does not apply.
        if input.rfind('1').is_some_and(|at| at > HRP_LIMIT) {
            let reason = Malformed::Type;
            let want = match kind {
                "identity" => PluginKeyError::IdentityEncoding(reason),
                _ => PluginKeyError::RecipientEncoding(reason),
            };
            assert_eq!(got, Err(want), "{kind} {input:?}");
            *classes.entry("long").or_default() += 1;
            continue;
        }
        if want_error.is_empty() {
            let want = (text(v, "name").to_owned(), hex(text(v, "data")));
            assert_eq!(got, Ok(want), "{kind} {input:?}");
            *classes.entry("ok").or_default() += 1;
        } else {
            let error = got.as_ref().map(|_| ()).expect_err(input);
            assert_eq!(class(*error), want_error, "{kind} {input:?}: {error:?}");
            *classes.entry(want_error).or_default() += 1;
        }
    }
    for class in ["ok", "long", "encoding", "not-plugin", "name"] {
        assert!(
            classes.get(class).copied().unwrap_or(0) > 0,
            "no case of {class}: {classes:?}"
        );
    }
}
