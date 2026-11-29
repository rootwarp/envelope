//! The diagnosis texts and classes. The texts of the Go binary are copied
//! here as literals, with the Go file and line of each one.

use std::path::PathBuf;

use super::*;

/// The Go texts of each diagnosis, as the Go binary prints them for a
/// plugin `envtest`, `envgarbage` or `nosuch` and the `-identity` path
/// `id.txt`.
#[test]
fn test_each_diagnosis_text_is_the_go_text() {
    let failed = |source: Option<&str>| Error::PluginFailed {
        name: "envtest".to_owned(),
        source: source.map(PathBuf::from),
        line: "envtest plugin: no card present".to_owned(),
    };
    let cases = [
        (
            Error::PluginNotInstalled {
                name: "nosuch".to_owned(),
            },
            // legacy/internal/key/diagnose.go:22 and diagnose.go:61-62.
            "age plugin binary is not installed: age-plugin-nosuch is not installed; install it \
             with Homebrew, Nix, your distro package, or cargo install",
        ),
        (
            Error::PluginProtocol {
                name: "envgarbage".to_owned(),
            },
            // legacy/internal/key/diagnose.go:24 and diagnose.go:72.
            "age plugin protocol error: age-plugin-envgarbage",
        ),
        (
            failed(Some("id.txt")),
            // legacy/internal/key/diagnose.go:23 and diagnose.go:80. The
            // line after the path is the error of filippo.io/age
            // plugin/client.go:227 and :294.
            "age plugin failed: age-plugin-envtest (id.txt): envtest plugin: no card present",
        ),
        (
            failed(None),
            // legacy/internal/key/diagnose.go:82.
            "age plugin failed: age-plugin-envtest: envtest plugin: no card present",
        ),
        (
            Error::PluginNoMatch {
                name: "envtest".to_owned(),
            },
            // filippo.io/age age.go:77, with the prefix of plugin/client.go:227.
            "envtest plugin: incorrect identity for recipient block",
        ),
    ];
    for (error, want) in cases {
        assert_eq!(error.to_string(), want, "{error:?}");
        assert!(std::error::Error::source(&error).is_none());
    }
}

/// The diagnosis of `failure` for a plugin identity with the source
/// `id.txt`.
fn classified(failure: &PluginError) -> Error {
    let identity = Identity::plugin(
        "envtest".to_owned(),
        envelope_age::Secret::new("AGE-PLUGIN-ENVTEST-1Q".to_owned()),
    )
    .with_source(std::path::Path::new("id.txt"));
    classify(failure, "envtest".to_owned(), &identity)
}

// Go diagnose: the not-found class gives the install text. Go
// pluginProtocol: the texts of the client give the protocol class, also
// in the body of an error stanza. Each other error is a failure with its
// line.
#[test]
fn test_classify_follows_the_go_rules() {
    let cases = [
        (
            PluginClass::NotFound,
            "couldn't start plugin: \"envtest\" plugin not found",
            "age plugin binary is not installed: age-plugin-envtest is not installed; install it \
             with Homebrew, Nix, your distro package, or cargo install",
        ),
        (
            PluginClass::Protocol,
            "couldn't start plugin: exec: \"age-plugin-envtest\": cannot run executable found \
             relative to current directory",
            "age plugin protocol error: age-plugin-envtest",
        ),
        (
            PluginClass::Protocol,
            "failed to read line: EOF",
            "age plugin protocol error: age-plugin-envtest",
        ),
        (
            PluginClass::Protocol,
            "failed to read line: unexpected EOF",
            "age plugin protocol error: age-plugin-envtest",
        ),
        (
            PluginClass::Protocol,
            "malformed stanza opening line",
            "age plugin protocol error: age-plugin-envtest",
        ),
        (
            PluginClass::Failed,
            "the card said: failed to read line",
            "age plugin protocol error: age-plugin-envtest",
        ),
        (
            PluginClass::Failed,
            "malformed file-key stanza: invalid index",
            "age plugin failed: age-plugin-envtest (id.txt): envtest plugin: malformed file-key \
             stanza: invalid index",
        ),
        (
            PluginClass::Protocol,
            "broken pipe",
            "age plugin failed: age-plugin-envtest (id.txt): envtest plugin: broken pipe",
        ),
        (
            PluginClass::Failed,
            "no card present",
            "age plugin failed: age-plugin-envtest (id.txt): envtest plugin: no card present",
        ),
    ];
    for (class, text, want) in cases {
        let failure = PluginError::new(class, "envtest", text);
        assert_eq!(classified(&failure).to_string(), want, "{class:?} {text}");
    }
}

// The line of a failure is the one line of the plugin error: the first
// line, of 240 bytes or less.
#[test]
fn test_failed_diagnosis_keeps_one_line_of_240_bytes() {
    let long = format!("{}\nsecond line", "x".repeat(400));
    let failure = PluginError::new(PluginClass::Failed, "envtest", &long);
    let Error::PluginFailed { line, .. } = classified(&failure) else {
        panic!("a failure");
    };
    assert_eq!(line.len(), 240);
    assert!(line.starts_with("envtest plugin: xxx"));
    assert!(!line.contains('\n'));
}

// Go pluginProtocol reads the full text of the error: a text of the client
// on the second line of an error stanza, or after byte 240, gives the
// protocol class. The one line has no such text.
#[test]
fn test_protocol_text_after_the_line_is_a_protocol_failure() {
    let late = format!("{}malformed stanza", "x".repeat(300));
    for text in ["card error\nfailed to read line", late.as_str()] {
        let failure = PluginError::new(PluginClass::Failed, "envtest", text);
        assert!(!failure.line().contains("failed to read line"));
        assert!(!failure.line().contains("malformed stanza"));
        assert_eq!(
            classified(&failure).to_string(),
            "age plugin protocol error: age-plugin-envtest",
            "{text}"
        );
    }
}
