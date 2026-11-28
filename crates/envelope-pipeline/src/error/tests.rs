//! The Go texts of the errors of the pipeline.

use std::io;

use super::*;

fn os(op: &'static str, path: &str, errno: i32) -> OsError {
    OsError::new(op, path, io::Error::from_raw_os_error(errno))
}

#[test]
fn test_error_texts_are_the_go_texts() {
    let cases: Vec<(Error, &str)> = vec![
        (
            Error::NoInDirectory,
            "at least one -in directory is required",
        ),
        (
            Error::PartialExists("o.partial".into()),
            "a .partial file from a previous run is present: o.partial",
        ),
        (
            Error::NoManifest("manifest.age".into()),
            "no manifest.age in the shard directory: manifest.age",
        ),
        (
            Error::ManifestNotRegular("s/manifest.age".into()),
            "manifest.age is not a regular file: s/manifest.age",
        ),
        (
            Error::ManifestTooLarge("s/manifest.age".into()),
            "manifest.age exceeds size limit: s/manifest.age",
        ),
        (
            Error::File(os("open", "s/manifest.age", 13)),
            "open s/manifest.age: permission denied",
        ),
        (
            Error::Manifest {
                error: envelope_manifest::Error::MacMismatch,
                path: "manifest.age".into(),
            },
            "manifest MAC mismatch: manifest.age",
        ),
        (
            Error::Manifest {
                error: envelope_manifest::Error::other(envelope_key::Error::Joined(vec![
                    envelope_key::Error::Crypt(envelope_crypt::Error::WrongIdentity),
                ])),
                path: "id.txt".into(),
            },
            "no identity matched the file: id.txt",
        ),
        (
            Error::Erasure(envelope_erasure::Error::TooFewShards { need: 3, have: 2 }),
            "need at least 3 usable shards, have 2",
        ),
        (
            Error::StaleManifest { n: 5, need: 3 },
            "0 of 5 shards matched the manifest \u{2014} the manifest may not belong to this \
             shard set.: need at least 3 usable shards, have 0: no shard matched the manifest",
        ),
        (Error::Canceled, "context canceled"),
        (
            Error::Damaged,
            "shard set is damaged: at least one shard failed its digest",
        ),
        (
            Error::CreatePartial(os("open", "o.partial", 17)),
            "create o.partial: open o.partial: file exists",
        ),
        (
            Error::Payload(Box::new(Error::Canceled)),
            "payload: context canceled",
        ),
        (
            Error::Payload(Box::new(Error::Key(envelope_key::Error::Joined(vec![
                envelope_key::Error::Crypt(envelope_crypt::Error::MalformedAge),
            ])))),
            "payload: malformed age file",
        ),
        (
            Error::SyncPartial(os("sync", "o.partial", 5)),
            "sync o.partial: sync o.partial: input/output error",
        ),
        (
            Error::DirSync {
                out: "o".into(),
                error: envelope_filetxn::Error::Os(os("sync", ".", 5)),
            },
            "output written but directory could not be synced: o: sync .: input/output error",
        ),
        (
            Error::Rename {
                out: "o".into(),
                error: envelope_filetxn::Error::Os(OsError::link(
                    "rename",
                    "o.partial",
                    "o",
                    io::Error::from_raw_os_error(17),
                )),
            },
            "rename onto o: rename o.partial o: file exists",
        ),
        (
            Error::Abort {
                error: Box::new(Error::Canceled),
                abort: envelope_filetxn::Error::NotOwned,
            },
            "context canceled\ncommit source was not created by this transaction",
        ),
        // The texts of internal/pipeline/inset.go.
        (
            Error::InDir(os("stat", "b", 2)),
            "-in b: stat b: no such file or directory",
        ),
        (
            Error::InDir(os("open", "b", 13)),
            "-in b: open b: permission denied",
        ),
        (
            Error::InDirNotDirectory("b/f".into()),
            "-in b/f: not a directory",
        ),
        (
            Error::NoManifestSearched(vec!["a/manifest.age".into(), "b/manifest.age".into()]),
            "no manifest.age in the shard directory: searched a/manifest.age, b/manifest.age",
        ),
        (
            Error::ConflictingManifests {
                first: "a/manifest.age".into(),
                second: "b/manifest.age".into(),
                mixed: false,
            },
            "conflicting manifests: a/manifest.age and b/manifest.age describe different shard sets",
        ),
        (
            Error::ConflictingManifests {
                first: "a/manifest.age".into(),
                second: "b/manifest.age".into(),
                mixed: true,
            },
            "conflicting manifests: a/manifest.age and b/manifest.age: these directories hold \
             manifests from different splits",
        ),
    ];
    for (error, want) in cases {
        assert_eq!(error.to_string(), want, "{error:?}");
        assert_eq!(error.render(), want.as_bytes(), "{error:?}");
    }
}

// A hybrid recipient string gives the error of envelope-key. Its text is the
// text of the feature that is not built yet, as for a hybrid identity.
#[test]
fn test_hybrid_recipient_text_is_the_text_of_the_feature() {
    assert_eq!(
        Error::Key(envelope_key::Error::HybridKeys).render(),
        Error::NotBuilt(Feature::HybridKeys).render()
    );
}

// The texts of the errors of the bundle phase that are not Go errors, and
// the Go texts of the pin prefix and of ErrNoLocalRecipient.
#[test]
fn test_texts_of_the_bundle_errors() {
    let plugin = || {
        envelope_key::Error::BadRecipient(envelope_key::BadRecipient::Plugin(
            "age1envfixture1qy94xp7l".to_owned(),
        ))
    };
    let recorded = Error::RecordedPluginRecipient(plugin());
    assert_eq!(
        recorded.to_string(),
        "the identity bundle records a recipient that this build cannot encrypt to; give \
         native recipients with -recipient: not an age recipient: \"age1envfixture1qy94xp7l\": \
         this build has no plugin support (use envelope-legacy)"
    );
    assert!(!recorded.is_bad_recipient(), "a usage error");
    assert!(std::error::Error::source(&recorded).is_some());
    let pin = Error::Pin(envelope_key::Error::NoPluginSupport);
    assert_eq!(
        pin.to_string(),
        "identity bundle pin: plugin identity cannot decrypt: this build has no plugin \
         support (use envelope-legacy)"
    );
    assert!(std::error::Error::source(&pin).is_some());
    assert_eq!(
        Error::NoLocalRecipient.to_string(),
        "plugin identity has no local recipient string: record it with envelope bind, or get \
         it from the plugin's own listing"
    );
    assert!(std::error::Error::source(&Error::NoLocalRecipient).is_none());
}

// Go errors.Is(err, ErrBadRecipient): only the recipient error of
// envelope-key, also as a member of a joined error, is the sentinel.
#[test]
fn test_is_bad_recipient() {
    let bad =
        || envelope_key::Error::BadRecipient(envelope_key::BadRecipient::Malformed(b"x".to_vec()));
    assert!(Error::Key(bad()).is_bad_recipient());
    assert!(
        Error::Key(envelope_key::Error::Joined(vec![
            envelope_key::Error::NoPin,
            bad()
        ]))
        .is_bad_recipient()
    );
    for other in [
        Error::Key(envelope_key::Error::HybridKeys),
        Error::Key(envelope_key::Error::NoPin),
        Error::NotBuilt(Feature::HybridKeys),
        Error::Canceled,
    ] {
        assert!(!other.is_bad_recipient(), "{other:?}");
    }
}

#[test]
fn test_error_sources() {
    assert!(std::error::Error::source(&Error::Canceled).is_none());
    assert!(std::error::Error::source(&Error::Damaged).is_none());
    assert!(std::error::Error::source(&Error::PartialExists("p".into())).is_none());
    assert!(std::error::Error::source(&Error::File(os("open", "p", 2))).is_some());
    assert!(std::error::Error::source(&Error::Payload(Box::new(Error::Canceled))).is_some());
    assert!(
        std::error::Error::source(&Error::Erasure(envelope_erasure::Error::InvalidK)).is_some()
    );
}

#[test]
fn test_path_bytes_are_kept() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let path = PathBuf::from(OsStr::from_bytes(b"d\xff/manifest.age"));
    assert_eq!(
        Error::NoManifest(path.clone()).render(),
        b"no manifest.age in the shard directory: d\xff/manifest.age"
    );
    assert_eq!(
        Error::NoManifestSearched(vec![path.clone(), "b".into()]).render(),
        b"no manifest.age in the shard directory: searched d\xff/manifest.age, b"
    );
    assert_eq!(
        Error::ConflictingManifests {
            first: path.clone(),
            second: "b".into(),
            mixed: false
        }
        .render(),
        b"conflicting manifests: d\xff/manifest.age and b describe different shard sets"
    );
    assert_eq!(
        Error::InDirNotDirectory(path).render(),
        b"-in d\xff/manifest.age: not a directory"
    );
}
