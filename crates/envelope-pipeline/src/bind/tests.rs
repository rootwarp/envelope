//! The stub of `bind`: each mode gives the text of the feature, and no
//! file changes.

use std::ffi::OsString;
use std::fs;

use super::*;
use crate::tests::kit::TempDir;
use crate::{Cancel, Session};

#[test]
fn test_bind_each_mode_is_not_built_yet_and_makes_no_file() {
    let dir = TempDir::new();
    let bundle = dir.join("bundle.txt");
    fs::write(&bundle, b"bundle bytes\n").expect("write the bundle");
    let modes = [
        BindMode::Create {
            identity_paths: vec![dir.join("id.txt")],
            recipients: vec![OsString::from("age1x")],
            out_path: dir.join("out.txt"),
        },
        BindMode::AddRecipient {
            bundle_path: bundle.clone(),
            recipients: vec![OsString::from("age1x")],
        },
        BindMode::ReplaceIdentity {
            bundle_path: bundle.clone(),
            identity_paths: vec![dir.join("id.txt")],
        },
    ];
    for mode in modes {
        let mut status = Vec::new();
        let error = Session::new(Cancel::default())
            .bind(&BindOptions { mode: mode.clone() }, &mut status)
            .expect_err("bind is a stub");
        assert!(matches!(error, Error::NotBuilt(Feature::Bind)), "{mode:?}");
        assert_eq!(error.to_string(), "bind is not built yet");
        assert!(status.is_empty(), "{mode:?}");
        assert!(!dir.join("out.txt").exists(), "{mode:?}: bind made -out");
        assert_eq!(fs::read(&bundle).expect("read"), b"bundle bytes\n");
    }
}
