//! The manifest of an Envelope shard set: the fields, the MAC input, the MAC
//! and the JSON.
//!
//! The Go source is `internal/manifest`. The crate is a pure format crate:
//! fields, `macInput`, HMAC, version dispatch, and no workspace crate (D4,
//! I-4).
//!
//! Version 1 is scalar-HKDF and a frozen format: no field is ever added or
//! reinterpreted, an existing v1 manifest is never rewritten, and split still
//! writes v1 for a bare file identity with no `-recipient`. Version 2
//! ([`VERSION_PIN`]) means exactly pin-authenticated: [`MAC_SOURCE_SCALAR`]
//! is not a legal v2 source.
//!
//! v1 `macInput`: `version(u32) ‖ k(u32) ‖ n(u32) ‖ ciphertext_len(u64) ‖
//! stripe_len(u64) ‖ digests(32·n)`
//!
//! v2 `macInput`: `version(u32) ‖ mac_source(u32) ‖ mac_key_id(16) ‖ k(u32) ‖
//! n(u32) ‖ ciphertext_len(u64) ‖ stripe_len(u64) ‖ digests(32·n)`
//!
//! Each integer is big-endian. A human-readable alias for `mac_source` may
//! live in the JSON. It must never enter `macInput`.
//!
//! # This build
//!
//! This build reads and writes version 1. [`open`] refuses a v2 manifest
//! with [`Error::UnsupportedVersion`], before it calls the key source, and
//! [`seal`] refuses v2 fields. The types already have the v2 fields.
//!
//! # JSON
//!
//! [`seal`] writes the JSON by hand, in the field order of the Go struct.
//! `mac_source` and `mac_key_id` are left out when they are zero or empty.
//! Each byte field is standard base64 with padding. The body is byte for byte
//! the body of Go `json.Marshal`.
//!
//! [`open`] reads the JSON as Go `json.Unmarshal` reads it into the Go
//! struct:
//!
//! - A body that is not JSON gives the text of the Go syntax error.
//! - The members are read in the order of the text. A key matches a field by
//!   its exact name, else by the Go fold of the name, so `"K"` is `k`.
//! - The value of an unknown key is not decoded. A later value of a key
//!   replaces the earlier one. `null` keeps a number and clears a byte field.
//! - The first error of the text wins. A byte field that is not base64 gives
//!   the text of the Go base64 error.
//! - A value of the wrong JSON type, or a number that is not an integer in
//!   the range of the Go field, is [`Error::Malformed`].
//!
//! `known-differences.md` lists each body that the two readers do not treat
//! the same.
#![forbid(unsafe_code)]

mod b64;
mod error;
mod json;
mod manifest;
mod scanner;

pub use error::{Error, SyntaxError};
pub use manifest::{
    DIGEST_LEN, Fields, MAC_KEY_ID_LEN, MAC_LEN, MAC_SOURCE_PIN, MAC_SOURCE_SCALAR, MacKey,
    MacKeySource, Manifest, Opener, Sealer, VERSION, VERSION_PIN, open, seal, stripe_len,
};
