//! The age v1 format of Envelope: X25519, hybrid keys and one HPKE suite.
//!
//! The crate will read and write the age v1 format that Envelope uses:
//!
//! - X25519 recipients and identities, and their bech32 key strings.
//! - The header, the header MAC and the payload stream.
//! - Hybrid `mlkem768x25519` recipients and identities, with HPKE base mode
//!   for one suite.
//!
//! The crate writes format code only (AD-2). Each primitive comes from a
//! crate: `x25519-dalek` for the curve, `bech32` for the checksum of the key
//! strings, and `getrandom` for each random byte (AD-15). Only this crate of
//! the workspace depends on a cipher, a curve or a KEM crate.
//!
//! The crate does not support scrypt, SSH keys, ASCII armor or plugins.
//!
//! # Contents
//!
//! The [`x25519`] module has the X25519 key types and their strings. The
//! file format comes later.
//!
//! # Secrets
//!
//! A type that holds a secret has no `Clone`, and its `Debug` output shows
//! no content. Its memory is cleared when it is dropped (AD-6). No error
//! text holds a part of an input string, because an identity string is a
//! secret (I-17).
#![forbid(unsafe_code)]

mod bech;
mod error;
pub mod x25519;

pub use error::{KeyError, Malformed};
