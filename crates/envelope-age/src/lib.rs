//! The age v1 format of Envelope: X25519, hybrid keys and one HPKE suite.
//!
//! The crate reads and writes the age v1 format that Envelope uses:
//!
//! - X25519 recipients and identities, and their bech32 key strings.
//!   [`decode_hrp`] gives the human-readable part of a bech32 string, so
//!   that a caller can find the class of a recipient string.
//! - The header, the header MAC and the payload stream.
//! - Hybrid `mlkem768x25519` recipients and identities, and their bech32 key
//!   strings. The private module `hpke` has their HPKE base mode for one
//!   suite.
//! - The stanza channel of the age plugin protocol, the plugin key strings,
//!   the interface to a plugin process, and the plugin recipient
//!   ([`plugin`]).
//!
//! The crate writes format code only (AD-2). Each primitive comes from a
//! crate: `x25519-dalek` for the curve, `chacha20poly1305` for the AEAD,
//! `hkdf`, `hmac` and `sha2` for the key derivation and the header MAC,
//! `ml-kem` for the post-quantum KEM, `sha3` and `shake` for the hashes of
//! the hybrid KEM, `base64` for the header encoding, `bech32` for the
//! checksum of the key strings, and `getrandom` for each random byte
//! (AD-15). Only this crate of the workspace depends on a cipher, a curve
//! or a KEM crate.
//!
//! # Encryption
//!
//! Encryption has two steps. [`seal_header`] makes a new file key, wraps it
//! for each [`Recipient`] and seals the header with the header MAC. Then
//! the caller knows the length of the file before the payload starts:
//! [`SealedHeader::len`] is the length of the header, and
//! [`SealedHeader::ciphertext_len`] is the length of the full file for a
//! plaintext length. [`SealedHeader::into_writer`] writes the header and the
//! payload nonce, and gives the [`StreamWriter`] of the payload.
//!
//! `seal_header` refuses a list of recipients whose sorted label sets are
//! not all equal, with the Go error text. An X25519 recipient has no label.
//! A hybrid recipient has the label `postquantum`. The stanzas are in the
//! sequence of the recipients.
//!
//! **The writer contract: no `finish`, no valid file.** Only
//! [`StreamWriter::finish`] and [`StreamWriter::finish_from`] write the last
//! chunk. A writer that is dropped with no call to them leaves a payload
//! with no last chunk, and that payload fails to decrypt. This is the
//! contract of `Close` of the Go writer.
//!
//! With a `Vec<u8>` destination, [`StreamWriter::finish_from`] reads the
//! plaintext into the spare capacity of the vector and seals each chunk in
//! place. If the capacity is the ciphertext length, the vector does not
//! reallocate:
//!
//! ```
//! use std::io::Read;
//!
//! use envelope_age::{decrypt, seal_header, x25519};
//!
//! let identity = x25519::Identity::generate()?;
//! let recipient = identity.to_recipient();
//! let plaintext = b"the payload";
//! let sealed = seal_header(&[&recipient])?;
//! let len = sealed.ciphertext_len(plaintext.len() as u64);
//! let buffer = Vec::with_capacity(len.try_into()?);
//! let file = sealed.into_writer(buffer)?.finish_from(&plaintext[..])?;
//! assert_eq!(file.len() as u64, len);
//!
//! let mut out = Vec::new();
//! decrypt(&file[..], &identity)?.read_to_end(&mut out)?;
//! assert_eq!(out, plaintext);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Decryption
//!
//! [`decrypt`] reads a binary age v1 file with exactly one [`Identity`]
//! (AD-3). The caller tries the next identity when the result is
//! [`DecryptError::NoMatch`]. The reader supports:
//!
//! - The header of the specification, with a strict parser. A stanza of a
//!   type that the identity does not know is kept and given to the identity.
//! - X25519 stanzas, with [`x25519::Identity`].
//! - `mlkem768x25519` stanzas, with [`hybrid::Identity`].
//! - The header MAC: HMAC-SHA256 with a key from HKDF-SHA256 of the file key
//!   and the info `header`. The comparison takes the same time for each MAC.
//! - The payload: a 16-byte nonce, then ChaCha20-Poly1305 chunks of 64 KiB
//!   with a counter nonce and a last-chunk flag. The payload key is
//!   HKDF-SHA256 of the file key with the nonce as the salt and the info
//!   `payload`.
//!
//! The reader refuses these forms of the header, as `filippo.io/age` v1.3.1
//! does ([`HeaderError`]):
//!
//! - A version line that is not `age-encryption.org/v1`, also with CRLF.
//! - A stanza line with no type, an empty argument, or a byte outside the
//!   range 33 to 126.
//! - A body that is not canonical base64 with no padding, a body line of
//!   more than 64 columns, and a full last line with no short line after it.
//! - A MAC line that is not `---`, one space and the base64 of 32 bytes.
//! - A header that stops before the MAC line, or a payload with no full
//!   nonce.
//!
//! The reader refuses these headers by design, with the class of the age
//! specification. The Go library with no passphrase gives a different class:
//!
//! - A header with no stanza is a header failure. Go gives no match.
//! - A header with only an scrypt stanza is a header failure. Go gives no
//!   match.
//! - A header with an scrypt stanza and an X25519 stanza for the identity is
//!   a header failure. Go decrypts the file.
//!
//! The specification requires one or more stanzas, and it refuses an scrypt
//! stanza for a reader with no passphrase. Envelope has no passphrase. No
//! Go-written set has such a header: `age.Encrypt` refuses a list of no
//! recipients, the Go binary has no passphrase path, and the random label of
//! an scrypt recipient stops a mix with other recipients. The file
//! `known-differences.md` gives the Go and the Rust results of `restore`.
//!
//! The crate does not support ASCII armor, scrypt, SSH keys or `age1tag`.
//!
//! The [`StreamReader`] gives no byte of a chunk before the tag of that
//! chunk is verified (I-1). It refuses a payload with no last chunk, an
//! empty last chunk that is not the first chunk, and bytes after the last
//! chunk ([`PayloadError`]). Like the Go reader, it gives the plaintext of
//! the last chunk before the error for bytes after that chunk.
//!
//! The Go parser has no limit on the length of a stanza line. This parser
//! also has none, so that it reads each file that Go reads. A hostile file
//! can thus make the header buffer as large as the file. A caller that reads
//! an untrusted file limits the size of the file before it calls
//! [`decrypt`], as the Go code limits a manifest to 1 MiB.
//!
//! # Hybrid keys
//!
//! The module [`hybrid`] has the hybrid keys of `filippo.io/age` v1.3.1. The
//! KEM is MLKEM768-X25519, so a file to hybrid recipients is safe from a
//! quantum computer. The key strings have these prefixes:
//!
//! - A recipient string starts with `age1pq1`. It is the lowercase bech32
//!   string of the 1216-byte public key, and it has 1959 characters.
//! - An identity string starts with `AGE-SECRET-KEY-PQ-1`. It is the
//!   uppercase bech32 string of the 32-byte seed.
//!
//! The bech32 checksum of the key strings has no length limit, as in Go. A
//! hybrid recipient gives the label `postquantum`, and an X25519 recipient
//! gives no label. Thus [`seal_header`] refuses a mix of the two types with
//! [`EncryptError::IncompatibleLabels`]. The error holds the two label sets
//! and has the Go text. The refusal comes before
//! [`SealedHeader::into_writer`], so no byte goes to the destination.
//!
//! Envelope needs a bundle to use a hybrid identity. The manifest MAC key of
//! format v1 comes from the scalar of a bare X25519 identity file. A hybrid
//! identity has no such scalar, so it uses manifest v2. The MAC key of
//! manifest v2 comes from the pin of a bundle, and the bundle also holds the
//! hybrid identity line (ADR-0013).
//!
//! # Plugins
//!
//! The module [`plugin`] has the age plugin protocol, with no process of
//! its own:
//!
//! - [`plugin::StanzaReader`] and [`plugin::StanzaWriter`] read and write
//!   the stanzas of the protocol over a byte stream. The grammar is the
//!   grammar of the header, with the command name in the type position. The
//!   channel has no version line and no MAC line. Each malformed stanza
//!   gives a [`ChannelError`] that holds no byte of the stream.
//! - [`plugin::encode_identity`], [`plugin::parse_identity`],
//!   [`plugin::encode_recipient`], [`plugin::parse_recipient`] and
//!   [`plugin::valid_plugin_name`] give the results of `plugin/encode.go`.
//!   The tests compare them with the Go vectors of
//!   `fixtures/plugin-encode`. The `bech32` crate refuses a human-readable
//!   part of more than 83 characters, and Go has no limit. Thus the Rust
//!   code refuses a plugin name that makes a longer part.
//! - [`PluginError`] holds the class of a plugin failure (not found,
//!   protocol, failed), the plugin name and one line of text of 240 bytes or
//!   less. [`UnwrapError::Plugin`], [`DecryptError::Plugin`] and
//!   [`EncryptError::Plugin`] hold it.
//! - [`plugin::Transport`] starts a plugin for a [`plugin::Phase`] and gives
//!   a [`plugin::Connection`]. The connection closes the stdin of the
//!   plugin, then its stdout, and then ends the plugin through a
//!   [`plugin::Shutdown`]. The crate `envelope` implements the transport
//!   with a process.
//! - [`plugin::PluginRecipient`] is a [`Recipient`] of the string
//!   `age1<name>1…`. Its wrap runs the state machine `recipient-v1` of the
//!   client through a [`plugin::Transport`], as `plugin.Recipient` of Go
//!   does: `add-recipient`, grease two times in three, `wrap-file-key`,
//!   `extension-labels` and `done`. It accepts each `recipient-stanza 0`,
//!   at most one `labels`, and `error`. It answers `unsupported` to each
//!   command that it does not know, and it refuses an answer of no stanza.
//!   It never sends `add-identity`. [`seal_header`] checks the labels of
//!   the plugin as for each other recipient.
//!
//! - [`plugin::PluginIdentity`] is an [`Identity`] of the string
//!   `AGE-PLUGIN-<NAME>-1…`. Its unwrap runs the state machine
//!   `identity-v1` of the client, as `plugin.Identity` of Go does:
//!   `add-identity`, grease two times in three, one
//!   `recipient-stanza 0 <type> <args>` for each header stanza, and `done`.
//!   It accepts one `file-key 0` and `error`. No file key gives
//!   [`UnwrapError::NoMatch`], so the caller tries the next identity.
//! - [`plugin::ClientUi`] gets the commands of the user: `msg`,
//!   `request-secret`, `request-public` and `confirm`. [`plugin::NoUi`]
//!   answers `fail` to each one. A wrap always uses [`plugin::NoUi`].
//!
//! The module does no I/O of its own and starts no process. It reads and
//! writes only the streams that the caller or the transport gives.
//!
//! The Go reader has no limit on the length of a stanza line. The channel
//! also has none. A plugin can thus make the line buffer of the reader as
//! large as its output. A wipe of the buffer clears only the part that the
//! last line used, so a long line does not make each later wipe long.
//!
//! # Test vectors
//!
//! The tests run each C2SP CCTV age vector of `fixtures/vectors/age` that
//! applies to an X25519 reader. That is the list of 68 vectors in
//! `fixtures/vectors/README.md`. Each gives the class of its `expect` key.
//! The X25519 reader skips the other 75 vectors for these reasons:
//!
//! - 33 vectors `armor_*`: the reader reads no ASCII armor.
//! - 18 vectors with a hybrid identity: the X25519 reader cannot open them.
//!   They are `hybrid`, `hybrid_and_x25519`, `hybrid_bad_tag`,
//!   `hybrid_currupted_enc_mlkem`, `hybrid_currupted_enc_x25519`,
//!   `hybrid_extra_argument`, `hybrid_grease`, `hybrid_identity`,
//!   `hybrid_long_file_key`, `hybrid_long_share`, `hybrid_low_order`,
//!   `hybrid_multiple_recipients`, `hybrid_no_match`,
//!   `hybrid_not_canonical_body`, `hybrid_not_canonical_enc`,
//!   `hybrid_short_share`, `hybrid_uppercase` and `hybrid_x25519_arg`.
//! - 24 vectors `scrypt*` with a passphrase and no X25519 identity: Envelope
//!   has no passphrase. The vector `scrypt_and_x25519` has an X25519
//!   identity, and it runs.
//!
//! The tests also run the hybrid list of the README with a hybrid reader:
//! the vector `empty` and each vector with a hybrid identity, except
//! `hybrid_x25519_arg`. The both-types list has `hybrid_x25519_arg`, and the
//! tests run it with the X25519 and the hybrid identity of the vector. Each
//! vector gives the class of its `expect` key.
//!
//! # Secrets
//!
//! A type that holds a secret has no `Clone`, and its `Debug` output shows
//! no content. Its memory is cleared when it is dropped (AD-6). Each secret
//! value that a function of the workspace gives is a [`Secret`]. Its
//! `Debug` output is the fixed text `Secret([REDACTED])`, it has no
//! `Display`, and only [`Secret::expose`] gives the value (I-17). This applies
//! to [`FileKey`], to the identities, to the key and the plaintext buffer
//! of the [`StreamReader`], and to the payload key of the [`SealedHeader`]
//! and the [`StreamWriter`]. It also applies to a plugin identity string and
//! its data, to the line buffer of a [`plugin::StanzaReader`], to the read
//! buffer of the plugin client, to the file key of a plugin, and to the
//! encoded stanza of a [`plugin::StanzaWriter`]. The client clears each
//! byte of its read buffer when the stanza reader consumes it. A [`Stanza`]
//! clears its arguments and its body on drop, also after a failed read. The
//! line buffer and the body of a stanza grow with no copy in released
//! memory: the old block is cleared before it is released. The file key of [`seal_header`]
//! is cleared when the function returns. [`StreamWriter::finish_from`]
//! clears the plaintext
//! in the vector after an error or a panic of the source, and each old
//! buffer when the vector grows.
//!
//! The primitive crates of AD-2 leave copies of secrets that this crate
//! cannot clear. `StaticSecret::from` and the curve multiplication of
//! `x25519-dalek` take a scalar by value, also the ephemeral scalar of a
//! wrap. HKDF-SHA256 of `hkdf` 0.13 drops its pseudorandom key and its
//! expand block with no clear, so the wrap key, the header MAC key and the
//! payload key can stay in released memory. The safe API of these crates
//! has no other way.
//!
//! No error text holds a part of an input string, a line of a header or a
//! line of the plugin channel, because an identity string is a secret
//! (I-17). A [`PluginError`] holds the text of the plugin, cut to one line.
#![forbid(unsafe_code)]

mod bech;
mod decrypt;
mod encrypt;
mod error;
mod format;
mod hpke;
pub mod hybrid;
pub mod plugin;
mod primitives;
mod secret;
mod stream;
#[cfg(test)]
mod testkit;
pub mod x25519;

pub use bech::decode_hrp;
pub use decrypt::{Identity, decrypt};
pub use encrypt::{Recipient, SealedHeader, seal_header};
pub use error::{
    ChannelError, DecryptError, EncryptError, HeaderError, InvalidStanza, KeyError, Malformed,
    MalformedStanza, PayloadError, PluginClass, PluginError, PluginKeyError, UnwrapError,
};
pub use format::Stanza;
pub use primitives::FileKey;
pub use secret::Secret;
pub use stream::{StreamReader, StreamWriter, VecDestination};
