//! The parts of the age plugin protocol that need no process.
//!
//! The Go source is `plugin/encode.go` and the stanza code of
//! `plugin/client.go` of `filippo.io/age` v1.3.1. The module has:
//!
//! - The stanza channel. [`StanzaReader`] reads stanzas from a [`BufRead`],
//!   and [`StanzaWriter`] writes stanzas to a [`Write`]. The command name is
//!   in the type position. The body is base64 with no padding, in lines of
//!   64 columns. The channel has no version line and no MAC line.
//! - The plugin key strings. [`encode_identity`], [`parse_identity`],
//!   [`encode_recipient`], [`parse_recipient`] and [`valid_plugin_name`]
//!   give the results of Go `plugin/encode.go`.
//! - The transport interface. A [`Transport`] starts a plugin for a
//!   [`Phase`] and gives a [`Connection`] to its stdin and stdout.
//!   [`Connection::close`] closes the two streams and then ends the plugin
//!   through its [`Shutdown`].
//!
//! The module does no I/O of its own. It reads and writes only the streams
//! that the caller gives. It starts no process, and it does not find a
//! plugin binary. Only the crate `envelope` may start a process (AD-13). Its
//! module `plugin_process` implements [`Transport`].
//!
//! The module does not have the protocol state machines of `recipient-v1`
//! and `identity-v1`. Thus this crate cannot wrap or unwrap a file key
//! through a plugin. [`PluginError`](crate::PluginError) is the error
//! of such a wrap or unwrap.
//!
//! [`BufRead`]: std::io::BufRead
//! [`Write`]: std::io::Write

mod channel;
mod encode;
mod transport;

pub use channel::{StanzaReader, StanzaWriter};
pub use encode::{
    encode_identity, encode_recipient, parse_identity, parse_recipient, valid_plugin_name,
};
pub use transport::{Connection, Phase, Shutdown, Transport};
