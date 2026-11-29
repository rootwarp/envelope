//! The age plugin protocol, with no process of its own.
//!
//! The Go source is `plugin/encode.go` and `plugin/client.go` of
//! `filippo.io/age` v1.3.1. The module has:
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
//! - The client of the state machine `recipient-v1`. A [`PluginRecipient`]
//!   is a [`Recipient`](crate::Recipient): each wrap starts the plugin
//!   through the transport, sends the file key, and gives the stanzas and
//!   the labels of the plugin. The client never sends `add-identity`.
//! - The client of the state machine `identity-v1`. A [`PluginIdentity`]
//!   is an [`Identity`](crate::Identity): each unwrap starts the plugin
//!   through the transport, sends the identity string and each stanza of
//!   the header, and gives the one file key of the plugin. No file key is
//!   [`UnwrapError::NoMatch`](crate::UnwrapError::NoMatch).
//! - The user interface. The client gives the commands `msg`,
//!   `request-secret`, `request-public` and `confirm` to a [`ClientUi`].
//!   [`NoUi`] answers `fail` to each one.
//!
//! The module does no I/O of its own. It reads and writes only the streams
//! that the caller or the transport gives. It starts no process, and it does
//! not find a plugin binary. Only the crate `envelope` may start a process
//! (AD-13). Its module `plugin_process` implements [`Transport`].
//! [`PluginError`](crate::PluginError) is the error of a wrap or an unwrap
//! through a plugin.
//!
//! [`BufRead`]: std::io::BufRead
//! [`Write`]: std::io::Write

mod channel;
mod client;
mod encode;
mod transport;
mod ui;

pub use channel::{StanzaReader, StanzaWriter};
pub use client::{PluginIdentity, PluginRecipient};
pub use encode::{
    encode_identity, encode_recipient, parse_identity, parse_recipient, valid_plugin_name,
};
pub use transport::{Connection, Phase, Shutdown, Transport};
pub use ui::{ClientUi, NoUi, UiFailed};
