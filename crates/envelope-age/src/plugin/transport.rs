//! The interface between the plugin client and a plugin process.
//!
//! The Go source is `clientConnection` of `plugin/client.go` of
//! `filippo.io/age` v1.3.1. A [`Transport`] starts the plugin
//! `age-plugin-<name>` for one [`Phase`], and gives a [`Connection`]. The
//! client reads the stdout of the plugin and writes its stdin through
//! [`Connection::streams`]. Then [`Connection::close`] ends the plugin.
//!
//! This module has no process code. Only the crate `envelope` starts a
//! process (AD-13). It implements [`Transport`] and [`Shutdown`], and a test
//! gives a fake.

use core::fmt;
use std::io::{self, Read, Write};
use std::path::PathBuf;

use crate::PluginError;

/// The phase of the plugin protocol. The transport gives it to the plugin
/// as the argument `--age-plugin=<phase>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// The phase that wraps a file key: `recipient-v1`.
    Recipient,
    /// The phase that unwraps a file key: `identity-v1`.
    Identity,
}

impl Phase {
    /// Gives the name of the phase in the protocol.
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Recipient => "recipient-v1",
            Phase::Identity => "identity-v1",
        }
    }
}

/// Starts the plugins of the age plugin protocol.
pub trait Transport {
    /// Starts the plugin `name` for `phase`. `name` is the plugin name, with
    /// no `age-plugin-` prefix.
    ///
    /// # Errors
    ///
    /// A [`PluginError`] of the plugin `name`. The class is
    /// [`PluginClass::NotFound`](crate::PluginClass::NotFound) if the
    /// transport cannot find the plugin binary.
    fn spawn(&self, name: &str, phase: Phase) -> Result<Connection, PluginError>;

    /// Gives the absolute path of the binary that [`Transport::spawn`]
    /// starts for the plugin `name`, and starts nothing. Go
    /// `key.ResolvePlugin`. `None` tells that the transport finds no binary
    /// with an absolute path, or that it cannot tell. The default is
    /// `None`.
    fn resolve(&self, name: &str) -> Option<PathBuf> {
        let _ = name;
        None
    }
}

/// Ends a plugin after the client closes the two streams of the plugin.
///
/// The process transport of the crate `envelope` sends SIGINT to the plugin
/// and waits for it. It sends SIGKILL to a plugin that does not stop in a
/// short time. An implementation also ends the plugin when it is dropped
/// with no call to [`Shutdown::shutdown`].
pub trait Shutdown: Send {
    /// Ends the plugin.
    ///
    /// # Errors
    ///
    /// The error of the transport, for example a failed wait. The exit
    /// status of the plugin is not an error, because the signal can stop
    /// the plugin.
    fn shutdown(self: Box<Self>) -> io::Result<()>;
}

/// The connection to one plugin.
///
/// A drop of the connection closes the stdin of the plugin, then its
/// stdout, and then drops the [`Shutdown`]. [`Connection::close`] does the
/// same steps and gives the result of the shutdown. This is the order of Go
/// `clientConnection.Close`.
pub struct Connection {
    // Rust drops the fields in the order of their declaration. Do not change
    // the order: stdin, stdout, then the shutdown.
    /// The stdin of the plugin.
    to_plugin: Box<dyn Write + Send>,
    /// The stdout of the plugin.
    from_plugin: Box<dyn Read + Send>,
    /// Ends the plugin.
    shutdown: Box<dyn Shutdown>,
}

impl Connection {
    /// Makes the connection from the stdin and the stdout of the plugin, and
    /// the shutdown of the plugin.
    pub fn new(
        to_plugin: Box<dyn Write + Send>,
        from_plugin: Box<dyn Read + Send>,
        shutdown: Box<dyn Shutdown>,
    ) -> Connection {
        Connection {
            to_plugin,
            from_plugin,
            shutdown,
        }
    }

    /// Gives the stdout of the plugin to read from, and the stdin of the
    /// plugin to write to.
    pub fn streams(&mut self) -> (&mut dyn Read, &mut dyn Write) {
        (&mut *self.from_plugin, &mut *self.to_plugin)
    }

    /// Closes the stdin of the plugin, then its stdout, and then ends the
    /// plugin with the [`Shutdown`].
    ///
    /// # Errors
    ///
    /// The error of [`Shutdown::shutdown`].
    pub fn close(self) -> io::Result<()> {
        let Connection {
            to_plugin,
            from_plugin,
            shutdown,
        } = self;
        drop(to_plugin);
        drop(from_plugin);
        shutdown.shutdown()
    }
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
