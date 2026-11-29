//! The seams of one run. The Go source is `deps` in
//! `internal/pipeline/session.go`.
//!
//! The default is production. A test of this crate replaces a field. The
//! feature `signaltest` replaces the default of `wrap_dst` with a writer that
//! parks after the first plaintext write until the token is set
//! (architecture section 9.1). It also parks `split` before the write of
//! shard 1. The feature is never a default feature, and the workspace tests
//! never run with it.

use std::fmt;
use std::fs::File;
use std::io::{Read, Write};
use std::sync::Arc;

use envelope_key::TerminalSource;

use crate::{Cancel, plugin};

/// Wraps the plaintext destination: the file of `restore`, the counting sink
/// of `verify`.
pub(crate) type WrapDst = Box<dyn for<'a> Fn(&'a mut dyn Write, &Cancel) -> Box<dyn Write + 'a>>;

/// Wraps the reader of the ciphertext of `restore` and `verify`. It replaces
/// Go `atJoin`, because nothing is joined.
pub(crate) type WrapCiphertext = Box<dyn for<'a> Fn(Box<dyn Read + 'a>) -> Box<dyn Read + 'a>>;

/// Syncs the `.partial` file of `restore`.
pub(crate) type SyncPartial = Box<dyn Fn(&File) -> std::io::Result<()>>;

/// Gives the seams of the file transaction of `restore`.
pub(crate) type TxnOptions = Box<dyn Fn() -> envelope_filetxn::Options>;

/// Sees the shard slots immediately before the reconstruction.
pub(crate) type AtReconstruct = Box<dyn Fn(&[Option<Vec<u8>>])>;

/// Runs at the start of each shard open, with the path.
pub(crate) type AtLoadShard = Box<dyn Fn(&std::path::Path)>;

/// Gives the ciphertext of `split` in place of the encrypt of the input.
pub(crate) type InjectCiphertext = Box<dyn Fn() -> Vec<u8>>;

/// Sees the padded ciphertext buffer of `split` before the first shard
/// write.
pub(crate) type AtCiphertext = Box<dyn Fn(&Vec<u8>)>;

/// Runs immediately before the cancel check of each shard write of `split`,
/// with the index of the shard.
pub(crate) type BeforeShardWrite = Box<dyn Fn(usize, &Cancel)>;

/// Runs after the shards and the directory sync of `split`, before
/// `manifest.age.tmp` is made. An error stops the split there.
pub(crate) type FailManifestWrite = Box<dyn Fn() -> Result<(), crate::Error>>;

/// Runs in `bind` immediately before the cancel check of the commit.
#[cfg(test)]
pub(crate) type BeforeBundleCommit = Box<dyn Fn(&Cancel)>;

/// The seams of one run. Each `None` is production.
#[derive(Default)]
pub(crate) struct Deps {
    /// Wraps the plaintext destination of `restore` and `verify`. `None`
    /// writes the plaintext to the file or to the counting sink.
    pub(crate) wrap_dst: Option<WrapDst>,
    /// Wraps the reader of the ciphertext. `None` reads the data shards.
    pub(crate) wrap_ciphertext: Option<WrapCiphertext>,
    /// Syncs the `.partial` file. `None` is
    /// [`envelope_filetxn::sync_file`].
    pub(crate) sync_partial: Option<SyncPartial>,
    /// The seams of the file transaction. `None` is the production rename,
    /// removal and directory sync.
    pub(crate) txn: Option<TxnOptions>,
    /// Sees the slots after the selection and before the reconstruction.
    pub(crate) at_reconstruct: Option<AtReconstruct>,
    /// Runs at the start of each shard open.
    pub(crate) at_load_shard: Option<AtLoadShard>,
    /// Replaces the encrypt of `split`. Tests inject the ciphertext of a Go
    /// fixture. `None` encrypts the input.
    pub(crate) inject_ciphertext: Option<InjectCiphertext>,
    /// Sees the padded ciphertext buffer of `split`.
    pub(crate) at_ciphertext: Option<AtCiphertext>,
    /// Runs before the cancel check of each shard write of `split`. Tests
    /// cancel there.
    pub(crate) before_shard_write: Option<BeforeShardWrite>,
    /// Runs before `manifest.age.tmp` is made. Tests make a failure or a
    /// cancel in the window between the shards and the manifest.
    pub(crate) fail_manifest_write: Option<FailManifestWrite>,
    /// Starts each plugin. [`Session::with_transport`](crate::Session::with_transport)
    /// sets it, and a test gives a fake. The pipeline crate cannot start a
    /// process (AD-13), so `None` is the default: the binary gives its
    /// process transport.
    pub(crate) transport: Option<Arc<dyn plugin::Transport>>,
    /// Opens the terminal of the run. [`Session::with_terminal`](crate::Session::with_terminal)
    /// sets it, and a test gives a fake. The pipeline crate has no
    /// terminal code, so `None` is the default: the run has no terminal, and
    /// the binary gives its `/dev/tty`.
    pub(crate) terminal: Option<TerminalSource>,
    /// Makes the selection keep each usable copy, as the Go selection does.
    /// A test compares the two passes.
    #[cfg(test)]
    pub(crate) keep_every_shard: bool,
    /// Runs in `bind` immediately before the cancel check of the commit: the
    /// create of a new bundle, or the rename of an updated bundle. A test
    /// sets the token there.
    #[cfg(test)]
    pub(crate) before_bundle_commit: Option<BeforeBundleCommit>,
    /// Runs in `split` after `manifest.age.tmp` is written and synced, and
    /// before the commit. A test cancels there.
    #[cfg(test)]
    pub(crate) after_manifest_tmp: Option<Box<dyn Fn()>>,
    /// Replaces the capacity that `split` reserves for its ciphertext
    /// buffer. A test gives a capacity that cannot be reserved.
    #[cfg(test)]
    pub(crate) reserve_capacity: Option<usize>,
    /// The number of parity row buffers that `split` allocated.
    #[cfg(test)]
    pub(crate) parity_rows: std::cell::Cell<usize>,
    /// The number of identity file reads of `split`.
    #[cfg(test)]
    pub(crate) identity_reads: std::cell::Cell<usize>,
    /// The SHA-256 of each manifest blob that `restore` and `verify`
    /// decrypt, in the order of the decrypts: the counting opener of the Go
    /// tests.
    #[cfg(test)]
    pub(crate) manifest_opens: std::cell::RefCell<Vec<[u8; envelope_erasure::DIGEST_LEN]>>,
    /// Runs before each manifest decrypt of `restore` and `verify`, with
    /// the number of the decrypt, from 1. A test cancels there.
    #[cfg(test)]
    pub(crate) before_manifest_open: Option<Box<dyn Fn(usize)>>,
}

impl fmt::Debug for Deps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Deps")
            .field("wrap_dst", &self.wrap_dst.is_some())
            .field("wrap_ciphertext", &self.wrap_ciphertext.is_some())
            .field("sync_partial", &self.sync_partial.is_some())
            .field("txn", &self.txn.is_some())
            .field("at_reconstruct", &self.at_reconstruct.is_some())
            .field("at_load_shard", &self.at_load_shard.is_some())
            .field("inject_ciphertext", &self.inject_ciphertext.is_some())
            .field("at_ciphertext", &self.at_ciphertext.is_some())
            .field("before_shard_write", &self.before_shard_write.is_some())
            .field("fail_manifest_write", &self.fail_manifest_write.is_some())
            .field("transport", &self.transport.is_some())
            .field("terminal", &self.terminal.is_some())
            .finish()
    }
}

impl Deps {
    /// The seams of the binary. Production has no seam. The feature
    /// `signaltest` parks `restore` and `verify` after their first
    /// plaintext write, and `split` before the write of its second shard.
    pub(crate) fn production() -> Deps {
        #[cfg(feature = "signaltest")]
        {
            Deps {
                wrap_dst: Some(Box::new(|file, cancel| {
                    Box::new(signaltest::HoldAfterFirstWrite::new(file, cancel.clone()))
                })),
                before_shard_write: Some(Box::new(signaltest::hold_before_second_shard)),
                ..Deps::default()
            }
        }
        #[cfg(not(feature = "signaltest"))]
        {
            Deps::default()
        }
    }

    /// Syncs the `.partial` file of `restore`.
    pub(crate) fn sync_partial(&self, file: &File) -> std::io::Result<()> {
        match &self.sync_partial {
            Some(sync) => sync(file),
            None => envelope_filetxn::sync_file(file),
        }
    }

    /// The options of a new file transaction.
    pub(crate) fn txn_options(&self) -> envelope_filetxn::Options {
        self.txn.as_ref().map(|make| make()).unwrap_or_default()
    }
}

/// The park point of the signal test binary. The Go source is
/// `internal/pipeline/signalhook.go`.
#[cfg(feature = "signaltest")]
mod signaltest {
    use std::io::{self, Write};
    use std::thread;
    use std::time::Duration;

    use crate::Cancel;

    /// The time between two reads of the token in the park.
    const POLL: Duration = Duration::from_millis(5);

    /// A writer that parks after its first write until the token is set.
    /// The park has no timeout: the deadline of the signal test bounds it.
    pub(super) struct HoldAfterFirstWrite<'a> {
        inner: &'a mut dyn Write,
        cancel: Cancel,
        wrote: bool,
    }

    impl<'a> HoldAfterFirstWrite<'a> {
        pub(super) fn new(inner: &'a mut dyn Write, cancel: Cancel) -> HoldAfterFirstWrite<'a> {
            HoldAfterFirstWrite {
                inner,
                cancel,
                wrote: false,
            }
        }
    }

    /// Parks `split` before the write of shard 1 until the token is set.
    /// Thus a signal that the test sends after `shard-00` appears always
    /// lands before a shard write.
    pub(super) fn hold_before_second_shard(index: usize, cancel: &Cancel) {
        if index == 1 {
            while !cancel.is_set() {
                thread::sleep(POLL);
            }
        }
    }

    impl Write for HoldAfterFirstWrite<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let n = self.inner.write(buf)?;
            if !self.wrote {
                self.wrote = true;
                while !self.cancel.is_set() {
                    thread::sleep(POLL);
                }
            }
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.inner.flush()
        }
    }
}
