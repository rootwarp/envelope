//! The seams of one run. The Go source is `deps` in
//! `internal/pipeline/session.go`.
//!
//! The default is production. A test of this crate replaces a field. The
//! feature `signaltest` replaces the default of `wrap_dst` with a writer that
//! parks after the first plaintext write until the token is set
//! (architecture section 9.1). The feature is never a default feature, and
//! the workspace tests never run with it.

use std::fmt;
use std::fs::File;
use std::io::{Read, Write};

use crate::Cancel;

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
    /// Makes the selection keep each usable copy, as the Go selection does.
    /// A test compares the two passes.
    #[cfg(test)]
    pub(crate) keep_every_shard: bool,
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
            .finish()
    }
}

impl Deps {
    /// The seams of the binary. Production has no seam. The feature
    /// `signaltest` parks `restore` and `verify` after their first
    /// plaintext write.
    pub(crate) fn production() -> Deps {
        #[cfg(feature = "signaltest")]
        {
            Deps {
                wrap_dst: Some(Box::new(|file, cancel| {
                    Box::new(signaltest::HoldAfterFirstWrite::new(file, cancel.clone()))
                })),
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
