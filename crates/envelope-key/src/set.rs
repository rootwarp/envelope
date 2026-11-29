//! The identity set of one run, and the view of one manifest.
//!
//! The Go sources are `internal/key/set.go` and `internal/key/decrypt.go`.
//! The rule is ADR-0015 and I-13: one call of `envelope_age::decrypt` for
//! each identity, with that identity only, and the errors joined. The
//! natives come first, then the plugin identities in `-identity` order.
//!
//! Each attempt of a plugin identity starts the plugin one time through the
//! [`Transport`] of the set, in the phase `identity-v1`, and counts one
//! interaction ([`Set::interactions`]). The module `diagnose` gives the
//! error of the attempt with the Go texts. A plugin that is absent or that
//! fails does not stop the loop: the next identity is tried.
//!
//! A plugin attempt needs the terminal of the run ([`Set::with_terminal`]).
//! The set opens it at the first plugin attempt, so a run that a native
//! identity opens never opens the terminal. With no terminal, the attempt
//! gives [`Error::NoTerminal`], starts no plugin and counts no interaction.
//!
//! Each plugin attempt gets a new UI on the terminal, so the confirmation
//! state of one attempt does not carry into the next (module `clientui`).
//! The UI of an attempt with more identities after it offers the skip of a
//! confirmation, so an absent key does not block the next identity. If the
//! UI of the last attempt gave up at the insert cap, the set joins
//! [`Error::InsertRounds`] into the error of the attempt, as Go
//! `endAttempt`.
//!
//! A bundle gives the set its pin: the public MAC key id, the recorded
//! recipients and the age ciphertext of the seed (ADR-0013). The load
//! unwraps nothing. [`Set::key_id_for`] reads the recorded id and decrypts
//! nothing. Only [`Set::key_for`] for the pin source unwraps the pin, one
//! time for the set (I-11).

use std::cell::Cell;
use std::fmt;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use envelope_age::Secret;
use envelope_age::plugin::{ClientUi, PluginIdentity, Transport};

use crate::bundle::{Bundle, checked_seed, constant_time_eq};
use crate::clientui::{Pause, TerminalUi};
use crate::diagnose::PluginAttempt;
use crate::error::Error;
use crate::identity::Identity;
use crate::identity_file::{FileIdentities, IdentityFile};
use crate::mac::{
    MAC_KEY_ID_LEN, MAC_SOURCE_PIN, MAC_SOURCE_SCALAR, MacKey, VERSION_PIN, VERSION_SCALAR,
    derive_pin_mac_key,
};
use crate::plugin::NoTransport;
use crate::terminal::TerminalSource;

/// The ordered identities of one run, and the pin of its bundles.
///
/// The order is the decrypt order: the native identities first, then the
/// plugin identities. Each group is in `-identity` order and in file order.
///
/// The secrets of the set are its identities and the cached MAC key of the
/// pin. Each clears on drop, so the set clears on drop. The set holds no
/// seed. It has no `Clone`, and its `Debug` output shows no key byte and no
/// part of an identity line.
///
/// ```compile_fail
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<envelope_key::Set>();
/// ```
pub struct Set {
    identities: Vec<Identity>,
    /// The number of `-identity` paths.
    paths: usize,
    /// Tells if a path of the run is a bundle.
    bundle: bool,
    /// The pin of the first bundle of the run, or `None`.
    pin: Option<PinSource>,
    /// Tells if a later bundle records another key id than the first.
    pin_ambiguous: bool,
    /// The result of the first unwrap of the pin, also a failure, as Go
    /// `macKey` and `macErr`. `None` before the first unwrap.
    pin_mac_key: Mutex<Option<Result<MacKey, Error>>>,
    /// The cancel token of the run. The set reads it immediately before each
    /// attempt.
    cancel: Arc<AtomicBool>,
    /// Starts the plugin of each plugin attempt, and of each plugin
    /// recipient of [`Bundle::add_recipients`].
    transport: Arc<dyn Transport>,
    /// Opens the terminal of the run at the first plugin attempt. The UI of
    /// each plugin attempt writes on it.
    terminal: TerminalSource,
    /// The UI of each plugin attempt in place of the terminal, for a test.
    ui: Option<Arc<dyn ClientUi>>,
    /// The pause of the back-off of each UI on the terminal. `None` is the
    /// real sleep of the UI.
    pause: Option<Pause>,
    /// The number of plugin attempts that reached the unwrap. Go
    /// `interactions`.
    interactions: AtomicUsize,
    /// The number of entries to the decrypt loop, for the tests that prove
    /// that a function decrypts nothing (I-11).
    #[cfg(test)]
    entries: Cell<usize>,
}

impl fmt::Debug for Set {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Set")
            .field("identities", &self.identities.len())
            .field("paths", &self.paths)
            .finish_non_exhaustive()
    }
}

/// The UI of one plugin attempt. Go `beginAttempt` and `endAttempt`.
struct AttemptUi {
    /// The UI that the client of the attempt calls.
    ui: Arc<dyn ClientUi>,
    /// The same UI if it is a UI on the terminal, so that the set can read
    /// its state after the unwrap. `None` for the UI of a test.
    terminal: Option<Arc<TerminalUi>>,
}

impl AttemptUi {
    /// Tells if the UI answered no to a confirmation because of the cap.
    fn gave_up(&self) -> bool {
        self.terminal.as_ref().is_some_and(|ui| ui.gave_up())
    }
}

/// The pin of one bundle, with no card and no seed: the public key id, the
/// recorded recipients and the age ciphertext of the seed. Go `pinSource`.
struct PinSource {
    mac_key_id: [u8; MAC_KEY_ID_LEN],
    recipients: Vec<String>,
    pin: Vec<u8>,
}

/// The identities and the pins of the files of one run, before the set is
/// made.
#[derive(Default)]
struct Loader {
    natives: Vec<Identity>,
    plugins: Vec<Identity>,
    bundle: bool,
    pin: Option<PinSource>,
    pin_ambiguous: bool,
}

impl Loader {
    /// Parses one file. A bundle gives its pin and its identity lines. Each
    /// other file gives its identity lines. Go `loadFile`.
    fn take(&mut self, file: &IdentityFile) -> Result<(), Error> {
        let identities = if file.is_bundle() {
            self.bundle = true;
            let bundle = file.bundle()?;
            self.record_pin(&bundle);
            FileIdentities::parse(bundle.identity_lines().map(str::as_bytes), file.path())?
        } else {
            file.file_identities()?
        };
        self.natives.extend(identities.natives);
        self.plugins.extend(identities.plugins);
        Ok(())
    }

    /// Records the pin of `bundle`. The first pin of the run is kept. A later
    /// bundle with the same key id is the same pin. A later bundle with
    /// another key id makes the pin ambiguous, and the set refuses it at the
    /// point of need, not here. Go `recordPin`.
    fn record_pin(&mut self, bundle: &Bundle) {
        match &self.pin {
            None => {
                self.pin = Some(PinSource {
                    mac_key_id: *bundle.mac_key_id(),
                    recipients: bundle.recipients().to_vec(),
                    pin: bundle.pin().to_vec(),
                });
            }
            Some(first) => {
                if !constant_time_eq(&first.mac_key_id, bundle.mac_key_id()) {
                    self.pin_ambiguous = true;
                }
            }
        }
    }

    /// Makes the set: the natives, then the plugins. Go `finish`.
    fn finish(self, paths: usize, cancel: Arc<AtomicBool>) -> Result<Set, Error> {
        let Loader {
            mut natives,
            plugins,
            bundle,
            pin,
            pin_ambiguous,
        } = self;
        natives.extend(plugins);
        if natives.is_empty() {
            return Err(Error::NotSingleIdentity);
        }
        let mut set = Set::new(natives, paths, cancel);
        set.bundle = bundle;
        set.pin = pin;
        set.pin_ambiguous = pin_ambiguous;
        Ok(set)
    }
}

impl Set {
    /// Reads each identity file of `paths` and makes the set. Go `LoadSet`.
    ///
    /// Each path is read with one bounded read and parsed before the next
    /// path is opened, so a later open failure cannot replace an earlier
    /// parse failure. `cancel` is the token of the run.
    ///
    /// A bundle gives its identity lines and its pin. The load unwraps
    /// nothing. A line with the prefix `AGE-PLUGIN-` gives a plugin identity
    /// that keeps the line as a secret, and no process starts. The set has
    /// no plugin transport: see [`Set::with_transport`].
    ///
    /// # Errors
    ///
    /// - The errors of [`IdentityFile::read`] and [`Bundle::parse`], and
    ///   [`Error::LineTooLong`] and [`Error::InvalidIdentity`] for the lines
    ///   of a file that is not a bundle. No error holds a part of an identity
    ///   line.
    /// - [`Error::NotSingleIdentity`] if the files hold no identity.
    pub fn load(paths: &[PathBuf], cancel: Arc<AtomicBool>) -> Result<Set, Error> {
        let mut loader = Loader::default();
        for path in paths {
            loader.take(&IdentityFile::read(path)?)?;
        }
        loader.finish(paths.len(), cancel)
    }

    /// Makes the set of files that the command already read. Go `LoadFiles`.
    ///
    /// # Errors
    ///
    /// The errors of [`Set::load`] after the read.
    pub fn from_files(files: &[IdentityFile], cancel: Arc<AtomicBool>) -> Result<Set, Error> {
        let mut loader = Loader::default();
        for file in files {
            loader.take(file)?;
        }
        loader.finish(files.len(), cancel)
    }

    /// Makes a set of `identities` with no bundle.
    fn new(identities: Vec<Identity>, paths: usize, cancel: Arc<AtomicBool>) -> Set {
        Set {
            identities,
            paths,
            bundle: false,
            pin: None,
            pin_ambiguous: false,
            pin_mac_key: Mutex::new(None),
            cancel,
            transport: Arc::new(NoTransport),
            terminal: TerminalSource::none(),
            ui: None,
            pause: None,
            interactions: AtomicUsize::new(0),
            #[cfg(test)]
            entries: Cell::new(0),
        }
    }

    /// Makes a set of `identities` with no path, for a test.
    #[cfg(test)]
    pub(crate) fn of(identities: Vec<Identity>, cancel: Arc<AtomicBool>) -> Set {
        Set::new(identities, 0, cancel)
    }

    /// The number of entries to the decrypt loop, for a test in another
    /// module.
    #[cfg(test)]
    pub(crate) fn entries(&self) -> usize {
        self.entries.get()
    }

    /// Gives the set the transport that starts each plugin. Each plugin
    /// attempt of the set and each plugin recipient of
    /// [`Bundle::add_recipients`] use it. A set with no transport has
    /// [`NoTransport`]: each plugin attempt then fails as a plugin that is
    /// not installed.
    #[must_use]
    pub fn with_transport(mut self, transport: Arc<dyn Transport>) -> Set {
        self.transport = transport;
        self
    }

    /// Gives the set the terminal of the run. The first plugin attempt
    /// opens it through `terminal`, and each plugin attempt writes the
    /// messages of the plugin and the wait notice on it. A set with no
    /// terminal, or whose source gives no terminal, starts no plugin: each
    /// plugin attempt gives [`Error::NoTerminal`]. Go `LoadSet` with a
    /// `TerminalSource`.
    #[must_use]
    pub fn with_terminal(mut self, terminal: TerminalSource) -> Set {
        self.terminal = terminal;
        self
    }

    /// Gives the set the UI of the plugin attempts in place of the
    /// terminal, for a test.
    #[cfg(test)]
    pub(crate) fn with_ui(mut self, ui: Arc<dyn ClientUi>) -> Set {
        self.ui = Some(ui);
        self
    }

    /// Gives each UI on the terminal the pause `pause` in place of the
    /// sleep of the back-off, for a test.
    #[cfg(test)]
    pub(crate) fn with_pause(mut self, pause: Pause) -> Set {
        self.pause = Some(pause);
        self
    }

    /// The UI of a plugin attempt: the UI of a test, else a new UI on the
    /// terminal of the run. `more_untried` tells if more identities come
    /// after the attempt. Go `beginAttempt` and `terminal`.
    ///
    /// # Errors
    ///
    /// [`Error::NoTerminal`] if the run has no terminal.
    fn attempt_ui(&self, more_untried: bool) -> Result<AttemptUi, Error> {
        if let Some(ui) = &self.ui {
            return Ok(AttemptUi {
                ui: Arc::clone(ui),
                terminal: None,
            });
        }
        let terminal = self.terminal.terminal().ok_or(Error::NoTerminal)?;
        let mut ui = TerminalUi::new(terminal, more_untried);
        if let Some(pause) = &self.pause {
            ui = ui.with_pause(Arc::clone(pause));
        }
        let ui = Arc::new(ui);
        Ok(AttemptUi {
            ui: Arc::clone(&ui) as Arc<dyn ClientUi>,
            terminal: Some(ui),
        })
    }

    /// The transport of the set.
    pub(crate) fn transport(&self) -> &Arc<dyn Transport> {
        &self.transport
    }

    /// The number of plugin attempts of the set that reached the unwrap: the
    /// identity side only. A wrap starts a plugin too, and is not counted.
    /// Go `Interactions`. This is the number that the budget line of a run
    /// gives as its upper bound. The tests use it, and no production path
    /// may depend on it.
    pub fn interactions(&self) -> usize {
        self.interactions.load(Ordering::SeqCst)
    }

    /// The identities in decrypt order.
    pub fn identities(&self) -> &[Identity] {
        &self.identities
    }

    /// Tells if the run has exactly one `-identity` path, the path is not a
    /// bundle, and it holds exactly one native X25519 identity. The caller
    /// also checks that there is no `-recipient`. Go `BareFileIdentity`.
    pub fn bare_file_identity(&self) -> bool {
        self.paths == 1
            && !self.bundle
            && matches!(self.identities.as_slice(), [one] if one.has_scalar())
    }

    /// Tells if a bundle of the run gave a pin. Go `HasPin`.
    pub fn has_pin(&self) -> bool {
        self.pin.is_some()
    }

    /// The recorded recipients of the pin of the run, in bundle order, or an
    /// empty list with no pin. Go `RecordedRecipients`. A split encrypts to
    /// these strings when there is no `-recipient`.
    pub fn recorded_recipients(&self) -> &[String] {
        self.pin
            .as_ref()
            .map_or(&[], |pin| pin.recipients.as_slice())
    }

    /// Decrypts `blob` with each identity in its own call, in decrypt order,
    /// and gives the first plaintext and the identity that opened it.
    ///
    /// A failure of one identity does not stop the loop. The failures are
    /// joined, so one identity cannot hide the diagnosis of another.
    ///
    /// # Errors
    ///
    /// - [`Error::Crypt`] with [`envelope_crypt::Error::BlobTooLarge`] for a
    ///   blob over the cap, before any attempt.
    /// - [`Error::Joined`] with the error of each attempt, in decrypt order.
    ///   The error of a plugin attempt is its diagnosis. If the cancel token
    ///   is set before an attempt, the last member is
    ///   [`envelope_crypt::Error::Canceled`] and no other identity is tried.
    pub fn decrypt_bytes(&self, blob: &[u8]) -> Result<(Secret<Vec<u8>>, &Identity), Error> {
        let (plain, at) = self.decrypt_bytes_at(blob)?;
        Ok((plain, &self.identities[at]))
    }

    /// [`Set::decrypt_bytes`], with the index of the identity that opened
    /// the blob.
    fn decrypt_bytes_at(&self, blob: &[u8]) -> Result<(Secret<Vec<u8>>, usize), Error> {
        if blob.len() > envelope_crypt::MAX_BYTES {
            return Err(envelope_crypt::Error::BlobTooLarge.into());
        }
        self.each_identity(|identity| {
            envelope_crypt::decrypt_bytes(blob, identity).map_err(Error::Crypt)
        })
    }

    /// Decrypts a payload to `dst` in two phases, and gives the number of
    /// plaintext bytes.
    ///
    /// The selection tries identities until one gives a reader. The copy to
    /// `dst` runs only after that, and only one time. The boundary is that
    /// reader, not the first byte written: a chunk that fails authentication
    /// gives nothing, but the same ciphertext fails under each identity, so a
    /// later attempt cannot succeed and must not append a second plaintext
    /// after a partial write. `open` is called one time for each attempt,
    /// because a reader given to a refused header is already consumed.
    ///
    /// # Errors
    ///
    /// - [`Error::Joined`] if no identity gives a reader, as for
    ///   [`Set::decrypt_bytes`].
    /// - [`Error::Io`] for a failure of the copy: a payload chunk that fails,
    ///   a read error of the source, or a write error of `dst`. No other
    ///   identity is tried after the copy starts.
    pub fn decrypt_to<R: Read, W: Write + ?Sized>(
        &self,
        dst: &mut W,
        mut open: impl FnMut() -> R,
    ) -> Result<u64, Error> {
        let (mut payload, _) = self.each_identity(|identity| {
            envelope_crypt::open(open(), identity).map_err(Error::Crypt)
        })?;
        envelope_crypt::copy(&mut payload, dst).map_err(Error::Io)
    }

    /// Runs `attempt` for each identity in decrypt order until one succeeds,
    /// and gives its value and the index of the identity. Go `eachIdentity`.
    ///
    /// Each call of `attempt` gets one identity. The attempt of a plugin
    /// identity gets a [`PluginAttempt`], and its error is the diagnosis of
    /// the module `diagnose`. An error does not stop the loop.
    fn each_identity<T>(
        &self,
        mut attempt: impl FnMut(&dyn envelope_age::Identity) -> Result<T, Error>,
    ) -> Result<(T, usize), Error> {
        #[cfg(test)]
        self.entries.set(self.entries.get() + 1);
        if self.identities.is_empty() {
            return Err(envelope_crypt::Error::WrongIdentity.into());
        }
        let mut errors = Vec::new();
        for (at, identity) in self.identities.iter().enumerate() {
            // The check is immediately before the attempt, so a cancel in
            // an earlier attempt stops the loop here.
            if self.cancel.load(Ordering::SeqCst) {
                errors.push(envelope_crypt::Error::Canceled.into());
                return Err(Error::Joined(errors));
            }
            let result = match identity.age() {
                Some(age) => attempt(age),
                None => {
                    let more_untried = at + 1 < self.identities.len();
                    self.plugin_attempt(identity, more_untried, &mut attempt)
                }
            };
            match result {
                Ok(value) => return Ok((value, at)),
                Err(error) => errors.push(error),
            }
        }
        Err(Error::Joined(errors))
    }

    /// Runs `attempt` with the plugin identity `identity`, and gives the
    /// diagnosis of a failure. `more_untried` tells if more identities come
    /// after this one.
    ///
    /// The attempt needs the terminal of the run. With no terminal, the
    /// attempt gives [`Error::NoTerminal`] before the plugin starts, and
    /// counts no interaction, as Go `eachIdentity`.
    ///
    /// If the UI gave up at the insert cap, the attempt fails with
    /// [`Error::InsertRounds`], joined after the diagnosis. Go joins the
    /// error also into an attempt that succeeded, so the error is then the
    /// cap error alone.
    fn plugin_attempt<T>(
        &self,
        identity: &Identity,
        more_untried: bool,
        attempt: &mut impl FnMut(&dyn envelope_age::Identity) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let ui = self.attempt_ui(more_untried)?;
        // The load parsed the line, so the parse does not fail here. Go
        // gives the wrong identity sentinel for an identity with no age
        // identity.
        let plugin = identity
            .plugin_line()
            .and_then(|line| {
                PluginIdentity::new(line, Arc::clone(&self.transport), Arc::clone(&ui.ui)).ok()
            })
            .ok_or(Error::Crypt(envelope_crypt::Error::WrongIdentity))?;
        let name = plugin.name().to_owned();
        let plugin = PluginAttempt::new(identity, plugin, &self.interactions);
        let result = attempt(&plugin).map_err(|error| plugin.diagnose(error));
        if !ui.gave_up() {
            return result;
        }
        let gave_up = Error::InsertRounds { name };
        match result {
            Ok(_) => Err(gave_up),
            Err(error) => Err(Error::Joined(vec![error, gave_up])),
        }
    }

    /// Gives the MAC key id that a manifest of `version` and `mac_source`
    /// must name: empty for version 1, and the recorded id of the pin for
    /// version 2. Go `KeyIDFor`.
    ///
    /// The function reads the recorded id and decrypts nothing (I-11). The
    /// key id check can only refuse a manifest, never accept one, because
    /// only the MAC decides.
    ///
    /// # Errors
    ///
    /// - [`Error::NotSingleIdentity`] for a set with no identity.
    /// - [`Error::AmbiguousPin`] or [`Error::NoPin`] for version 2 with the
    ///   pin source. See [`Set::key_for`].
    /// - [`Error::MacSourceUnsupported`] for each other pair.
    pub fn key_id_for(&self, version: u32, mac_source: u32) -> Result<Vec<u8>, Error> {
        if self.identities.is_empty() {
            return Err(Error::NotSingleIdentity);
        }
        match (version, mac_source) {
            (VERSION_SCALAR, MAC_SOURCE_SCALAR) => Ok(Vec::new()),
            (VERSION_PIN, MAC_SOURCE_PIN) => Ok(self.pin_choice()?.mac_key_id.to_vec()),
            _ => Err(Error::MacSourceUnsupported),
        }
    }

    /// Gives the one pin of the run. At most one distinct pin is allowed for
    /// each run. The refusal is at the point of need, never at the load, so
    /// that a v1 manifest in a run with two bundles still opens. Go
    /// `pinChoice`.
    fn pin_choice(&self) -> Result<&PinSource, Error> {
        if self.pin_ambiguous {
            return Err(Error::AmbiguousPin);
        }
        self.pin.as_ref().ok_or(Error::NoPin)
    }

    /// Gives the MAC key of the pin. The first call unwraps the pin through
    /// the set and keeps the result for the set, also a failure. Each later
    /// call gives the kept key, or the kept error again, and unwraps nothing.
    /// Thus a pin that a plugin identity fails to unwrap starts the plugin
    /// one time in a run, not one time for each manifest copy. Go
    /// `pinMACKey`: the check of the pin choice comes first and is not kept.
    fn pin_mac_key(&self) -> Result<MacKey, Error> {
        let pin = self.pin_choice()?;
        // The lock is held during the unwrap, so two calls unwrap one time.
        let mut cached = self
            .pin_mac_key
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let kept = cached.get_or_insert_with(|| self.unwrap_pin_mac_key(pin));
        match kept {
            Ok(key) => Ok(key.copy()),
            Err(error) => Err(error.replay()),
        }
    }

    /// Unwraps the pin with the identities of the set, derives the MAC key,
    /// and checks the derived key id against the recorded id. The seed is
    /// cleared before the function returns. Go `unwrapPinMACKey`.
    ///
    /// # Errors
    ///
    /// - The error of the decrypt, unchanged, as in Go.
    /// - [`Error::PinCorrupt`] for a plaintext that is not 32 bytes or a seed
    ///   of another key id.
    fn unwrap_pin_mac_key(&self, pin: &PinSource) -> Result<MacKey, Error> {
        let (plaintext, _) = self.decrypt_bytes_at(&pin.pin)?;
        let seed = checked_seed(plaintext.expose(), &pin.mac_key_id)?;
        Ok(derive_pin_mac_key(seed.as_bytes()))
    }

    /// Gives the MAC key of the set for `version` and `mac_source`. Go
    /// `KeyFor`.
    ///
    /// For version 1, the key is that of the first identity with a scalar.
    /// This is an existence probe only, so that a run with no scalar fails
    /// closed before a manifest is read. It is not the key that a manifest
    /// is verified under: use [`Set::manifest_keys`] for that.
    ///
    /// For version 2 with the pin source, the key is HKDF-SHA256 of the seed
    /// in the pin. The pin is unwrapped at the first call only, and the
    /// result, also a failure, is kept for the set (I-11). The derived key
    /// id must be the recorded id.
    ///
    /// # Errors
    ///
    /// - [`Error::NotSingleIdentity`] for a set with no identity.
    /// - [`Error::NoScalar`] for version 1 if no identity has a scalar.
    /// - For version 2 with the pin source: [`Error::AmbiguousPin`] if two
    ///   bundles record different key ids, [`Error::NoPin`] with no bundle,
    ///   the error of the decrypt of the pin, unchanged, and
    ///   [`Error::PinCorrupt`] for a seed that is not 32 bytes or that
    ///   derives another key id.
    /// - [`Error::MacSourceUnsupported`] for each other pair.
    pub fn key_for(&self, version: u32, mac_source: u32) -> Result<MacKey, Error> {
        if self.identities.is_empty() {
            return Err(Error::NotSingleIdentity);
        }
        match (version, mac_source) {
            (VERSION_SCALAR, MAC_SOURCE_SCALAR) => self
                .identities
                .iter()
                .find(|identity| identity.has_scalar())
                .ok_or(Error::NoScalar)?
                .manifest_mac_key(),
            (VERSION_PIN, MAC_SOURCE_PIN) => self.pin_mac_key(),
            _ => Err(Error::MacSourceUnsupported),
        }
    }

    /// Gives a new view of the set for one manifest.
    pub fn manifest_keys(&self) -> ManifestKeys<'_> {
        ManifestKeys {
            set: self,
            opener: Cell::new(None),
        }
    }
}

/// The view of a [`Set`] that opens one manifest. Go `ManifestKeys`.
///
/// The view is the opener and the MAC key source of `envelope_manifest::open`.
/// D8 does not let this crate depend on `envelope-manifest`, so the caller
/// implements the two traits of that crate with these methods:
///
/// - `Opener::decrypt_bytes` calls [`ManifestKeys::decrypt_bytes`].
/// - `MacKeySource::key_id_for` calls [`ManifestKeys::key_id_for`].
/// - `MacKeySource::key_for` calls [`ManifestKeys::key_for`].
///
/// The binding is for one manifest, not for the run: two v1 manifests in
/// one run can be opened by different identities, and the MAC key of each
/// manifest comes from the identity that decrypted that blob (I-10). The
/// view records that identity. Thus the opens of one view must not
/// interleave, and the view is not `Sync`.
///
/// Do not try each loaded scalar until one MAC verifies. Then a manifest
/// encrypted to one identity and authenticated under another would open:
/// that is each identity of the set, not the identity that can decrypt this
/// blob.
pub struct ManifestKeys<'a> {
    set: &'a Set,
    /// The index of the identity that opened the last blob, or `None`.
    opener: Cell<Option<usize>>,
}

impl fmt::Debug for ManifestKeys<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManifestKeys")
            .field("opener", &self.opener.get())
            .finish_non_exhaustive()
    }
}

impl ManifestKeys<'_> {
    /// Decrypts `blob` with the set and records the identity that opened it.
    /// A failure records no identity. A later [`ManifestKeys::key_for`] for
    /// version 1 reads that record.
    ///
    /// # Errors
    ///
    /// The errors of [`Set::decrypt_bytes`].
    pub fn decrypt_bytes(&self, blob: &[u8]) -> Result<Secret<Vec<u8>>, Error> {
        let result = self.set.decrypt_bytes_at(blob);
        self.opener.set(result.as_ref().ok().map(|(_, at)| *at));
        result.map(|(plain, _)| plain)
    }

    /// Gives the MAC key id of the set. A key id belongs to the pin of the
    /// run, not to the identity that opened the blob. The function decrypts
    /// nothing (I-11).
    ///
    /// # Errors
    ///
    /// The errors of [`Set::key_id_for`].
    pub fn key_id_for(&self, version: u32, mac_source: u32) -> Result<Vec<u8>, Error> {
        self.set.key_id_for(version, mac_source)
    }

    /// Gives the MAC key of this manifest. For version 1 with the scalar
    /// source, the key is the key of the recorded opener. Each other pair
    /// goes to the set.
    ///
    /// The pin unwrap for version 2 decrypts through the set. It does not
    /// change the recorded opener of this view.
    ///
    /// # Errors
    ///
    /// - [`Error::NoScalar`] for version 1 if no identity is recorded, or if
    ///   the recorded identity has no scalar. Another scalar of the set is
    ///   never tried.
    /// - The errors of [`Set::key_for`] for each other pair.
    pub fn key_for(&self, version: u32, mac_source: u32) -> Result<MacKey, Error> {
        if (version, mac_source) != (VERSION_SCALAR, MAC_SOURCE_SCALAR) {
            return self.set.key_for(version, mac_source);
        }
        // The recorded opener only. Another scalar of the set must not be
        // tried.
        let at = self.opener.get().ok_or(Error::NoScalar)?;
        self.set.identities[at].manifest_mac_key()
    }
}

#[cfg(test)]
mod tests;
