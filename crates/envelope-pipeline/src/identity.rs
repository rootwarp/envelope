//! The terminal check and the status lines of a run with a plugin identity.
//! The Go source is `internal/pipeline/identity.go`.
//!
//! - [`refuse_without_terminal`]: a set with a plugin identity and no
//!   native identity with a scalar needs the terminal. With no terminal, the
//!   run stops before any plugin starts. `restore`, `verify`, `split`
//!   (before the pin) and `bind -add-recipient` call it.
//! - [`note_first_plugin`]: `using <path>`, the absolute path of the first
//!   plugin binary, for `restore` and `verify` with no native scalar.
//! - [`announce_budget`]: the number of plugin interactions of `restore`
//!   and `verify`, before any plugin starts.
//!
//! A run with no plugin identity writes none of these lines, so its stderr
//! is the stderr of a run of the native identities only.

use std::io::Write;
use std::os::unix::ffi::OsStrExt;

use envelope_key::{Identity, Kind, Set};

use crate::Session;
use crate::error::Error;

/// Tells if the set has a plugin identity. Go `Set.Interactive`.
pub(crate) fn interactive(set: &Set) -> bool {
    set.identities()
        .iter()
        .any(|identity| identity.kind() == Kind::Plugin)
}

/// Tells if the set has a native identity with an X25519 scalar. Go
/// `nativeScalar`.
pub(crate) fn has_native_scalar(set: &Set) -> bool {
    set.identities()
        .iter()
        .any(|identity| identity.kind() == Kind::Native && identity.has_scalar())
}

/// Fails closed before a plugin starts if the run needs the terminal and
/// has none. Go `refuseInteractiveWithoutTerminal`.
///
/// A set with no plugin identity needs no terminal. A native identity with
/// a scalar never needs the terminal either: the natives come first, so a
/// set with both still opens a v1 set with no plugin interaction. Else the
/// check opens the terminal of the session, which the set then uses. It
/// never reads stdin, which can be the payload.
///
/// # Errors
///
/// [`Error::NoPinTerminal`] if the run has no terminal.
pub(crate) fn refuse_without_terminal(set: &Set, session: &Session) -> Result<(), Error> {
    if !interactive(set) || has_native_scalar(set) {
        return Ok(());
    }
    match session.terminal().terminal() {
        Some(_) => Ok(()),
        None => Err(Error::NoPinTerminal),
    }
}

/// Writes `using <path>` for the first plugin identity of the set, with the
/// absolute path of its binary. Go `noteFirstPlugin`. If the transport finds
/// no binary with an absolute path, the function writes nothing. It starts
/// no plugin. A line that cannot be written does not fail the run, as in Go.
pub(crate) fn note_first_plugin(set: &Set, session: &Session, status: &mut dyn Write) {
    let Some(name) = set.identities().iter().find_map(Identity::plugin_name) else {
        return;
    };
    let Some(path) = session.transport().resolve(name) else {
        return;
    };
    if !path.is_absolute() {
        return;
    }
    let line = [b"using ", path.as_os_str().as_bytes(), b"\n"].concat();
    let _ = status.write_all(&line);
}

/// Writes the interaction budget of the run before any plugin identity is
/// tried. Go `announceInteractionBudget`.
///
/// `dirs` is the number of `-in` directories after the dedup, and `copies`
/// is the number of different manifest blobs that the run read. The other
/// terms come from the set: the number of plugin identities, and the pin
/// site if a bundle gave a pin. A set with no plugin identity writes
/// nothing. A line that cannot be written does not fail the run.
pub(crate) fn announce_budget(status: &mut dyn Write, dirs: usize, copies: usize, set: &Set) {
    if !interactive(set) {
        return;
    }
    let plugins = set
        .identities()
        .iter()
        .filter(|identity| identity.kind() == Kind::Plugin)
        .count();
    let pin = usize::from(set.has_pin());
    let message = budget_message(dirs, copies, plugins, pin);
    if message.is_empty() {
        return;
    }
    let _ = status.write_all(format!("{message}\n").as_bytes());
}

/// The budget line. Go `budgetMessage`.
///
/// The best case is one interaction for each manifest copy, one for the
/// payload, and one for the pin site if `pin` is 1. Each plugin identity can
/// be tried at each site, so the upper bound is `plugins` times the best
/// case. The bound shows only for two or more plugin identities, because
/// with one the two numbers are equal.
///
/// The preamble about the directories and the copies is a separate line
/// only for more than one directory or more than one copy. The Go code
/// gives no preamble for one directory and one copy.
pub(crate) fn budget_message(dirs: usize, copies: usize, plugins: usize, pin: usize) -> String {
    if plugins < 1 {
        return String::new();
    }
    let best = copies + 1 + pin;
    let line = if plugins > 1 {
        format!(
            "this run needs {best} plugin interactions, up to {} if every identity is tried \
             \u{2014} each may prompt",
            plugins * best
        )
    } else {
        format!("this run needs {best} plugin interactions, each of which may prompt")
    };
    if dirs > 1 || copies > 1 {
        return format!("{};\n{line}", budget_preamble(dirs, copies));
    }
    line
}

/// The preamble of the budget line. Go `budgetPreamble`.
fn budget_preamble(dirs: usize, copies: usize) -> String {
    let directories = if dirs == 1 {
        "1 shard directory holds".to_owned()
    } else {
        format!("{dirs} shard directories hold")
    };
    let manifests = if copies == 1 {
        "1 manifest copy".to_owned()
    } else {
        format!("{copies} different manifest copies")
    };
    format!("{directories} {manifests}")
}

#[cfg(test)]
mod tests;
