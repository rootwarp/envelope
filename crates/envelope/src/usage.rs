//! The usage lines, the summaries and the descriptions. Each constant is
//! copied from `cmd/envelope/usage.go` in the phase of its command.

/// The usage line of `keygen`.
pub(crate) const USAGE_KEYGEN: &str = "envelope keygen  -out identity.txt";

/// The usage line of `recipient`.
pub(crate) const USAGE_RECIPIENT: &str = "envelope recipient -identity identity.txt";

/// The usage line of `help`.
pub(crate) const USAGE_HELP: &str = "envelope help [command]";

/// The usage line of `-version`. It is the last line of the usage text.
pub(crate) const USAGE_VERSION: &str = "envelope -version";

/// The summary of the binary on the root help page.
pub(crate) const SUMMARY_ROOT: &str =
    "encrypt one file with age, then Reed-Solomon it into n shards";

/// The summary of `keygen`.
pub(crate) const SUMMARY_KEYGEN: &str = "create an identity file";

/// The summary of `recipient`.
pub(crate) const SUMMARY_RECIPIENT: &str = "print the public recipient of an identity file";

/// The summary of `help`.
pub(crate) const SUMMARY_HELP: &str = "show help for envelope or one command";

/// The description of `keygen`.
pub(crate) const DESCRIPTION_KEYGEN: &str = "Writes one native age identity line, mode 0600.
Prints nothing on success and refuses to overwrite: identity file already exists (exit 1).
Losing the identity is unrecoverable.

Examples:
  envelope keygen -out identity.txt";

/// The description of `recipient`.
pub(crate) const DESCRIPTION_RECIPIENT: &str = "Prints the public age1 recipient of -identity.
A file identity prints one line. A bundle prints the recorded set, one per line, in bundle order.
A plugin identity stub has no local recipient; record it with bind, or get it from the plugin's own listing.
Never prints the secret key. The identity file is not modified.

Examples:
  envelope recipient -identity identity.txt
  envelope recipient -identity bundle.txt";
