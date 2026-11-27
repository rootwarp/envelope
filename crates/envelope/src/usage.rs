//! The usage lines, the summaries and the descriptions. Each constant is
//! copied from `cmd/envelope/usage.go` in the phase of its command.

/// The usage line of `help`.
pub(crate) const USAGE_HELP: &str = "envelope help [command]";

/// The usage line of `-version`. It is the last line of the usage text.
pub(crate) const USAGE_VERSION: &str = "envelope -version";

/// The summary of the binary on the root help page.
pub(crate) const SUMMARY_ROOT: &str =
    "encrypt one file with age, then Reed-Solomon it into n shards";

/// The summary of `help`.
pub(crate) const SUMMARY_HELP: &str = "show help for envelope or one command";
