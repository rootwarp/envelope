//! The usage lines, the summaries and the descriptions. Each constant is
//! copied from `cmd/envelope/usage.go` in the phase of its command.

/// The usage line of `keygen`.
pub(crate) const USAGE_KEYGEN: &str = "envelope keygen  -out identity.txt";

/// The usage lines of `bind`, one for each mode. Go `usageBind`: the lines
/// `usageBindCreate`, `usageBindAdd` and `usageBindReplace`.
pub(crate) const USAGE_BIND: &str = "\
envelope bind    -identity stub.txt -recipient age1... -out bundle.txt
envelope bind    -bundle bundle.txt -add-recipient age1...
envelope bind    -bundle bundle.txt -replace-identity stub.txt";

/// The usage line of `split`.
pub(crate) const USAGE_SPLIT: &str =
    "envelope split   -identity identity.txt -in secret.bin -out shards/ [-k 3] [-n 5]";

/// The usage line of `restore`.
pub(crate) const USAGE_RESTORE: &str =
    "envelope restore -identity identity.txt -in shards/ -out secret.bin";

/// The usage line of `verify`.
pub(crate) const USAGE_VERIFY: &str = "envelope verify -identity identity.txt -in shards/";

/// The usage line of `recipient`.
pub(crate) const USAGE_RECIPIENT: &str = "envelope recipient -identity identity.txt";

/// The usage line of `help`.
pub(crate) const USAGE_HELP: &str = "envelope help [command]";

/// The usage line of `completion`. It comes after the line of `help`.
pub(crate) const USAGE_COMPLETION: &str = "envelope completion bash|zsh|fish";

/// The usage line of `-version`. It is the last line of the usage text.
pub(crate) const USAGE_VERSION: &str = "envelope -version";

/// The summary of the binary on the root help page.
pub(crate) const SUMMARY_ROOT: &str =
    "encrypt one file with age, then Reed-Solomon it into n shards";

/// The summary of `keygen`.
pub(crate) const SUMMARY_KEYGEN: &str = "create an identity file";

/// The summary of `bind`.
pub(crate) const SUMMARY_BIND: &str = "create or update an identity bundle";

/// The summary of `split`.
pub(crate) const SUMMARY_SPLIT: &str = "encrypt a file and write n shards";

/// The summary of `restore`.
pub(crate) const SUMMARY_RESTORE: &str = "restore a file from k shards";

/// The summary of `verify`.
pub(crate) const SUMMARY_VERIFY: &str = "check whether a shard set would restore";

/// The summary of `recipient`.
pub(crate) const SUMMARY_RECIPIENT: &str = "print the public recipient of an identity file";

/// The summary of `help`.
pub(crate) const SUMMARY_HELP: &str = "show help for envelope or one command";

/// The summary of `completion`. The `urfave/cli` text of the Go binary also
/// names Powershell. The port has no Powershell script (known-differences.md).
pub(crate) const SUMMARY_COMPLETION: &str = "Output shell completion script for bash, zsh, or fish";

/// The description of `completion`. It is the `urfave/cli` text of the Go
/// binary without Powershell. bash uses `eval`, because `source` of a
/// process substitution does nothing in bash 3.2.
pub(crate) const DESCRIPTION_COMPLETION: &str =
    "Output shell completion script for bash, zsh, or fish.
Source the output to enable completion.

# .bashrc
eval \"$(envelope completion bash)\"

# .zshrc
source <(envelope completion zsh)

# fish
envelope completion fish > ~/.config/fish/completions/envelope.fish";

/// The description of `keygen`.
pub(crate) const DESCRIPTION_KEYGEN: &str = "Writes one native age identity line, mode 0600.
Prints nothing on success and refuses to overwrite: identity file already exists (exit 1).
Losing the identity is unrecoverable.

Examples:
  envelope keygen -out identity.txt";

/// The description of `bind`.
pub(crate) const DESCRIPTION_BIND: &str = "Creates or updates an identity bundle. Bind creates no key material on a device: generate or import keys with the plugin itself, then pass the identity file it prints.

Three modes; exactly one of:
  -identity FILE -recipient AGE1 -out FILE   create a bundle (0 plugin interactions; encryption is to recipient strings)
  -bundle FILE -add-recipient AGE1           re-wrap the same seed to more recipients (1 plugin interaction; never mints a seed)
  -bundle FILE -replace-identity FILE        swap identity lines; pin ciphertext copied verbatim (0 plugin interactions)

-identity, -recipient, -add-recipient and -replace-identity may be repeated.
Prints nothing on success. Create refuses to overwrite: identity file already exists (exit 1).
A conflict or a missing pair is usage (exit 2).

Examples:
  envelope bind -identity stub.txt -recipient age1... -out bundle.txt
  envelope bind -bundle bundle.txt -add-recipient age1...
  envelope bind -bundle bundle.txt -replace-identity stub.txt";

/// The description of `split`. It is the full Go text, also the sentences
/// about a bundle, which comes in a later phase.
pub(crate) const DESCRIPTION_SPLIT: &str = "Protects -in using the identity from keygen, or a bundle from bind.
Optional -recipient replaces the recorded recipient set for this split only; it never rewrites the bundle.
Constraint: 1 ≤ k < n ≤ 256. -out must be absent or empty; created 0700 if absent.
manifest.age is written last. A directory without it is an incomplete split — delete it and run again.

Examples:
  envelope split -identity identity.txt -in secret.bin -out shards/ -k 3 -n 5
  envelope split -identity bundle.txt -in secret.bin -out shards/";

/// The description of `restore`.
pub(crate) const DESCRIPTION_RESTORE: &str = "Restores a file from at least k shards and a manifest.age in -in.
-identity may be repeated. Identities are tried in the order given.
-in may be repeated. Directories are searched in the order given; the first usable copy of each shard wins. A manifest is needed in at least one of them.
The result is mode 0600. An existing -out is overwritten.
Only a leftover .partial blocks restore; an existing destination file is replaced without asking.

Examples:
  envelope restore -identity identity.txt -in shards/ -out secret.bin
  envelope restore -identity identity.txt -in /mnt/a -in /mnt/b -in /mnt/c -out secret.bin";

/// The description of `verify`.
pub(crate) const DESCRIPTION_VERIFY: &str = "Checks whether a shard set would restore, without writing a file.
healthy and degraded exit 0; damaged and unrestorable exit 1 with the report still on stdout.
The identity is required because the manifest is encrypted. -in is not modified.
-identity may be repeated. Identities are tried in the order given.
-in may be repeated. Directories are searched in the order given; the first usable copy of each shard wins. A manifest is needed in at least one of them.
restore stops at the first usable copy of each shard, so checking every stored copy is what verify is for.

Examples:
  envelope verify -identity identity.txt -in shards/
  envelope verify -identity identity.txt -in /mnt/a -in /mnt/b -in /mnt/c";

/// The description of `recipient`.
pub(crate) const DESCRIPTION_RECIPIENT: &str = "Prints the public age1 recipient of -identity.
A file identity prints one line. A bundle prints the recorded set, one per line, in bundle order.
A plugin identity stub has no local recipient; record it with bind, or get it from the plugin's own listing.
Never prints the secret key. The identity file is not modified.

Examples:
  envelope recipient -identity identity.txt
  envelope recipient -identity bundle.txt";
