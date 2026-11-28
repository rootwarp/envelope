# Known differences between the Rust binary and the Go binary

This file lists each accepted difference between the Rust binary `envelope`
in `crates/` and the Go binary `envelope-legacy` in `legacy/cmd/envelope`.
Each entry gives the difference and the reason. A difference that is not in this file is a defect of the Rust binary.

`scripts/interop.sh differential` runs both binaries on the same input and
compares the results. The section [The differential run](#the-differential-run)
has one row for each accepted difference of that run, and the script reads
it.

## Help layout

The Go binary takes the layout of its help pages from `urfave/cli`. The Rust
binary writes its help pages from its command table, its flag tables and the
same summary and description constants. The behaviour is the same:

- `help`, `help <command>`, `h`, and `-h`, `-help` or `--help` at the root or
  after a command print a page on stdout. stderr is empty and the exit code is
  0.
- A help flag before a parse error gives help. A parse error before a help flag
  gives the usage error.
- After a help flag and a parse error, the page is the page of the current
  command, and the positional arguments have no effect. With a help flag, an
  empty first positional argument is no topic.
- A write error on stdout during help gives exit code 0 and an empty stderr,
  because the help printer of the Go binary discards the error. A pipe with no
  reader stops the process with SIGPIPE.
- A usage error of `help` prints the usage text on stderr and gives exit code
  2. The text does not echo the token of the operator.

The text of a page has these differences:

- Each flag has one dash, as in the usage lines and in `docs/usage.md`. For
  example, the Rust binary shows `-identity FILE` and `-help, -h`. The Go
  binary shows two dashes for a name with more than one letter, for example
  `--identity FILE` and `--help, -h`.
- The page of the `help` command shows the usage line `envelope help
  [command]`. The Go binary shows `envelope help [options]`. After a parse
  error, for example `help -h -bogus`, the Go binary shows `envelope help`.
  The Rust binary shows `envelope help [command]` in each case.
- The summary of `completion` is `Output shell completion script for bash,
  zsh, or fish`, on the root page and on the page of `completion`. The Go
  text also names Powershell. The description of `completion` has no
  Powershell part, and its bash line is `eval "$(envelope completion
  bash)"`. The Go line is `source <(envelope completion bash)`.
- The page of `completion` shows the usage line `envelope completion
  bash|zsh|fish` and has no `COMMANDS` section. The Go page shows
  `envelope completion [command [command options]]` and a `COMMANDS`
  section with the four shells. The page of `completion bash` shows
  `envelope completion bash`. The Go page shows `envelope completion bash
  [options]`.

The sections, the order of the sections, the indent, the columns, the text of
each flag and the default value of an integer flag are the same as in the Go
binary, except on the page of `completion`.

## Shell completion

The Go binary takes its completion scripts from `urfave/cli`. Each Go script
calls the binary with the hidden flag `--generate-shell-completion` to get
the words. The Rust binary writes three static scripts from its command
table and its flag tables (architecture section 10). A Rust script calls no
command of the binary. It completes the command names, the flag names of the
current command, and file names after a path flag. The text of each script
is different from the Go text.

The Rust binary has no hidden flag and no Powershell script. These inputs
give a different result:

| Input | Go binary | Rust binary |
|---|---|---|
| `envelope --generate-shell-completion` | one line `<name>:<summary>` for each command on stdout, exit code 0 | `flag provided but not defined: -generate-shell-completion`, the usage text, exit code 2 |
| A command line of a command whose last argument is `--generate-shell-completion`, for example `split -identity id.txt -in secret.bin -out shards/ --generate-shell-completion`. The flag can also be the value of a flag, for example `keygen -out --generate-shell-completion` or `restore -identity id.txt -in shards/ -out --generate-shell-completion` | the completion words of the command or an empty stdout, exit code 0. The command does not run | `flag provided but not defined: -generate-shell-completion`, the usage line of the command, exit code 2. The command does not run. The check comes after the parse of the flags and before the check of the required flags, so an earlier parse error, for example `split -bogus --generate-shell-completion`, gives its own text |
| `help --generate-shell-completion`, `completion --generate-shell-completion` and `completion <shell> --generate-shell-completion` | the words of the command on stdout, or an empty stdout, exit code 0 | `flag provided but not defined: -generate-shell-completion`, the usage line of `help` or of `completion`, exit code 2 |
| `-h --generate-shell-completion` at the root, after a command, after `help`, after `completion` and after `completion <shell>`, for example `keygen -h --generate-shell-completion` | the completion words of the help flag or of `completion`, for example `--help:show help` at the root, or an empty stdout, for example for `keygen -h --generate-shell-completion` and `completion bash -h --generate-shell-completion`, exit code 0 | the help page of the root, of the command, of `help`, of `completion` or of the shell on stdout, exit code 0 |
| `completion pwsh` | a Powershell script on stdout, exit code 0 | `completion needs one of: bash, zsh, fish`, the usage line of `completion`, exit code 2 |
| `completion pwsh <argument>` | `unexpected positional argument`, the usage line of `completion`, exit code 2 | `completion needs one of: bash, zsh, fish`, the usage line of `completion`, exit code 2 |
| `completion -h pwsh` | the help page of `completion pwsh`, exit code 0 | the usage text, exit code 2 |

No row changes a file in either binary. Both binaries print the version
for `-version --generate-shell-completion`. Both binaries run the command
if the flag is not the last argument, for example in `keygen
-out=--generate-shell-completion`, which writes the identity file
`--generate-shell-completion`. The reasons:

- Only the Go scripts use the hidden flag. The Rust scripts do not need it.
- A Go script that stays installed after the cutover runs the Rust binary
  with the flag as the last argument. The refusal makes sure that a
  command line whose last argument is the flag never runs a command, also
  if the flag is the value of `-out`. The refusal does not cover each run
  of a Go script. The Go bash script uses `eval`, so a word that starts
  with `#` before the cursor makes the flag a comment. Then the command
  line runs with no flag, for example `keygen -out identity.txt`, in the
  Go binary and in the Rust binary. Replace the Go completion script with
  the script of the Rust binary at the cutover.
- The port has no Windows support (PRD non-goals), so it has no Powershell
  script.

Each other command line of `completion` gives the same stdout, stderr and
exit code in both binaries, except the text of a script and of a help page.

## The version lines

`-version` prints a different set of lines. Both binaries print the lines on
stdout, with an empty stderr and exit code 0:

| Binary | Lines |
|---|---|
| Go binary | `envelope <the module version of the build>`, for example `envelope (devel)`, then `filippo.io/age v1.3.1` and `github.com/klauspost/reedsolomon v1.14.2` |
| Rust binary | `envelope 0.2.0`, then one line `<crate> <version>` for each primitive crate of `Cargo.lock`, for example `x25519-dalek 3.0.0` and `ml-kem 0.3.4` |

The reason: the Rust binary does not use `filippo.io/age` or
`klauspost/reedsolomon`. Its cryptography and its coder come from the
primitive crates (architecture AD-2), so the lines name those crates. The
first word of the first line is `envelope` in both binaries. A positional
argument after `-version` does not change the lines of either binary.

## The close of a file

The Go binary checks the error of `close` after it syncs a new identity
file, after it syncs the `.partial` file of `restore`, and after it syncs
each shard and `manifest.age.tmp` of `split`. The Go text of that failure
is `close <path>: <error>`. The Rust standard library gives no
error of `close`, so the Rust binary never gives this text. The Rust binary
closes each file only after a successful sync, so the data is on the disk
before the close.

## Out of memory in split

The Go binary and the Rust binary hold the ciphertext of `split` in memory.
If the system refuses memory, the Go runtime prints `fatal error: out of
memory` and the Go binary stops with exit code 2. The Rust binary stops
with the signal SIGABRT (exit code 134 in a shell) and prints `memory
allocation of <n> bytes failed`. Neither binary removes the files that it
made before the stop. If the memory runs out in the encrypt, `-out` stays
as an empty directory with mode 0700 in both binaries.

## Recipient strings

The Rust binary finds the class of a recipient string from its bech32
human-readable part, as the Go binary does. The rules apply to each
recipient string that the binary parses, for example a `-recipient` value
and a recorded recipient of a bundle. These rows are different:

| Input | Go binary | Rust binary |
|---|---|---|
| A plugin recipient `age1<name>1…`, for example `age1envfixture1qy94xp7l` of `fixtures/v2-plugin-and-native/bundle.txt` | uses the recipient. The plugin `age-plugin-<name>` starts when the file key is wrapped | `ErrBadRecipient` with the text `not an age recipient: "<string>": this build has no plugin support (use envelope-legacy)`. No process starts |
| A plugin recipient with a plugin name of more than 79 characters | uses the recipient, as in the row above | `ErrBadRecipient` with the text `not an age recipient: "<string>"`, with no plugin reason |
| An identity file or an identity bundle with a plugin identity line whose plugin name has more than 71 characters, that is a human-readable part `AGE-PLUGIN-<name>-` of more than 83 characters | reads the file, and the plugin line is an identity of the run | `identity file is invalid` for the full file. No process starts |
| A string that holds the prefix of an identity line, in uppercase or in lowercase, for example an X25519 identity line in place of its recipient | `ErrBadRecipient` with the text `not an age recipient: "<the line>"` | `ErrBadRecipient` with the text `not an age recipient: the value is an identity line, which is secret` |
| `split -recipient` with a mixed set: a hybrid recipient and an X25519 recipient, in each order, with each identity | `incompatible recipients: can't mix post-quantum and classic recipients, or the file would be vulnerable to quantum computers`, exit code 1. `-out` is made with mode 0700 before the encrypt refuses the set, and stays empty. A missing `-in` gives `open <in>: no such file or directory` after `-out` is made. A low-order X25519 key, also in a hybrid recipient, gives `failed to wrap key for recipient #<i>: …` if age wraps it before the first label mismatch | the same texts and exit code 1. `-out` is not made |
| `split -recipient` with a mixed set, when the mkdir or the chmod of `-out` fails for a reason that a stat does not show, or when `-in` is a path that the mkdir of Go makes. Examples: a parent of `-out` with no write permission (`mkdir ro/o: permission denied`), an empty `-out` whose chmod fails (`-out /var/empty` gives `chmod /var/empty: operation not permitted`), and `-in same -out same` | the error of the mkdir or of the chmod, exit code 1. For `-in same -out same`, the text of the mixed set, exit code 1 | the next error that a check with no change finds, for example `open nope: no such file or directory` for a missing `-in`, else the error of the label check: the text of the mixed set, or the wrap error of a low-order key. Exit code 1. No file changes |

The reasons:

- The Rust binary has no plugin support, and it starts no process (I-13).
  The reason of the first row names the Go binary, which has plugin
  support.
- The `bech32` crate refuses a human-readable part of more than 83
  characters. The Go decoder has no limit.
- No error text of the Rust binary holds an identity line (I-17). The Go
  binary quotes each string that it refuses.
- The Rust binary checks the label rule of age for the `-recipient` set
  before it touches a file, with the wraps of age in list order. Go checks
  the rule in the encrypt, after it makes `-out` and opens `-in`. The Rust binary gives each error of these
  two steps that a check with no change finds: a `-out` with an entry, a
  `-out` that is not a directory, a parent of `-out` that is not a
  directory, and a `-in` that does not open.

## Plugin identities and hardware recipients

The Rust binary has no plugin support (FR-RS-11). It loads an `AGE-PLUGIN-`
identity line, and starts no process. The attempt of that identity fails
with the diagnosis `plugin identity cannot decrypt: this build has no
plugin support (use envelope-legacy)`, and the other identities are still
tried. The Go binary starts the plugin `age-plugin-<name>` and asks for a
PIN on the terminal. Thus these rows are different. Each row of the Go
binary is for a machine with the plugin and a terminal. The Rust row is the
same on each machine.

| Input | Go binary | Rust binary |
|---|---|---|
| `restore` or `verify` with `fixtures/v2-plugin-and-native/bundle.txt` alone: the only identity is a plugin stub | stderr `using <path of the plugin>`, then the plugin unwraps the pin and decrypts, exit code 0. With no terminal: `this identity needs a PIN and there is no terminal to ask on`, exit code 1 | `plugin identity cannot decrypt: this build has no plugin support (use envelope-legacy): <in>/manifest.age`, exit code 1, no report, no file changes |
| `restore` or `verify` with a bundle that holds a plugin stub and a native identity that opens the set, for example `-identity bundle.txt -identity paper.txt` of `fixtures/v2-plugin-and-native`, or `-identity id.txt -identity stub.txt` | stderr `this run needs <n> plugin interactions, each of which may prompt` before the other lines. Exit code 0 | the same exit code, files and stdout. stderr has no line about the plugin |
| `split` with a bundle that records a plugin recipient and no `-recipient`, for example `fixtures/v2-plugin-and-native/bundle.txt` | the plugin wraps the file key, and the split writes a v2 shard set, exit code 0. With no plugin on `PATH`: `failed to wrap key for recipient #0: ...`, exit code 1, and an empty `-out` | `the identity bundle records a recipient that this build cannot encrypt to; give native recipients with -recipient: not an age recipient: "<string>": this build has no plugin support (use envelope-legacy)`, exit code 1. `-out` is not made |
| `split -recipient <native>` with a bundle whose only identity is a plugin stub | the plugin unwraps the pin, and the split writes a v2 shard set, exit code 0. With no terminal: `this identity needs a PIN and there is no terminal to ask on`, exit code 1, and an empty `-out` | `identity bundle pin: plugin identity cannot decrypt: this build has no plugin support (use envelope-legacy)`, exit code 1, and an empty `-out` with mode 0700 |
| `bind -bundle bundle.txt -add-recipient <native>` with a bundle that records a plugin recipient | the plugin unwraps the pin, and the seed is wrapped to the larger set, exit code 0. With no terminal: `this identity needs a PIN and there is no terminal to ask on`, exit code 1 | `not an age recipient: "<string>": this build has no plugin support (use envelope-legacy)`, the usage lines of `bind`, exit code 2, no file changes |
| A split to one plugin recipient | the warning `only one recipient (<string>): if that key is lost, ...` | no warning: the Rust binary refuses each plugin recipient before the split |

The reasons:

- The Rust binary has no plugin support, and it starts no process (I-13).
  Each Rust text that is not a Go text names `envelope-legacy`, the Go
  binary.
- The Go lines about the plugin describe the plugin interactions. The Rust
  binary has none.
- A recorded plugin recipient cannot be the recipient set of a Rust split.
  The text names `-recipient`, because `split -recipient` with native
  recipients works with that bundle if a native identity unwraps the pin.
- `bind -add-recipient` parses the full recipient set before the unwrap, as
  Go does. The Rust parse refuses the recorded plugin recipient with
  `ErrBadRecipient`, and the binary gives the usage error of Go `bindAction`
  for that sentinel.

## The text of a cancel

A signal sets the cancel token. The Rust identity set reads the token
before each identity attempt and gives one error. The Go identity set
reads it only before an attempt of a plugin identity, and it joins one
error for each native identity that it tries. The age stream reader of Go
also gives its own text for an error of the end check. Thus a signal in
three windows gives a different stderr. The exit code and the file effect
are the same:

| Window of the signal | Go binary | Rust binary |
|---|---|---|
| After the shard scan and before the first read of the payload header, for example in the reconstruction of a large set, in `restore` or `verify` | One line for each native identity in `-identity` order: `payload: failed to read header: parsing age header: failed to read intro: context canceled` for the first identity, and `failed to read header: parsing age header: failed to read intro: context canceled` for each other identity. Exit code 1, no report. `restore` removes its `.partial` and does not change `-out` | One line: `payload: context canceled`. Exit code 1, no report. `restore` removes its `.partial` and does not change `-out` |
| In the decrypt of `manifest.age`, in `restore` or `verify`, also of the second or a later copy of `manifest.age` with many `-in` directories | `context canceled` (from the first shard read), exit code 1, no report, no file changes | One line: `context canceled: <path of the manifest.age of the decrypt>`, exit code 1, no report, no file changes |
| After the last payload chunk authenticates and before the reader checks for the end of the file, in `restore` or `verify` | `payload: non-EOF error reading after end of encrypted file: context canceled` (`internal/stream/stream.go` of `filippo.io/age` v1.3.1), exit code 1, no report. `restore` removes its `.partial` and does not change `-out` | `payload: context canceled`, exit code 1, no report. `restore` removes its `.partial` and does not change `-out` |

The Go binary built from this tree gave the lines of the first row for
`verify -identity other.txt -identity id.txt` and for `verify -identity
id.txt` with a SIGINT 0.15 s to 0.2 s after the start, on a `(3, 5)` set of
300 MiB with `shard-00` and `shard-01` removed. A signal at each other
point of the copy of the payload gives `payload: context canceled` in each
binary. The second signal stops each binary.

## AGEDEBUG=plugin

With `AGEDEBUG=plugin`, the Go binary writes this line first on stderr for
each command except `-version`:

```text
AGEDEBUG=plugin is set; this is unsafe with a real secret because it writes the PIN to stderr
```

The Rust binary writes no line, and the variable has no effect
(architecture section 10). The reason: the Rust binary starts no plugin, so
no plugin protocol and no PIN can go to stderr. The exit codes, stdout and
the file effects are the same. A later phase of the port that adds plugins
adds the warning and removes this section.

## Age headers with no stanza or with an scrypt stanza

The Rust reader of age files (`envelope-age`) uses the class of the age
specification for three headers that no Envelope writer makes. The age CLI
can write the second one (`age -p` gives a header with one scrypt stanza), but
no Envelope binary reads or writes passphrase files. The Go binary uses the class of `filippo.io/age` v1.3.1 with no
passphrase. The reviewer of the Rust reader ran `restore` of the Go binary on
the v1 set of `fixtures/v1-shardset` with a crafted `manifest.age`:

| `manifest.age` header | Go binary | Rust binary |
|---|---|---|
| No stanza | `no identity matched the file: <identity>`, exit code 1 | header failure |
| One scrypt stanza and no other stanza | `no identity matched the file: <identity>`, exit code 1 | header failure |
| An scrypt stanza and an X25519 stanza for the identity, in each order | the restore succeeds, exit code 0 | header failure |

A header failure is the class of `malformed age file`. The Rust binary gives
this class the text `malformed age file: manifest.age` and exit code 1 when
the restore pipeline maps the classes of `envelope-age` to the Go texts.

The reason: the specification requires one or more stanzas, and it refuses
an scrypt stanza for a reader with no passphrase. Envelope has no passphrase.
The C2SP vectors `scrypt_and_x25519` and `empty` expect a header failure, and
the list of vectors in `fixtures/vectors/README.md` uses this rule.

No set that the Go binary wrote has such a header:

- `age.Encrypt` refuses a list of no recipients (`no recipients specified`),
  so each Go-written header has a stanza.
- The Go binary has no passphrase path
  (`legacy/internal/key/recipients.go`), so it writes no scrypt stanza.
- An scrypt recipient of `filippo.io/age` has a random label. `age.Encrypt`
  refuses recipients with different labels, so no age writer puts an scrypt
  stanza and an X25519 stanza in one header.

## The JSON reader of the manifest

The Go binary reads the manifest body with `encoding/json`. The Rust binary
(`envelope-manifest`) reads it with a port of the Go syntax check and of the
Go decode rules, and it reads each value with `serde_json` (AD-10). The two
readers use the same rules for these points:

- The text of a syntax error and of a base64 error.
- The members in the order of the text, and the first error of the text.
- The key match: the exact name first, then the Go fold of the name. Thus
  `"K"`, `"MAC"`, the Kelvin sign and the long s match a field, as in Go.
- A later value of a key replaces the earlier one. `null` keeps a number
  and clears a byte field and the digest list.
- A byte field as base64 or as an array of numbers from 0 to 255.
- The value of an unknown key is not decoded.

The two readers differ for these bodies, and no Envelope binary writes them:

| Manifest body | Go binary | Rust binary |
|---|---|---|
| A value of the wrong JSON type, or a number that is not an integer in the range of the field, for example `"k":3.5`, `"k":"3"` or `"version":-1` | `json: cannot unmarshal ...` | `manifest failed shape validation` |
| A top-level value that is not an object or `null`, for example `[]` | `json: cannot unmarshal ... into Go value of type manifest.Manifest` | `manifest failed shape validation` |
| `null` inside an array of byte numbers, for example `"mac":[1,null]` | the byte at that position keeps the value that the earlier value of the field left in memory, or 0 | `manifest failed shape validation` |

The reason: the Rust error enum has no variant for each Go type error, and
the architecture maps these values to the shape error (architecture section
6). Go decodes an array into the memory of the earlier slice, so the result
of the last row depends on memory that the Rust reader does not copy. The
first two rows change only the text of a refusal. The last row makes the
Rust reader stricter. The Rust binary never opens a body that the Go binary
refuses. The tests of `crates/envelope-manifest` hold each row.

The PRD named one more difference: the case of the JSON keys. That difference
is closed. The Rust reader matches a key with the Go fold, as the list above
gives, so a key in a different case opens in both binaries. This section is
the full list of the differences of the two JSON readers. A new difference
goes into this section, with a test in `crates/envelope-manifest`.

## The differential run

`scripts/interop.sh differential` runs the Rust binary and the Go binary on
the same input. The input is each case of `fixtures/malformed`, as a restore,
a verify and a recipient run, and a list of wrong command lines. Each case has
a key. The script compares four results of the two runs:

- `exit`: the exit code.
- `stdout`: the bytes on stdout.
- `stderr`: the bytes on stderr.
- `files`: the path, the type, the mode, the size and the SHA-256 of each
  entry of the run directory after the run.

`scripts/differential-gate.sh` reads the rows of the table below. A row
starts with the key in backticks. Then it gives the results that differ,
separated by commas, and the exit code of the Rust binary and of the Go
binary. The run fails in these conditions:

- The results of a case differ, and the table has no row for its key.
- A row names other results than the results that differ.
- The exit codes of a case are not the exit codes of its row.
- A row has a key that the script does not run.
- A row names `exit`, and its key does not start with `plugin/` or
  `completion/`.
- An exit code of a case is not 0, 1 or 2. Thus a panic (101), a run that
  the script stops after 60 seconds (124) and a signal fail the run.
- A refusal of a hybrid key or of a mixed v1 and v2 run (the keys
  `hybrid/` and `mixed/`) gives exit code 0, or changes a file of the run
  directory. A Go run with an accepted `files` difference can change files.

No case of `fixtures/malformed` differs. The exit code differs only for a
plugin case and for the hidden completion flag and the Powershell shell of the
Go completion scripts. The section of each row gives the reason.

| Key | Results | Exit codes (Rust, Go) | Section |
|---|---|---|---|
| `help/root-flag` | stdout | 0, 0 | [Help layout](#help-layout) |
| `help/root-command` | stdout | 0, 0 | [Help layout](#help-layout) |
| `help/keygen` | stdout | 0, 0 | [Help layout](#help-layout) |
| `help/keygen-flag` | stdout | 0, 0 | [Help layout](#help-layout) |
| `help/bind` | stdout | 0, 0 | [Help layout](#help-layout) |
| `help/bind-flag` | stdout | 0, 0 | [Help layout](#help-layout) |
| `help/split` | stdout | 0, 0 | [Help layout](#help-layout) |
| `help/split-flag` | stdout | 0, 0 | [Help layout](#help-layout) |
| `help/restore` | stdout | 0, 0 | [Help layout](#help-layout) |
| `help/restore-flag` | stdout | 0, 0 | [Help layout](#help-layout) |
| `help/verify` | stdout | 0, 0 | [Help layout](#help-layout) |
| `help/verify-flag` | stdout | 0, 0 | [Help layout](#help-layout) |
| `help/recipient` | stdout | 0, 0 | [Help layout](#help-layout) |
| `help/recipient-flag` | stdout | 0, 0 | [Help layout](#help-layout) |
| `help/completion` | stdout | 0, 0 | [Help layout](#help-layout) |
| `help/completion-flag` | stdout | 0, 0 | [Help layout](#help-layout) |
| `help/help-flag` | stdout | 0, 0 | [Help layout](#help-layout) |
| `version/flag` | stdout | 0, 0 | [The version lines](#the-version-lines) |
| `version/extra-argument` | stdout | 0, 0 | [The version lines](#the-version-lines) |
| `env/agedebug-version` | stdout | 0, 0 | [The version lines](#the-version-lines) |
| `completion/bash` | stdout | 0, 0 | [Shell completion](#shell-completion) |
| `completion/zsh` | stdout | 0, 0 | [Shell completion](#shell-completion) |
| `completion/fish` | stdout | 0, 0 | [Shell completion](#shell-completion) |
| `completion/pwsh` | exit, stdout, stderr | 2, 0 | [Shell completion](#shell-completion) |
| `completion/hidden-flag-root` | exit, stdout, stderr | 2, 0 | [Shell completion](#shell-completion) |
| `completion/hidden-flag-keygen` | exit, stderr | 2, 0 | [Shell completion](#shell-completion) |
| `hybrid/split-mixed` | files | 1, 1 | [Recipient strings](#recipient-strings) |
| `plugin/restore` | stderr | 1, 1 | [Plugin identities and hardware recipients](#plugin-identities-and-hardware-recipients) |
| `plugin/verify` | stderr | 1, 1 | [Plugin identities and hardware recipients](#plugin-identities-and-hardware-recipients) |
| `plugin/restore-with-paper` | stderr | 0, 0 | [Plugin identities and hardware recipients](#plugin-identities-and-hardware-recipients) |
| `plugin/verify-with-paper` | stderr | 0, 0 | [Plugin identities and hardware recipients](#plugin-identities-and-hardware-recipients) |
| `plugin/split` | stderr, files | 1, 1 | [Plugin identities and hardware recipients](#plugin-identities-and-hardware-recipients) |
| `plugin/split-native-recipient` | stderr | 1, 1 | [Plugin identities and hardware recipients](#plugin-identities-and-hardware-recipients) |
| `plugin/add-recipient` | exit, stderr | 2, 1 | [Plugin identities and hardware recipients](#plugin-identities-and-hardware-recipients) |
| `env/agedebug-keygen` | stderr | 2, 2 | [AGEDEBUG=plugin](#agedebugplugin) |
| `env/agedebug-restore` | stderr | 0, 0 | [AGEDEBUG=plugin](#agedebugplugin) |
| `env/agedebug-recipient` | stderr | 0, 0 | [AGEDEBUG=plugin](#agedebugplugin) |
