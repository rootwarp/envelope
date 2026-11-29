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
and a recorded recipient of a bundle. Both binaries encrypt to a plugin
recipient `age1<name>1…` through the plugin `age-plugin-<name>`, with the
same texts. These rows are different:

| Input | Go binary | Rust binary |
|---|---|---|
| A plugin recipient with a plugin name of more than 79 characters, that is a human-readable part `age1<name>` of more than 83 characters | uses the recipient. The plugin `age-plugin-<name>` starts when the file key is wrapped | `ErrBadRecipient` with the text `not an age recipient: "<string>"`. No process starts |
| An identity file or an identity bundle with a plugin identity line whose plugin name has more than 71 characters, that is a human-readable part `AGE-PLUGIN-<name>-` of more than 83 characters | reads the file, and the plugin line is an identity of the run | `identity file is invalid` for the full file. No process starts |
| A string that holds the prefix of an identity line, in uppercase or in lowercase, for example an X25519 identity line in place of its recipient | `ErrBadRecipient` with the text `not an age recipient: "<the line>"` | `ErrBadRecipient` with the text `not an age recipient: the value is an identity line, which is secret` |
| `split -recipient` with a mixed set of native recipients only: a hybrid recipient and an X25519 recipient, in each order, with each identity | `incompatible recipients: can't mix post-quantum and classic recipients, or the file would be vulnerable to quantum computers`, exit code 1. `-out` is made with mode 0700 before the encrypt refuses the set, and stays empty. A missing `-in` gives `open <in>: no such file or directory` after `-out` is made. A low-order X25519 key, also in a hybrid recipient, gives `failed to wrap key for recipient #<i>: …` if age wraps it before the first label mismatch | the same texts and exit code 1. `-out` is not made |
| `split -recipient` with a mixed set of native recipients only, when the mkdir or the chmod of `-out` fails for a reason that a stat does not show, or when `-in` is a path that the mkdir of Go makes. Examples: a parent of `-out` with no write permission (`mkdir ro/o: permission denied`), an empty `-out` whose chmod fails (`-out /var/empty` gives `chmod /var/empty: operation not permitted`), and `-in same -out same` | the error of the mkdir or of the chmod, exit code 1. For `-in same -out same`, the text of the mixed set, exit code 1 | the next error that a check with no change finds, for example `open nope: no such file or directory` for a missing `-in`, else the error of the label check: the text of the mixed set, or the wrap error of a low-order key. Exit code 1. No file changes |
| A plugin that fails the wrap with a line that is not a stanza, for example `age-plugin-envgarbage` of the tests | `failed to wrap key for recipient #<i>: <name> plugin: malformed stanza opening line: "<the line>"`, exit code 1 | the same text with no quoted line, exit code 1 |
| A plugin that gives a stanza of the type `scrypt` in its wrap, in `bind` or `split` | writes the stanza in the header, exit code 0. A Go restore with a native identity of the set opens the set. A Rust restore refuses each header with an scrypt stanza | `failed to wrap key for recipient #<i>: malformed stanza: a type or an argument is empty or has a byte outside 33 to 126, or the type is scrypt`, exit code 1. `bind` writes no bundle. `split` leaves an empty `-out` |

The reasons:

- The `bech32` crate refuses a human-readable part of more than 83
  characters. The Go decoder has no limit.
- No error text of the Rust binary holds an identity line or a line of the
  plugin channel (I-17). The Go binary quotes each string that it refuses.
- The Rust binary checks the label rule of age for the `-recipient` set
  before it touches a file, with the wraps of age in list order. Go checks
  the rule in the encrypt, after it makes `-out` and opens `-in`. The Rust binary gives each error of these
  two steps that a check with no change finds: a `-out` with an entry, a
  `-out` that is not a directory, a parent of `-out` that is not a
  directory, and a `-in` that does not open.
- The check before `-out` is for a set of native recipients only, so it
  starts no plugin. A plugin gives its labels in its wrap. Thus a set with
  a plugin recipient gets the order and the texts of Go in each binary:
  `-out` is made, `-in` is opened, and the encrypt wraps in list order. For
  example, a plugin that is not on `PATH` at position 0 gives `failed to
  wrap key for recipient #0: …` before the text of a mixed set. The mode
  `Labels` of the fake plugin gives its label error.
- The Rust reader refuses each header with an scrypt stanza
  ([Age headers with no stanza or with an scrypt stanza](#age-headers-with-no-stanza-or-with-an-scrypt-stanza)).
  Thus the Rust writer refuses an scrypt stanza of a plugin. A set that
  the Rust binary writes is a set that the Rust binary can restore.

## The plugin process

The Rust binary starts a plugin with the rules of the Go client: an
absolute `PATH` entry, the temporary directory as the working directory,
and the stderr of the plugin to `/dev/null`. The texts of a failed start are
the Go texts. A first `age-plugin-<name>` in a relative entry of `PATH`
gives the same text in each binary, and the diagnosis of a plugin identity
puts it in the protocol class in each binary. One class is different:

| Input | Go binary | Rust binary |
|---|---|---|
| A plugin that sends `msg`, `request-secret`, `request-public` or `confirm`, in a wrap of `bind` or `split`, or in an unwrap of `restore`, `verify`, `split` or `bind -add-recipient` | with a terminal: shows the `msg` text on the terminal and answers `ok`, asks on the terminal for the value of a `request-secret` or a `request-public` and gives it, and answers a `confirm` after it shows the prompt. After 5 seconds with no answer of the plugin, it writes `waiting on age-plugin-<name>...` on the terminal. With no terminal: the answer `fail` | the answer `fail` to each of these commands, also with a terminal. No `waiting on` line. The plugin then gives its own error, for example `age plugin failed: age-plugin-<name> (<path>): <name> plugin: <text of the plugin>` |

The reasons:

- The Go binary gives the client a UI (`key.NewClientUI`). The Rust client
  has a UI that answers `fail` to each command, the answer of the Go binary
  with no terminal. A later phase of the port adds the terminal.
  `age-plugin-yubikey` sends none of these commands in a wrap, so a wrap to
  its recipient gives the same result in each binary. It asks for the PIN
  and a touch in an unwrap.

## Plugin identities and hardware recipients

Each binary decrypts with a plugin identity: each attempt starts the plugin
`age-plugin-<name>` one time, in the phase `identity-v1`. The natives come
first, then the plugin identities in `-identity` order, and a plugin that
is absent or that fails does not stop a later identity. The diagnosis of a
failed attempt is the Go text in each binary:

- `age plugin binary is not installed: age-plugin-<name> is not installed; install it with Homebrew, Nix, your distro package, or cargo install`
- `age plugin protocol error: age-plugin-<name>`
- `age plugin failed: age-plugin-<name> (<path>): <name> plugin: <one line of the plugin error>`
- `<name> plugin: incorrect identity for recipient block`

The test `test_each_diagnosis_is_the_go_text` of
`crates/envelope/tests/plugin_decrypt.rs` compares the two binaries for each
mode of the fake plugin that needs no user. The Go binary needs a terminal
before it starts a plugin, and it prints two more lines. The Rust binary
does not check for a terminal yet, and it does not print these lines yet.
Thus these rows are different:

| Input | Go binary | Rust binary |
|---|---|---|
| `restore`, `verify`, `split` or `bind -add-recipient` with a plugin identity, and the plugin on `PATH` | stderr `using <path of the plugin>`, then the budget line `this run needs <n> plugin interactions, each of which may prompt`, then the lines of the command | the lines of the command only. The exit code, stdout and the files are the same |
| The same commands with no terminal, and no native X25519 identity in the set, for example `restore -identity fixtures/v2-plugin-and-native/bundle.txt` | `this identity needs a PIN and there is no terminal to ask on`, exit code 1, before any plugin starts | the plugin starts. With the plugin on `PATH`, the result of the plugin. With no plugin on `PATH`, `age plugin binary is not installed: age-plugin-<name> is not installed; install it with Homebrew, Nix, your distro package, or cargo install: <in>/manifest.age` for `restore` and `verify`, exit code 1, no report, no file changes |
| `split` with no terminal, a bundle whose only identity is a plugin stub, and no plugin on `PATH`, with a native `-recipient` | `this identity needs a PIN and there is no terminal to ask on`, exit code 1, and an empty `-out` | `identity bundle pin: age plugin binary is not installed: age-plugin-<name> is not installed; …`, exit code 1, and an empty `-out` with mode 0700 |
| `bind -bundle bundle.txt -add-recipient <native>` with no terminal, a bundle whose only identity is a plugin stub, and no plugin on `PATH` | `this identity needs a PIN and there is no terminal to ask on`, exit code 1 | `identity bundle pin is corrupt: age plugin binary is not installed: age-plugin-<name> is not installed; …`, exit code 1, no file changes |
| `restore` or `verify` with a bundle that holds a plugin stub and a native identity that opens the set, for example `-identity bundle.txt -identity paper.txt` of `fixtures/v2-plugin-and-native` | stderr `this run needs <n> plugin interactions, each of which may prompt` before the other lines. Exit code 0 | the same exit code, files and stdout. stderr has no line about the plugin |

With no plugin on `PATH`, `split` to a recorded plugin recipient gives the
same stderr in both binaries: `failed to wrap key for recipient #0: ...`,
exit code 1, and an empty `-out`.

The reasons:

- The terminal check, the `using <path>` line and the budget line are the
  next step of the port. Until then, the Rust binary starts each plugin
  that the run needs, and a plugin that needs the user fails.
- The Go binary quotes the line of a malformed stanza in a plugin error.
  The Rust binary gives the same text with no quoted line, because a line
  of the plugin channel can hold a secret (I-17).
- Go can cut the line of a plugin error inside a UTF-8 character at 240
  bytes. The Rust binary keeps only the full characters before the cut.
- A plugin that gives a file key of another length than 16 bytes fails the
  header MAC check in each binary. The Go text is the age text of the MAC
  check. The Rust text is `malformed age file`.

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

A Ctrl-C of the terminal also stops the plugin of a wrap, because the
plugin is in the process group of Envelope. The wrap then fails. The Rust
binary reads the token after a failed wrap, and the Go binary does not.
Thus these rows are different also in the file effect:

| Window of the signal | Go binary | Rust binary |
|---|---|---|
| A Ctrl-C in the wrap of a plugin recipient in `split`, for the payload or for `manifest.age` | the wrap error of the plugin, for example `failed to wrap key for recipient #<i>: <name> plugin: failed to read line: EOF`, exit code 1. In the wrap of `manifest.age`, the shards stay in `-out` with no `manifest.age`, so a new split into the same `-out` fails | `context canceled`, exit code 1. The split removes each file that it made and keeps the empty `-out` with mode 0700 (I-15) |
| A Ctrl-C in the wrap of a plugin recipient in `bind` | the wrap error of the plugin, exit code 1, no file changes | `context canceled`, exit code 1, no file changes |

## AGEDEBUG=plugin

With `AGEDEBUG=plugin`, the Go binary writes this line first on stderr for
each command except `-version`:

```text
AGEDEBUG=plugin is set; this is unsafe with a real secret because it writes the PIN to stderr
```

The Rust binary writes no line, and the variable has no effect
(architecture section 10). The Go binary also copies the plugin protocol
and the stderr of the plugin to its stderr. The Rust binary does not, so no
plugin protocol, no file key and no PIN can go to stderr. The Rust binary
starts a plugin only to wrap a file key, and that wrap asks for no PIN. The
exit codes, stdout and the file effects are the same. A later phase of the
port adds the warning and the copy, and removes this section.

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

A set that the Go binary wrote has such a header only through a plugin:

- `age.Encrypt` refuses a list of no recipients (`no recipients specified`),
  so each Go-written header has a stanza.
- The Go binary has no passphrase path
  (`legacy/internal/key/recipients.go`), so it makes no scrypt stanza.
- An scrypt recipient of `filippo.io/age` has a random label. `age.Encrypt`
  refuses recipients with different labels, so no scrypt recipient of age
  puts its stanza in a header with an X25519 stanza.
- A plugin can give a stanza of the type `scrypt` in its wrap. The Go
  binary writes that stanza in the header. The Rust binary refuses it in
  the wrap ([Recipient strings](#recipient-strings)), so the Rust binary
  writes no such header.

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

No case of `fixtures/malformed` differs. The exit code differs only for the
hidden completion flag and the Powershell shell of the Go completion scripts.
The section of each row gives the reason.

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
| `plugin/split-native-recipient` | stderr | 1, 1 | [Plugin identities and hardware recipients](#plugin-identities-and-hardware-recipients) |
| `plugin/add-recipient` | stderr | 1, 1 | [Plugin identities and hardware recipients](#plugin-identities-and-hardware-recipients) |
| `env/agedebug-keygen` | stderr | 2, 2 | [AGEDEBUG=plugin](#agedebugplugin) |
| `env/agedebug-restore` | stderr | 0, 0 | [AGEDEBUG=plugin](#agedebugplugin) |
| `env/agedebug-recipient` | stderr | 0, 0 | [AGEDEBUG=plugin](#agedebugplugin) |
