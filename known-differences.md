# Known differences between the Rust binary and the Go binary

This file lists each accepted difference between the Rust binary in `crates/`
and the Go binary in `cmd/envelope`. Each entry gives the difference and the
reason. A difference that is not in this file is a defect of the Rust binary.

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

The sections, the order of the sections, the indent, the columns, the text of
each flag and the default value of an integer flag are the same as in the Go
binary.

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

## Features of a later phase of the port

The Rust binary refuses some inputs with the text of a feature that is not
built yet. The Go binary has the feature, so its result is different. Each
row gives the exit code and the file effect of each binary. The Rust binary
gives exit code 1 and changes no file in each row. A later phase of the port
builds each feature and removes its row.

| Input | Go binary | Rust binary |
|---|---|---|
| `restore` with `fixtures/malformed/identity-hybrid-corrupt` (a hybrid identity line with a bad checksum) | `identity file is invalid`, exit code 1, no file changes | `hybrid keys are not built yet`, exit code 1, no file changes |
| `verify` with `fixtures/malformed/identity-hybrid-corrupt` | `identity file is invalid`, exit code 1, no report, no file changes | `hybrid keys are not built yet`, exit code 1, no report, no file changes |
| `split`, `restore`, `verify` or `recipient` with a hybrid bundle, for example `fixtures/v2-hybrid/bundle.txt`, also each malformed bundle of `fixtures/malformed` (each one holds a hybrid identity line) | `split` writes a v2 shard set, `restore` and `verify` of `fixtures/v2-hybrid` succeed, `recipient` prints the recorded set, each with exit code 0. Each malformed bundle gives its recorded Go text | `hybrid keys are not built yet`, exit code 1, no report, no file changes |
| `restore` or `verify` with `-identity id.txt -identity pq.txt`: the identity of the set and a valid hybrid identity (`fixtures/v2-hybrid/pq.identity.txt`) | exit code 0. `restore` writes `-out` and prints `restored <n> bytes to <out>`. `verify` prints the report `result: healthy` and changes no file | `hybrid keys are not built yet`, exit code 1, no report, no file changes |
| `split -recipient`, `bind -recipient` or `bind -add-recipient` with a hybrid recipient whose key has the length of a hybrid key, 1216 bytes, but which the hybrid KEM of Go refuses, alone or with an X25519 recipient. A key of another length, for example `age1pq1kvzza2`, gives the Go text in both binaries | `not an age recipient: "<string>"`, the usage line, exit code 2, no file changes. `split` adds the prefix `-recipient:` | alone: `hybrid keys are not built yet`. With an X25519 recipient: `incompatible recipients: can't mix post-quantum and classic recipients, or the file would be vulnerable to quantum computers`. Exit code 1, no file changes |
| `split -identity id.txt -recipient` with a file identity and a hybrid recipient, for example the string of `fixtures/v2-hybrid/pq.recipient.txt`. The file identity is an X25519 identity or a bare hybrid identity, for example `fixtures/v2-hybrid/pq.identity.txt` | `no identity bundle in this run; create one with envelope bind`, exit code 1, and an empty `-out` with mode 0700 | `hybrid keys are not built yet`, exit code 1, no file changes |
| `split -identity bundle.txt -recipient` with an identity bundle and a hybrid recipient, for example `fixtures/v2-hybrid/bundle.txt`, or a bundle of X25519 identities, and the string of `fixtures/v2-hybrid/pq.recipient.txt` | encrypts to the `-recipient` set and writes a v2 shard set, exit code 0 | `hybrid keys are not built yet`, exit code 1, no file changes |
| `bind -identity pq.txt -recipient <X25519> -out bundle.txt`: a hybrid identity line, for example `fixtures/v2-hybrid/pq.identity.txt` | writes the bundle, exit code 0 | `hybrid keys are not built yet`, exit code 1, no file changes |
| `bind -identity id.txt -recipient <hybrid> -out bundle.txt`: a hybrid recipient, for example the string of `fixtures/v2-hybrid/pq.recipient.txt`, alone or with a hybrid identity line | writes the bundle, exit code 0 | `hybrid keys are not built yet`, exit code 1, no file changes |
| `bind -bundle bundle.txt -replace-identity pq.txt` with a hybrid identity line | replaces the identity lines, exit code 0 | `hybrid keys are not built yet`, exit code 1, no file changes |
| `bind -bundle bundle.txt -add-recipient <recipient>` with a hybrid bundle, for example `fixtures/v2-hybrid/bundle.txt` | with an X25519 recipient: `incompatible recipients: can't mix post-quantum and classic recipients, or the file would be vulnerable to quantum computers`, exit code 1, no file changes. With the recorded hybrid recipient: exit code 0 | `hybrid keys are not built yet`, exit code 1, no file changes |
| `bind -bundle bundle.txt -replace-identity id.txt` with a hybrid bundle, for example `fixtures/v2-hybrid/bundle.txt` | replaces the identity lines, exit code 0 | `hybrid keys are not built yet`, exit code 1, no file changes |
| `restore` or `verify` with `-identity pq.txt` only: a valid hybrid identity and a v1 set | `identity has no X25519 scalar`, exit code 1, no report, no file changes | `hybrid keys are not built yet`, exit code 1, no report, no file changes |

The reason: the Rust binary checks each identity line for the hybrid prefix
before it parses the file, also in a bundle. `verify` uses the same checks as
`restore`. Thus an input of a later feature never gets a text that hides the
feature, for example `identity file is invalid` for a valid hybrid line.
`split` and `recipient` have these exceptions, and each one gives the Go
result:

- A bare file with a hybrid line gives the error of the Go load if Go does
  not load it, for example `identity file is invalid`.
- A bare file of hybrid identities that Go loads gives the error of Go
  `Single` with no `-recipient`, for example `identity is not an X25519
  identity`. With an X25519 `-recipient` set, `split` gives `no identity
  bundle in this run; create one with envelope bind`.
- A hybrid bundle that Go loads, with a mixed `-recipient` set, gives the
  disjoint warning and the text of the mixed set, and a bad string gives the
  usage error.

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
| `split -recipient` with a mixed set: a hybrid recipient and an X25519 recipient, in each order, with each identity | `incompatible recipients: can't mix post-quantum and classic recipients, or the file would be vulnerable to quantum computers`, exit code 1. `-out` is made with mode 0700 before the encrypt refuses the set, and stays empty. A missing `-in` gives `open <in>: no such file or directory` after `-out` is made | the same texts and exit code 1. `-out` is not made |
| `split -recipient` with a mixed set and a `-out` that the mkdir cannot make for a reason that a stat does not show, for example a parent with no write permission | `mkdir <out>: permission denied`, exit code 1 | the text of the mixed set, exit code 1. No file changes |

The reasons:

- The Rust binary has no plugin support, and it starts no process (I-13).
  The reason of the first row names the Go binary, which has plugin
  support.
- The `bech32` crate refuses a human-readable part of more than 83
  characters. The Go decoder has no limit.
- No error text of the Rust binary holds an identity line (I-17). The Go
  binary quotes each string that it refuses.
- The Rust binary checks the label rule of age for the `-recipient` set
  before it touches a file. Go checks the rule in the encrypt, after it
  makes `-out` and opens `-in`. The Rust binary gives each error of these
  two steps that a check with no change finds: a `-out` with an entry, a
  `-out` that is not a directory, a parent of `-out` that is not a
  directory, and a `-in` that does not open.
- The Rust binary checks the length of a hybrid key, as Go does, but not
  the key itself. The hybrid KEM comes in a later phase.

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
- The Go binary has no passphrase path (`internal/key/recipients.go`), so it
  writes no scrypt stanza.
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
