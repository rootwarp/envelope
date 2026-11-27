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
file, and after it syncs the `.partial` file of `restore`. The Go text of
that failure is `close <path>: <error>`. The Rust standard library gives no
error of `close`, so the Rust binary never gives this text. The Rust binary
closes each file only after a successful sync, so the data is on the disk
before the close.

## Features of a later phase of the port

The Rust binary refuses some inputs with the text of a feature that is not
built yet. The Go binary has the feature, so its result is different. Each
row gives the exit code and the file effect of each binary. The Rust binary
gives exit code 1 and changes no file in each row. A later phase of the port
builds each feature and removes its row.

| Input | Go binary | Rust binary |
|---|---|---|
| `restore` with `fixtures/malformed/identity-plugin-malformed` (a plugin identity line with a bad checksum) | `identity file is invalid`, exit code 1, no file changes | `plugin identities are not built yet`, exit code 1, no file changes |
| `restore` with `fixtures/malformed/identity-hybrid-corrupt` (a hybrid identity line with a bad checksum) | `identity file is invalid`, exit code 1, no file changes | `hybrid keys are not built yet`, exit code 1, no file changes |
| `restore -in d -in ./d`: two names of one directory | removes the duplicate name, restores from `d`, exit code 0, and writes `-out` | `restore from many directories is not built yet`, exit code 1, no file changes |

The reason: the Rust binary checks the kind of each identity line before it
parses the line, and it counts the `-in` values before it reads a
directory. Thus an input of a later feature never gets a text that hides
the feature, for example `identity file is invalid` for a valid plugin
line.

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
