# envelope

Envelope is a Go CLI that encrypts one opaque file with age (X25519), then
Reed–Solomon-codes the ciphertext into `n` shards so any `k` of them restore the
original. Encrypt-then-code: no shard, and no losing subset of shards, contains
plaintext.

See [docs/usage.md](docs/usage.md) for the full usage guide.

## Why Envelope is required

A single encrypted file is lost if that file is lost. Copying the plaintext, or
splitting first and encrypting each piece, can leak the secret.

Envelope encrypts the file with age (X25519), then Reed–Solomon-codes the
ciphertext into `n` shards. Any `k` of them restore it. Shards are ciphertext,
so a missing subset does not contain plaintext. The identity decrypts; `(k, n)`
is how many shards can be missing.

v0 is local files only: `keygen`, `split`, `restore`, `verify`, `recipient`. Build with
`go build -o envelope ./cmd/envelope`.

## v0 usage policy

**No real wallet secret goes through v0 until a hardware identity exists.** v0
is exercised with **test material only**. Until an age-plugin / YubiKey identity
exists, the identity file is exactly as stealable as the mnemonic it protects,
so v0's threat model covers durability, not key custody.

## Identity loss is unrecoverable

Losing the identity file is total and permanent. There is no passphrase
fallback, no recovery, and no escrow. Every shard ever produced from that
identity becomes a durable paperweight, forever. Back the identity up separately
from every shard — that is a copy of the only key, not a way to reconstruct it.

## `(k, n)` is availability, not a Shamir threshold

Anyone with the identity and any `k` shards restores. Anyone without the
identity restores nothing. `(k, n)` is how many shards you can lose, not a
secret-sharing threshold. Three shards from a `(3,5)` split are not enough on
their own.

## Round trip

From a clone, with Go as in `go.mod`. This is a ≥ 1 MiB file at `(3,5)`, two
shards deleted, then a byte-identical restore.

```sh
go build -o envelope ./cmd/envelope

mkdir -p /tmp/envelope-demo
dd if=/dev/urandom of=/tmp/envelope-demo/secret.bin bs=1048576 count=1

./envelope keygen -out /tmp/envelope-demo/identity.txt
./envelope split -identity /tmp/envelope-demo/identity.txt -in /tmp/envelope-demo/secret.bin -out /tmp/envelope-demo/shards/ -k 3 -n 5
rm /tmp/envelope-demo/shards/shard-03 /tmp/envelope-demo/shards/shard-04
./envelope restore -identity /tmp/envelope-demo/identity.txt -in /tmp/envelope-demo/shards/ -out /tmp/envelope-demo/restored.bin
cmp /tmp/envelope-demo/secret.bin /tmp/envelope-demo/restored.bin
```

`cmp` prints nothing and exits 0 when the restored file is byte-identical.

## On-disk layout

```
<identity-path>          # 0600, native age X25519 identity line
<out-dir>/               # 0700
  shard-00 … shard-(n-1) # 0644, positional; the index is the identity, not the name
  manifest.age           # 0644, written LAST — this is the commit marker
<restore-out>.partial    # 0600, unlinked on any failure
<restore-out>            # 0600 after rename
```

## Restore to local storage

Restore onto local storage. On darwin, Go's `Sync()` is `F_FULLFSYNC` with an
`ENOTSUP` fallback to plain `fsync` on SMB and some network mounts, so a
`Sync()` that "succeeded" there may have been the weaker call and the durability
sequence is then weaker than it looks. macOS extended ACLs are invisible to the
mode checks Envelope makes.

### Durability on macOS

The Rust binary makes the same sync calls as the Go binary. The evidence:

- Go 1.26.6, `src/internal/poll/fd_fsync_darwin.go`: `File.Sync` calls
  `fcntl(fd, F_FULLFSYNC)`. If that call gives `ENOTSUP`, it calls
  `fsync(fd)`. It repeats each call on `EINTR`.
- Rust 1.99.0, `library/std/src/sys/fs/unix.rs`, lines 1264 to 1285:
  `File::sync_all` and `File::sync_data` call `fcntl(fd, F_FULLFSYNC)` on
  Apple targets and `fsync` on Linux. They repeat the call on `EINTR`. They
  have no fallback for `ENOTSUP`.
- `envelope_filetxn::sync_file` adds the fallback of Go. On darwin, after
  `ENOTSUP` from `sync_all`, it calls `fsync` of the C library, again after
  each `EINTR`. That call is the only unsafe code of the crate. On Linux it
  is `sync_all`.
- `keygen` syncs the identity file with `sync_file`. The directory sync
  also uses `sync_file`, and then ignores `ENOTSUP` and `EINVAL`, as the Go
  code does.

Thus the warning above is also true for the Rust binary: on SMB and some
network mounts, a sync that succeeds can be the weaker `fsync`.

## Commands

```
envelope keygen  -out identity.txt
envelope bind    -identity stub.txt -recipient age1... -out bundle.txt
envelope bind    -bundle bundle.txt -add-recipient age1...
envelope bind    -bundle bundle.txt -replace-identity stub.txt
envelope split   -identity identity.txt -in secret.bin -out shards/ [-k 3] [-n 5]
envelope restore -identity identity.txt -in shards/ -out secret.bin
envelope verify -identity identity.txt -in shards/
envelope recipient -identity identity.txt
envelope help [command]
envelope completion bash|zsh|fish
envelope -version
```

Shards already on separate volumes, with no gather step:

```
envelope restore -identity identity.txt -in /mnt/a -in /mnt/b -in /mnt/c -out secret.bin
```

`envelope <command> -h` prints help.

## Rust port (in progress)

A Rust port of Envelope is in `crates/`. The Go binary above is the binary to
use. The Rust binary has the round trip of Phase 1 and the identity bundles:
`keygen`, `bind`, `split`, `restore` and `verify`, also from many `-in`
directories. The Rust binary has the hybrid keys of the Go binary: an
`AGE-SECRET-KEY-PQ-1` identity line, also in a bundle, and an `age1pq1`
recipient. Each binary reads the v1 and v2 shard sets of the other, also the
sets of hybrid keys, and reads and updates the bundles of the other.
The Rust binary parses the command line with the rules of the Go binary and
has the same exit codes: 0 (success), 1 (failure) and 2 (usage).

The Rust binary has these commands:

| Command | What it does |
|---|---|
| `envelope -version` | Prints `envelope 0.2.0-dev` and the version of each primitive crate in `Cargo.lock`. |
| `envelope help [command]` | Prints help on stdout. `h`, `-h` and `--help` also print help, at the root and after a command. |
| `envelope completion bash\|zsh\|fish` | Prints a static completion script on stdout. The script completes the command names, the flag names of the current command, and file names after a path flag. It calls no command of the binary. No shell or an unknown shell gives `completion needs one of: bash, zsh, fish`, the usage line and exit code 2. |
| `envelope keygen -out identity.txt` | Writes one new X25519 identity line with mode 0600 and prints nothing. The file is made with `O_EXCL`, synced, set to mode 0600, and its directory is synced. An existing path gives `identity file already exists` and exit code 1, and the path does not change. |
| `envelope bind -identity stub.txt -recipient age1... -out bundle.txt`, `envelope bind -bundle bundle.txt -add-recipient age1...`, `envelope bind -bundle bundle.txt -replace-identity stub.txt` | Selects exactly one of the three modes from the flags, with the rules of the Go binary. A conflict or a missing pair gives `bind needs exactly one of -identity/-out, -bundle/-add-recipient, or -bundle/-replace-identity`, the three usage lines and exit code 2. The help page is the Go page. create reads the identity lines, makes a new seed, wraps it to the recipients, and writes the bundle with `O_EXCL` and mode 0600. `-add-recipient` wraps the same seed to the larger set, so the MAC key id does not change. `-replace-identity` replaces the identity lines and keeps the pin byte for byte. The two update modes write `<bundle>.tmp` and commit by rename, and a signal before the rename changes nothing. The command prints nothing on success. A recipient string that is not a recipient gives the Go usage error and exit code 2. A plugin recipient gives the same usage error with the reason `this build has no plugin support (use envelope-legacy)`. A set of a hybrid recipient and an X25519 recipient gives the Go text `incompatible recipients: can't mix post-quantum and classic recipients, or the file would be vulnerable to quantum computers` and exit code 1, and no file changes. |
| `envelope split -identity identity.txt -in secret.bin -out shards/ [-k 3] [-n 5]` | Encrypts the file and writes a shard set that the Go binary restores byte for byte. A bare file identity with no `-recipient` gives a v1 set, encrypted to the identity. A bundle gives a v2 set, encrypted to `-recipient` or to the recorded recipients, and authenticated by the pin. The pin is unwrapped after the encrypt and before the first shard write, so a pin that does not unwrap leaves no shard and no manifest. `-out` must be absent or empty, and is made with mode 0700. Each shard is written with `O_EXCL` and mode 0644, and `manifest.age` appears last, by rename. stderr has the two status lines of the Go binary, and stdout stays empty. A signal removes each file that the split made. The command holds one ciphertext buffer and one parity row in memory, if the input is a regular file. A `-recipient` string that is not a recipient gives `-recipient: not an age recipient: "<string>"`, the usage line and exit code 2, and no file is made. A `-recipient` set that shares no string with the bundle gives the Go warning on stderr. A bundle that records a plugin recipient, with no `-recipient`, gives an error that names `-recipient` and exit code 1, and no file is made. A bad `(k, n)` gives the Go text, the usage line and exit code 2, before any file is read or made. A `-recipient` set of a hybrid recipient and an X25519 recipient gives the Go text `incompatible recipients: can't mix post-quantum and classic recipients, or the file would be vulnerable to quantum computers` and exit code 1, and no file is made. A bundle of hybrid keys and a `-recipient` set of hybrid recipients give a v2 set, as in Go. A bare hybrid identity file gives the Go texts: `identity is not an X25519 identity` with no `-recipient`, and `no identity bundle in this run; create one with envelope bind` with a `-recipient` set, after `-out` is made. |
| `envelope restore -identity identity.txt -in shards/ -out secret.bin` | Restores the file of a v1 or a v2 shard set that the Go binary wrote, byte for byte. A bundle gives the MAC key of a v2 set from its pin. A plugin identity loads and cannot decrypt: its diagnosis names `envelope-legacy`, and the other identities are still tried, so `-identity bundle.txt -identity paper.txt` restores a set of a hardware key and a paper key. Lost, short and corrupt shards are reported on stderr with the lines of the Go binary, and any `k` usable shards restore the file. The plaintext goes to `secret.bin.partial` with mode 0600, is synced, and appears at `-out` by rename. On a failure, the `.partial` is removed and `-out` does not change. A leftover `.partial` blocks the restore. A signal stops the restore with `payload: context canceled`, and a second signal stops the process. The command holds at most `k` shards and the reconstructed data shards in memory, and joins nothing. A repeated `-in` restores from many directories, with the rules and the stderr lines of the Go binary: the directories are searched in the order given, the first usable copy of each shard wins, two names of one directory are one directory, and two copies of `manifest.age` that do not agree stop the restore before a shard is read. A hybrid identity in a bundle restores a v2 set. A bare hybrid identity has no X25519 scalar, so it gives the Go text `identity has no X25519 scalar` and exit code 1, and no file changes. |
| `envelope verify -identity identity.txt -in shards/` | Checks a v1 or a v2 shard set that the Go binary wrote, and prints the report of the Go binary on stdout: the manifest line, one line for each shard (`ok`, `missing` or `corrupt`), the usable line, the payload line and the result. The command reads each shard file, reports each unusable or corrupt shard on stderr with the lines of the Go binary, and decrypts the payload to a sink that keeps no byte. It writes no file. `healthy` and `degraded` give exit code 0. `damaged` and `unrestorable` give exit code 1, the report on stdout and the error on stderr. A cancel prints no report. The memory limit is the limit of `restore`. A repeated `-in` checks the shards of many directories. The command reads each copy in each directory and names each bad copy on stderr, and the report is that of the copies that `restore` uses. A bundle, a hybrid identity and a plugin identity work as for `restore`. |
| `envelope recipient -identity identity.txt` | Prints the `age1` recipient of a file identity on one line, or the recorded recipients of a bundle, one line for each, in bundle order. The recorded set can hold `age1pq1` recipients. The file is read one time, with a limit of 16 MiB, and does not change. A plugin identity with no bundle gives the Go text `plugin identity has no local recipient string: ...` and exit code 1. A bare hybrid identity gives the Go text `identity is not an X25519 identity` and exit code 1. |

With no argument, or with an unknown command, the Rust binary prints the usage
text on stderr and exits with code 2. Each phase of the port adds its commands
to this table. [known-differences.md](known-differences.md) lists each accepted
difference from the Go binary.

`rust-toolchain.toml` pins the toolchain. To build the Rust workspace and run
the Rust binary, run:

```sh
cargo build --workspace --locked
cargo run -p envelope -- -version
```

`make ci` runs the Go checks and then the Rust checks. The Rust checks are
`make rust-build`, `make rust-test`, `make rust-lint`, `make rust-deny`,
`make rust-interop` and `make rust-measure`. `make rust-interop` runs seven
stages of `scripts/interop.sh`:

- `identity`: each binary reads the identities of the other and prints the
  same recipient, and the two binaries refuse bad identity files with the
  same stderr.
- `restore`: the Go binary splits a file of 36 MiB, two data shards are
  removed, the release Rust binary restores, and `cmp` compares the file.
  Both binaries then restore the same damaged shard sets with the same exit
  codes and stderr. The stage also measures the maximum resident set of the
  Rust restore and of the Rust verify, with no lost shard and with `n - k`
  data shards lost. Each value must be at or below `1 + min(k, n - k)/k +
  0.5` times the ciphertext length, plus 16 MiB (section 11 of the
  architecture of the port). The measurement needs `python3`.
- `verify`: the release Rust binary verifies a healthy set and a degraded
  set. Both binaries then verify each one-directory v1 set of `fixtures/` in
  four states (healthy, one parity shard removed, one corrupt shard, and
  `n - k + 1` shards removed), and more damaged sets. One of them has a
  payload chunk that fails with correct shard digests. The Go helper
  `TestTamperPayload` in `test/` makes it in a new copy. Only a build with
  `-tags envelope_tamper` has the helper. The exit codes, the reports on
  stdout and the stderr bytes must be equal, and the Rust verify must change
  no file.
- `age`: the example `age-write` of `envelope-age` writes age files, and
  `filippo.io/age` decrypts them.
- `multidir`: the demo of the phase of many directories. Both binaries
  restore and verify the same layouts of one set in many `-in` directories,
  with the same exit codes, stdout bytes and stderr bytes.
- `matrix`: the interop matrix of both binaries. The stage builds the
  release Rust binary and the example `parity-check` of `envelope-erasure`.
  It replaces the stages `v1`, `v2` and `hybrid` of the earlier phases. For
  a file identity, a bundle of two X25519 recipients and a bundle of two
  hybrid recipients, and for each of the ten geometries of
  `fixtures/geometry`, one binary splits and the other binary verifies and
  restores, in both directions, with no loss and with `min(k, n - k)` data
  shards removed. Each verify report must give the removed shards as
  missing. The Rust binary also splits a file of 3 MiB for each key type,
  and the Go binary restores it with `min(k, n - k)` data shards removed.
  Then each binary reads and updates a bundle of the other
  binary, for X25519 keys and for hybrid keys. Last, the geometry sweep runs
  40 geometries: `parity-check` computes each parity shard of a Go-written
  set and compares the bytes, and the Go binary restores a Rust-written set
  with the Rust parity. `age-keygen -pq` makes the hybrid identities.
- `differential`: both binaries run on each case of `fixtures/malformed` and
  on a list of wrong command lines. The stage compares the exit codes,
  stdout, stderr and the files of the run directory. Each difference must
  be a row of the section "The differential run" of
  [known-differences.md](known-differences.md), and the row gives the exit
  codes of both binaries. `scripts/differential-gate.sh` checks the rows and
  each case. An exit code can differ only for a plugin case and for a case
  of the completion protocol of the Go binary. An exit code that is not 0,
  1 or 2 fails the run.

`make rust-measure` runs `scripts/measure.sh` with the release Rust binary
and the Go binary of the tree. For a regular file of 36 MiB at `(3,5)` and
at `(2,8)`, each binary splits, restores with no lost shard and with
`min(k, n - k)` data shards deleted, and verifies the two sets. The script
prints one table of the maximum resident sets and the wall times. Each Rust
maximum must be at or below its test factor (section 11 of the architecture
of the port) and below the Go maximum of the same run. The times have no
limit. The measurement needs `python3`.

`make rust-test` also runs the signal tests of `restore` and `split` with
`cargo test -p envelope --features signaltest --test signal`. Do not run the
workspace tests with the feature `signaltest`: each restore, each verify and
each split of the other test binaries would wait for a signal. The rule R6
of `scripts/check-rust-discipline.sh` refuses a test run with the feature
that does not name `--test signal`. `make sigstress` runs the Go signal
tests 20 times, and then `scripts/sigstress.sh 20`: 20 runs of the Rust
signal tests, each with a limit of 300 seconds and its own temporary
directory. A run that leaves a file in its temporary directory fails.
