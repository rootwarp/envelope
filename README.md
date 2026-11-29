# envelope

Envelope is a CLI that encrypts one opaque file with age (X25519 or hybrid
keys), then Reed–Solomon-codes the ciphertext into `n` shards so any `k` of
them restore the original. Encrypt-then-code: no shard, and no losing subset
of shards, contains plaintext.

The repository has two binaries. The Rust binary `envelope` is at the root.
The Go binary `envelope-legacy` is in `legacy/`. See
[Two binaries](#two-binaries) to select one.

See [docs/usage.md](docs/usage.md) for the full usage guide.

## Why Envelope is required

A single encrypted file is lost if that file is lost. Copying the plaintext, or
splitting first and encrypting each piece, can leak the secret.

Envelope encrypts the file with age (X25519), then Reed–Solomon-codes the
ciphertext into `n` shards. Any `k` of them restore it. Shards are ciphertext,
so a missing subset does not contain plaintext. The identity decrypts; `(k, n)`
is how many shards can be missing.

v0 is local files only: `keygen`, `bind`, `split`, `restore`, `verify`,
`recipient`. Build with `cargo build --release`. The binary is
`target/release/envelope`.

## v0 usage policy

**No real wallet secret goes through v0 until a hardware identity exists.** v0
is exercised with **test material only**. Until an age-plugin / YubiKey identity
exists, the identity file is exactly as stealable as the mnemonic it protects,
so v0's threat model covers durability, not key custody.

## Two binaries

Each binary writes the same shard sets, manifests and identity bundles, and
each binary reads the files of the other. Select the binary from the key:

| Binary | Build | Use it for |
|---|---|---|
| `envelope` (Rust) | `cargo build --release` gives `target/release/envelope` | File identities (X25519), hybrid keys (`AGE-SECRET-KEY-PQ-1`, `age1pq1`), plugin identities and recipients (`AGE-PLUGIN-…`, `age1<name>1…`, for example a YubiKey through `age-plugin-yubikey`), and identity bundles of each of these keys |
| `envelope-legacy` (Go) | `make -C legacy build` gives `legacy/bin/envelope-legacy` | The frozen reference. It reads and writes the same files as the Rust binary |

The Rust binary supports plugin identities. It encrypts to a plugin
recipient: `bind` and `split` start the `age-plugin-*` binary of the
recipient. It decrypts with a plugin identity: each attempt starts the
plugin one time. It unwraps the pin of an identity bundle through a plugin
identity at each site: `split`, `restore`, `verify` and
`bind -add-recipient`. One run unwraps the pin one time.
`bind -replace-identity` copies the pin and starts no plugin.

A plugin identity needs the terminal `/dev/tty`. With no terminal, the run
stops with an error before any plugin starts, as in the Go binary. `split`
encrypts the payload before the pin, as in Go, so a plugin recipient starts
its plugin before this error. On the terminal, the
Rust binary asks for the PIN with echo off, answers the confirmations of the
plugin, and shows the messages of the plugin and the wait notice. In a wrap,
the Rust binary answers `fail` to a plugin that asks for input, and the Go
binary asks on the terminal. `age-plugin-yubikey` asks for no input in a
wrap. [known-differences.md](known-differences.md) gives this difference
and the other differences.

The Go module in `legacy/` is frozen. It gets security fixes and dependency
updates only. Its module path is `github.com/rootwarp/envelope`, as before.
[known-differences.md](known-differences.md) lists each accepted difference
between the two binaries.

The v0 usage policy above applies to both binaries.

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

From a clone, with the Rust toolchain of `rust-toolchain.toml`. This is a ≥ 1
MiB file at `(3,5)`, two shards deleted, then a byte-identical restore with the
Rust binary.

```sh
cargo build --release --locked

mkdir -p /tmp/envelope-demo
dd if=/dev/urandom of=/tmp/envelope-demo/secret.bin bs=1048576 count=1

./target/release/envelope keygen -out /tmp/envelope-demo/identity.txt
./target/release/envelope split -identity /tmp/envelope-demo/identity.txt -in /tmp/envelope-demo/secret.bin -out /tmp/envelope-demo/shards/ -k 3 -n 5
rm /tmp/envelope-demo/shards/shard-03 /tmp/envelope-demo/shards/shard-04
./target/release/envelope restore -identity /tmp/envelope-demo/identity.txt -in /tmp/envelope-demo/shards/ -out /tmp/envelope-demo/restored.bin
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

Restore onto local storage. On SMB and on some network mounts, a sync that
succeeds can be the weaker `fsync`. Then the durability sequence is weaker
than it looks. The warning applies to both binaries, because both binaries
make the same sync calls. macOS extended ACLs are invisible to the mode checks
of Envelope.

### Durability on macOS

Each binary syncs a file with `fcntl(fd, F_FULLFSYNC)` on darwin. If that
call gives `ENOTSUP`, the binary calls `fsync(fd)`. The evidence:

- Go 1.26.6, `src/internal/poll/fd_fsync_darwin.go`: `File.Sync` calls
  `fcntl(fd, F_FULLFSYNC)`. If that call gives `ENOTSUP`, it calls
  `fsync(fd)`. It repeats each call on `EINTR`. `envelope-legacy` uses
  `File.Sync`.
- Rust 1.99.0, `library/std/src/sys/fs/unix.rs`, lines 1264 to 1285:
  `File::sync_all` and `File::sync_data` call `fcntl(fd, F_FULLFSYNC)` on
  Apple targets and `fsync` on Linux. They repeat the call on `EINTR`. They
  have no fallback for `ENOTSUP`.
- `envelope_filetxn::sync_file` adds the fallback of Go. On darwin, after
  `ENOTSUP` from `sync_all`, it calls `fsync` of the C library, again after
  each `EINTR` (`crates/envelope-filetxn/src/fsync.rs`). That call is the
  only unsafe code of the crate. On Linux it is `sync_all`.
- `keygen` syncs the identity file with `sync_file`. The directory sync
  also uses `sync_file`, and then ignores `ENOTSUP` and `EINVAL`, as the Go
  code does.

## Version and dependency pins

`envelope -version` prints `envelope 0.2.0` and one line for each primitive
crate, with the version that `Cargo.lock` records. The crates are
`x25519-dalek`, `chacha20poly1305`, `hkdf`, `hmac`, `sha2`, `sha3`, `ml-kem`,
`bech32` and `getrandom`. `getrandom` can have two lines, one for each version
in `Cargo.lock`. `Cargo.lock` is committed, and `cargo deny` checks the
advisories, the licences and the sources. `scripts/check-rust-deps.sh` fails
if the crate `age` or `reed-solomon-erasure` is in the normal dependency
graph.

`envelope-legacy -version` prints the Go build, and the versions of
`filippo.io/age` and `github.com/klauspost/reedsolomon` that
`legacy/go.mod` pins.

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

## Build and check

`rust-toolchain.toml` pins the Rust toolchain, and `legacy/go.mod` pins the Go
toolchain. To build each binary and print its version, run:

```sh
cargo build --release --locked
./target/release/envelope -version
make -C legacy build
./legacy/bin/envelope-legacy -version
```

The targets of the root `Makefile` are the Rust targets: `make build`,
`make test`, `make lint`, `make deny`, `make interop` and `make measure`.
`make legacy-ci` runs the Go checks of `legacy/`. `make ci` runs the Go checks,
the Rust checks and the interop scripts. `make interop` builds the Go binary
from `legacy/` and runs eight stages of `scripts/interop.sh`:

- `identity`: each binary reads the identities of the other and prints the
  same recipient, and the two binaries refuse bad identity files with the
  same stderr.
- `plugin`: the Go client runs against the Rust fake age plugin
  `age-plugin-envtest`. The Go binary binds, splits and restores with the
  fake on its `PATH`. Then the Go tests of the plugin path run with the Rust
  fake in place of the Go fake (`ENVELOPE_FAKEPLUGIN_BINARY`). These tests
  include each mode of the fake and the restore of
  `fixtures/v2-plugin-and-native` through the fake as `envfixture`.
- `restore`: the Go binary splits a file of 36 MiB, two data shards are
  removed, the release Rust binary restores, and `cmp` compares the file.
  Both binaries then restore the same damaged shard sets with the same exit
  codes and stderr. The stage also measures the maximum resident set of the
  Rust restore and of the Rust verify, with no lost shard and with `n - k`
  data shards lost. Each value must be at or below `1 + min(k, n - k)/k +
  0.5` times the ciphertext length, plus 16 MiB (section 11 of the
  architecture of the port). The measurement needs `python3`.
- `verify`: both binaries verify each one-directory v1 set of `fixtures/` in
  four states (healthy, one parity shard removed, one corrupt shard, and
  `n - k + 1` shards removed), and more damaged sets. One of them has a
  payload chunk that fails with correct shard digests. The Go helper
  `TestTamperPayload` in `legacy/test/` makes it in a new copy. Only a build
  with `-tags envelope_tamper` has the helper. The exit codes, the reports on
  stdout and the stderr bytes must be equal, and the Rust verify must change
  no file.
- `age`: the example `age-write` of `envelope-age` writes age files, and
  `filippo.io/age` decrypts them.
- `multidir`: both binaries restore and verify the same layouts of one set
  in many `-in` directories, with the same exit codes, stdout bytes and
  stderr bytes.
- `matrix`: for a file identity, a bundle of two X25519 recipients and a
  bundle of two hybrid recipients, and for each of the ten geometries of
  `fixtures/geometry`, one binary splits and the other binary verifies and
  restores, in both directions. Then each binary reads and updates a bundle
  of the other binary. Last, the geometry sweep runs 40 geometries, and the
  example `parity-check` of `envelope-erasure` compares each parity shard of
  a Go-written set.
- `differential`: both binaries run on each case of `fixtures/malformed` and
  on a list of wrong command lines. Each difference must be a row of the
  section "The differential run" of [known-differences.md](known-differences.md).
  `scripts/differential-gate.sh` checks the rows and each case.

`make measure` runs `scripts/measure.sh` with the release Rust binary and the
Go binary of `legacy/`. For a regular file of 36 MiB at `(3,5)` and at
`(2,8)`, each binary splits, restores and verifies. The script prints one
table of the maximum resident sets and the wall times. Each Rust maximum must
be at or below its test factor and below the Go maximum of the same run. The
times have no limit.

`make test` also runs the signal tests of `restore` and `split` with
`cargo test -p envelope --features signaltest --test signal`. Do not run the
workspace tests with the feature `signaltest`: each restore, each verify and
each split of the other test binaries would wait for a signal. The rule R6
of `scripts/check-rust-discipline.sh` refuses a test run with the feature
that does not name `--test signal`. `make sigstress` runs the Go signal
tests of `legacy/` 20 times, and then `scripts/sigstress.sh 20`: 20 runs of
the Rust signal tests, each with a limit of 300 seconds and its own
temporary directory. A run that leaves a file in its temporary directory
fails.

The tests of the age plugin path use a fake plugin, because CI has no
hardware token. The binary `age-plugin-envtest` of the `envelope` crate is
the fake. It has the modes, the wrap, the names and the log files of the Go
fake in `legacy/test/fakeplugin`. Only a build with the feature `fakeplugin`
has the binary. To run the plugin tests, run:

```sh
cargo test -p envelope --features fakeplugin
```

The helper `install_fake_plugin()` of `crates/envelope/tests/fakeplugin`
puts the fake into a new directory as `age-plugin-envtest`,
`age-plugin-envgarbage` and `age-plugin-envfixture`. A command that the
helper prepares gets that directory as its full `PATH`, and no `AGEDEBUG`.
`make test` runs the plugin tests, and `make lint` runs clippy with the
feature. `make build` runs `scripts/check-release-build.sh`: a release build
with the default features must have no `age-plugin-*` binary. Rule R6 of
`scripts/check-rust-discipline.sh` refuses a release build with the feature
`fakeplugin`. Thus `make ci` runs the plugin tests and the two gates.
