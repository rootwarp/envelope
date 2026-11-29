# Envelope usage guide

Envelope turns one file into `n` encrypted shards, any `k` of which restore it.
It encrypts with age (X25519) first, then Reed–Solomon-codes the ciphertext, so
no shard contains plaintext.

Read the [v0 usage policy](../README.md#v0-usage-policy) before using it:
**v0 is for test material only.** Until a hardware identity exists, the identity
file is as stealable as the secret it protects.

## Install

```sh
cargo build --release --locked
./target/release/envelope -version
./target/release/envelope --help
```

`-version` prints `envelope 0.2.0` and the version of each primitive crate in
`Cargo.lock`. `--help` prints help.

The Rust binary `envelope` is for file identities, hybrid keys, plugin
identities such as a YubiKey, and identity bundles of each of these keys.
The Go binary `envelope-legacy` in `legacy/` is the frozen reference. To
build it:

```sh
make -C legacy build
./legacy/bin/envelope-legacy -version
```

`envelope-legacy -version` prints the Go build and the `age` and
`reedsolomon` versions. The two binaries read and write the same files. See
[Hardware identities and the Rust binary](#hardware-identities-and-the-rust-binary).

## The things you keep

| Thing | What it is | If you lose it |
|---|---|---|
| Identity file | The only decryption key (native `keygen` identity) | **Everything is gone.** No recovery, no passphrase, no escrow. |
| Bundle | Hardware identity plus wrapped pin; see [The bundle](#the-bundle) | Every shard set is **unverifiable and unrestorable**, even with a working key. |
| Shards | `shard-00` … `shard-(n-1)` | Fine, as long as `k` survive intact. |
| `manifest.age` | Shard count, sizes, digests; encrypted and MAC'd to the identity | Restore refuses to run. Keep a copy next to **every** shard. |

Back the identity (or bundle) up separately from the shards. Anyone holding the
identity and `k` shards can restore; `(k, n)` is loss tolerance, not a
secret-sharing threshold. A hardware identity is two durable artifacts — the
bundle and the recovery recipient's key material — not one identity file.

## 1. Create an identity

```sh
envelope keygen -out identity.txt
```

- Writes one native age identity line, mode `0600`.
- Prints nothing on success.
- Refuses to overwrite: `identity file already exists` (exit 1).

## 2. Split a file

```sh
envelope split -identity identity.txt -in secret.bin -out shards/ -k 3 -n 5
```

| Flag | Required | Meaning |
|---|---|---|
| `-identity` | yes | Identity file from `keygen` |
| `-in` | yes | File to protect |
| `-out` | yes | Output directory; created `0700` if absent, must be empty if present |
| `-k` | no (default 3) | Shards needed to restore, `≥ 1` |
| `-n` | no (default 5) | Total shards, `k < n ≤ 256` |

Output, on stderr:

```
encrypted 4296 bytes
wrote 5 shards to shards/
```

The directory then holds:

```
shards/                 0700
  shard-00 … shard-04   0644, all the same size
  manifest.age          0644, written last
```

`manifest.age` is written only after every shard is synced, via a temporary
file that is renamed into place. A directory without it is an incomplete
split — delete it and run again. `keygen` syncs the identity file and its
directory before reporting success. Ctrl-C during split cancels before the
commit marker is published and removes any shard files already written.

### Distribute the shards

Copy each shard to a different place (disk, USB stick, machine) and put a copy
of `manifest.age` alongside each. The file name does not matter to restore, but
**the index does**: `shard-02` must come back as `shard-02`. Restore places
shards by name, and a shard under the wrong name simply fails its digest check.

Restore from those locations. There is no `cp` back into one directory, and
read-only media can be passed as `-in` in place:

```sh
envelope restore -identity identity.txt -in /mnt/a -in /mnt/b -in /mnt/c -out secret.bin
```

## 3. Restore

Point `-in` at a directory that holds at least `k` shards and a `manifest.age`:

```sh
envelope restore -identity identity.txt -in shards/ -out secret.bin
```

`-identity` may be repeated. Identities are tried in the order given.
`-in` may be repeated. Directories are searched in the order given; the first
usable copy of each shard wins. A `manifest.age` is needed in at least one of
them. Restore from the disks the shards already live on — there is no gather
step:

```sh
envelope restore -identity identity.txt -in /mnt/a -in /mnt/b -in /mnt/c -out secret.bin
```

Copying `manifest.age` beside each shard set keeps a multi-directory run at the
same prompt cost as a single directory.

| Flag | Required | Meaning |
|---|---|---|
| `-identity` | yes | The identity used for `split`; repeatable. Tried in the order given |
| `-in` | yes | Directory of shards; repeatable. A manifest is needed in at least one |
| `-out` | yes | Where to write the restored file |

Output, on stderr:

```
restored 4096 bytes to secret.bin
```

The result is mode `0600`. Envelope writes `secret.bin.partial` first, syncs it,
then renames it into place; on any failure or Ctrl-C the `.partial` is deleted.

Before anything is written, every shard is checked against the digests in the
manifest. Missing shards are skipped silently; corrupt ones and unusable
inputs (a directory or FIFO at a shard path) are reported and skipped:

```
failed digest at index 1
unusable shard at index 4
restored 4096 bytes to secret.bin
```

With two or more `-in` directories, the same lines name the path as given:

```
failed digest at index 1: /mnt/a/shard-01
unusable shard at index 4: /mnt/b/shard-04
restored 4096 bytes to secret.bin
```

When two or more `-in` values are given, each directory must exist, be a
directory, and be readable. A bad path exits 1 as `-in <path>: <reason>` and
writes no output. A single `-in` that does not exist still reports
`no manifest.age in the shard directory`.

As long as `k` shards pass, restore succeeds. A leftover special file at a
shard path, or a shard whose size is not the authenticated stripe length, is
not a restore failure.

> **`-out` is overwritten if it exists.** Only a leftover `.partial` blocks
> restore; an existing destination file is replaced without asking.

Restore to local storage. On macOS network mounts (SMB), `fsync` can silently
fall back to a weaker call.

## 4. Verify

```sh
envelope verify -identity identity.txt -in shards/
```

`-identity` may be repeated. Identities are tried in the order given.
`-in` may be repeated. Directories are searched in the order given; the first
usable copy of each shard wins. A `manifest.age` is needed in at least one of
them:

```sh
envelope verify -identity identity.txt -in /mnt/a -in /mnt/b -in /mnt/c
```

Copying `manifest.age` beside each shard set keeps a multi-directory run at the
same prompt cost as a single directory.

`restore` stops at the first usable copy of each shard, so checking every
stored copy is what `verify` is for. Over slow removable media that means
reading up to `d ×` the data — by design, and the price of the question it
answers.

| Flag | Required | Meaning |
|---|---|---|
| `-identity` | yes | The identity used for `split`; repeatable. Tried in the order given |
| `-in` | yes | Directory of shards; repeatable. A manifest is needed in at least one |

The identity is required because the manifest is encrypted. Verify writes
nothing: `-in` is not modified, it works on read-only media, and it decrypts
only in memory.

A hardware identity means `verify` needs the plugin, the card, and the PIN:
it decrypts `manifest.age`. That is accepted, not a gap to close. A card-free
integrity scan would need an unauthenticated manifest, which the pin design
forbids.

Verifying cold media therefore costs card interactions. A recovery drill over
three USB sticks is a real prompt sequence, not a free scan, and copying
`manifest.age` beside each shard set is what keeps it at the one-directory
cost. Envelope prints the plugin-interaction budget on stderr before it
starts the plugin:

```
3 shard directories hold 2 different manifest copies;
this run needs 4 plugin interactions, up to 8 if every identity is tried — each may prompt
```

The first number is what the run costs if the key in your hand is the one it
tries first; the second is what it costs if every listed key gets tried. The
actual cost can fall below both, because a v1 manifest needs no pin. With one
plugin identity the two numbers coincide and the "up to" clause drops. A
single directory with one copy prints the second line only:

```
this run needs 3 plugin interactions, each of which may prompt
```

[Prompts and touches](#prompts-and-touches) gives each form of the line.
Listing your working key first is worth a prompt or two: Envelope does not
remember which identity succeeded, so each decrypt site searches from the
start.

The report is on stdout, always `n + 4` lines. A `(3,5)` set with one missing
shard and one corrupt shard:

```
manifest ok: k=3 n=5
shard-00 ok
shard-01 missing
shard-02 corrupt
shard-03 ok
shard-04 ok
usable 3 of 5, need 3
payload ok: 4096 bytes
result: damaged
```

Each shard is `ok`, `missing`, or `corrupt`. The payload line is
`payload ok: B bytes`, `payload failed`, or `payload skipped` (when fewer than
`k` shards are usable). `result` is one of four classes:

| Result | Meaning | Exit |
|---|---|---|
| `healthy` | All `n` shards ok and the payload ok | 0 |
| `degraded` | At least `k` ok, some missing, none corrupt, payload ok | 0 |
| `damaged` | At least one shard corrupt, but the set still restores | 1 |
| `unrestorable` | Fewer than `k` shards ok, or the payload failed | 1 |

With one `-in` and a file identity, `healthy` and `degraded` print nothing on
stderr. A hardware identity prints the plugin-interaction budget on stderr
before any plugin starts; that line does not change the `n + 4` stdout
report. With two or more `-in` directories, `verify` names every rejected copy
the walk reached — a rotten redundant copy is visible here and invisible to
`restore`. `damaged` names the failing indices on stderr, then `shard set is
damaged: at least one shard failed its digest`. A manifest or identity
failure prints nothing on stdout and the same message restore would.

## Memory

Split, restore, and verify hold the whole ciphertext in memory. Nothing
refuses a large file.

`C` is the ciphertext size: the `encrypted N bytes` line from split, the file
plus a small age overhead. The ceilings are

- split ≤ max(4.5, n/k + 1.5) × C + 16 MiB
- restore and verify ≤ (n/k + 4.5) × C + 16 MiB

They are not the same bound. Split's peak is the ciphertext buffer doubling,
about 4.5 × C at an unlucky size for every (k, n), unless n/k is high enough
that the stripes cost more. Restore and verify keep all n stripes live while
they fill a second buffer. At the default 3-of-5 that is 4.5 × C for split and
about 6.2 × C for restore and verify, plus 16 MiB either way. How many `-in`
directories you pass does not change it.

```sh
dd if=/dev/urandom of=p.bin bs=1048576 count=256
/usr/bin/time -l envelope split -identity id.txt -in p.bin -out sh -k 3 -n 5
/usr/bin/time -l envelope restore -identity id.txt -in sh -out r.bin
```

On Linux use `/usr/bin/time -v` for the same two runs. macOS reports the
maximum resident set in bytes; Linux reports it in kilobytes.

A file that does not fit dies with `fatal error: out of memory`, exit 2. That
exit is not a usage error. See [Troubleshooting](#troubleshooting).

These ceilings are the ceilings of the Go binary. The Rust binary holds less
memory. See [Memory of the Rust binary](#memory-of-the-rust-binary).

## Print the recipient

```sh
envelope recipient -identity identity.txt > identity.pub
envelope recipient -identity bundle.txt
```

Prints the public `age1` recipient of `-identity` to stdout. A file identity
prints one line. A bundle prints the whole recorded set, one per line, in
bundle order. Use it to label which identity owns a shard set, or to check the
identity against other age tools. It never prints the secret key. The identity
file is not modified.

A plugin identity stub carries no public key — only a serial, a slot, and a
short fingerprint — so Envelope cannot recover the recipient from the stub
alone. `envelope recipient -identity stub.txt` fails and points at
`envelope bind`. Get the string from the plugin's own listing:
`age-plugin-yubikey --list-all`.

## Full example

```sh
mkdir -p /tmp/envelope-demo && cd /tmp/envelope-demo
dd if=/dev/urandom of=secret.bin bs=1048576 count=1

envelope keygen  -out identity.txt
envelope split   -identity identity.txt -in secret.bin -out shards/ -k 3 -n 5
rm shards/shard-03 shards/shard-04          # lose two shards
envelope restore -identity identity.txt -in shards/ -out restored.bin
cmp secret.bin restored.bin && echo identical
```

## YubiKey example

This example protects a file with a YubiKey and a paper recovery identity.
Either one alone restores it. Read [Hardware identities](#hardware-identities)
for the full rules. Use test material only (see the v0 usage policy).

The commands of this example call `envelope-legacy`, the Go binary. The Rust
binary also decrypts with a plugin identity. It asks for the PIN on the
terminal, and it answers the insert prompt of the plugin (see
[Two keys, one shard set](#two-keys-one-shard-set)).

You need `age-plugin-yubikey` on `PATH` (see
[Install the plugin](#install-the-plugin)). On Linux and BSD, `pcscd` must be
running.

```sh
mkdir -p /tmp/envelope-yk && cd /tmp/envelope-yk
dd if=/dev/urandom of=secret.bin bs=1048576 count=1
age-plugin-yubikey --version
```

### 1. Make the key on the YubiKey

Envelope never creates hardware keys. The plugin does:

```sh
age-plugin-yubikey --generate --pin-policy once --touch-policy cached > yk-stub.txt
age-plugin-yubikey --list
```

`yk-stub.txt` is the identity stub: one `AGE-PLUGIN-YUBIKEY-1…` line with a
serial, a slot, and a short fingerprint. It holds no private key. `--list`
prints the public `age1yubikey1…` recipient. Copy that line:

```sh
YK=age1yubikey1…            # paste the recipient that --list printed
```

A key generated on the card cannot be backed up. For a key you can move to a
replacement YubiKey, import it instead; see
[Imported-key recovery](#imported-key-recovery). Then use
`--identity --slot N` to write the stub, and `--list-all` to see the
recipient.

### 2. Make the paper recovery identity

```sh
envelope-legacy keygen -out paper.txt
PAPER=$(envelope-legacy recipient -identity paper.txt)
```

### 3. Bind the bundle

```sh
envelope-legacy bind -identity yk-stub.txt -recipient "$YK" -recipient "$PAPER" -out bundle.txt
envelope-legacy recipient -identity bundle.txt
```

`bind` does not use the card and prints nothing on success. `recipient` prints
the two recorded recipients, `$YK` first, then `$PAPER`.

### 4. Split

Plug in the YubiKey:

```sh
envelope-legacy split -identity bundle.txt -in secret.bin -out shards/ -k 3 -n 5
```

The payload and the manifest are encrypted to `$YK` and `$PAPER` without the
card. The card is needed only to unwrap the bundle's pin: enter the PIN when
the plugin asks for it on the terminal. Then touch the key. Envelope shows no
touch prompt; after five seconds it prints `waiting on age-plugin-yubikey...`.

```
encrypted N bytes
wrote 5 shards to shards/
```

`N` is the file size plus a small age overhead.

### 5. Restore with the YubiKey

```sh
rm shards/shard-03 shards/shard-04          # lose two shards
envelope-legacy restore -identity bundle.txt -in shards/ -out restored.bin
cmp secret.bin restored.bin && echo identical
```

Before any plugin starts, Envelope prints the plugin path and the
interaction budget on stderr:

```
using /opt/homebrew/bin/age-plugin-yubikey
this run needs 3 plugin interactions, each of which may prompt
restored 1048576 bytes to restored.bin
```

With `--pin-policy once` and `--touch-policy cached`, that is usually one PIN
and one touch.

### 6. Restore with the paper identity

Unplug the YubiKey. Put the paper identity first:

```sh
envelope-legacy restore -identity paper.txt -identity bundle.txt -in shards/ -out restored-paper.bin
cmp secret.bin restored-paper.bin && echo identical
```

File identities are tried before the card, so this run never asks for the
PIN. The budget line is still printed, but the run uses no plugin
interactions. `bundle.txt` is still necessary: it holds
the pin that authenticates the manifest. Without it, restore stops with
`no identity bundle in this run; create one with envelope bind`.

### What to keep

| Keep | Where |
|---|---|
| The YubiKey | With you |
| `paper.txt` | Offline, for example printed and locked away. It is a plaintext secret: delete the disk copy after you store it |
| `bundle.txt` | Next to each copy of the paper identity, and anywhere else. It holds no secret, but without it **no** shard set restores |
| Shards and `manifest.age` | In different places, with a `manifest.age` next to each shard |

`yk-stub.txt` is not necessary after `bind`: the bundle holds its identity
line.

## Help

```sh
envelope help
envelope help split
envelope split -h
```

`-h`, `-help` and `--help` are equivalent. `envelope help` matches root `-h`;
`envelope help split` matches `split -h`. Help goes to stdout and exits 0.

## Shell completion

```sh
eval "$(envelope completion bash)"
source <(envelope completion zsh)
envelope completion fish > ~/.config/fish/completions/envelope.fish
```

`envelope completion bash`, `zsh` or `fish` writes a completion script to
stdout and exits 0. On macOS bash 3.2, `eval` is required because
`source <(envelope completion bash)` (the form `envelope help completion`
prints) exits 0 without enabling completion. `pwsh` is also emitted; it is
not part of the contract.

The Rust binary writes a static script for `bash`, `zsh` and `fish`. The
script completes the command names, the flag names of the current command,
and file names after a path flag. It does not call the binary. A word that
starts with two dashes completes the flags with two dashes. After `--`, the
script completes no flag. The Rust
`envelope help completion` prints the `eval` form for bash. The Rust binary
has no `pwsh` script.

**Warning:** Replace the Go completion script with the script of the Rust
binary when you change to the Rust binary. The Go bash script runs the
words before the cursor with `eval`, so a word that starts with `#` can
make the Go script run a command, for example `keygen` or `restore`.

With no shell or with an unknown shell, both binaries print
`completion needs one of: bash, zsh, fish` and the usage line
`envelope completion bash|zsh|fish` on stderr, and exit 2. The token of
the operator is not printed.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success (`verify` `healthy`/`degraded`); explicit help (`-h`, `-help`, `--help`); `help`; `help <command>`; `completion <shell>`; `-version`; `recipient` |
| 1 | Operation failed (`verify` `damaged`/`unrestorable`); the reason is on stderr |
| 1 | The requested output could not be written to stdout |
| 2 | Bad usage: unknown command, missing flag, or invalid `(k, n)` |

stdout carries only what the operator asked a command to produce: version info,
help text, a completion script, recipient lines, and the verify report.
stderr carries status, diagnostics, and errors. Neither stream ever carries
payload or key material, and neither echoes a positional argument's value.

If `URFAVE_CLI_TRACING=on` is set when the process starts, the library writes
trace lines to stderr. The traces carry paths and `k`/`n`, never payload or
key material. It is a library debug switch, not an Envelope configuration
source.

If `AGEDEBUG=plugin` is set when the process starts, each binary prints this
line first on stderr, for each command except `-version`:

```text
AGEDEBUG=plugin is set; this is unsafe with a real secret because it writes the PIN to stderr
```

Then each plugin gets the stderr of Envelope, and the age plugin client
copies the protocol in the two directions to stderr. The copy holds each
PIN, base64-encoded in an `ok` stanza, and each file key. Only the exact
value `plugin` has this effect. With no value or another value, no warning
and no byte of the protocol goes to stderr. It is a debug switch, not an
Envelope configuration source.

> **Warning:** Do not set `AGEDEBUG=plugin` with a real key. Envelope then
> writes the PIN and the file key to stderr.

## Hardware identities

This section and the sections up to [Troubleshooting](#troubleshooting) apply
to `envelope-legacy`. The Rust binary decrypts with a plugin identity. It
asks for a PIN as in [The PIN prompt](#the-pin-prompt), and it answers the
insert prompt of a plugin as in [Two keys, one shard set](#two-keys-one-shard-set)
(see also
[Hardware identities and the Rust binary](#hardware-identities-and-the-rust-binary)).

An `age-plugin-*` identity is a line `AGE-PLUGIN-<NAME>-1…` that names an
external plugin binary (`age-plugin-<name>` on `PATH`). Envelope execs that
binary when it needs to unwrap a file; it never holds the private key.

Envelope never creates hardware keys. Generate or import them with the plugin
itself (`age-plugin-yubikey --generate`) or with `ykman piv keys import`, then
pass the identity file the plugin prints as `-identity`.

Any `age-plugin-*` works. YubiKey is the documented example, not a special case
in the tool.

### Two keys, one shard set

You can give `-identity` two times or more. Each binary (`envelope` and
`envelope-legacy`) tries the identities in the order that you give. The
native (file) identities come first, so a paper backup never waits on a
card.

An absent key does not block a present key. If the plugin cannot open the
card, it asks you to insert the card. Each binary answers this prompt with
the same rules:

1. If more identities are untried, the terminal shows the prompt with the
   two choices of the plugin, `<prompt> (<yes> / <no>)`. Envelope answers
   no at once, which is the skip. Then it tries the next identity. It does
   not ask for the PIN of the absent key.
2. On the last identity, the terminal shows the prompt alone, and Envelope
   answers yes. Insert the key when you see the prompt. Envelope pauses 1
   second before the second and the third answer.
3. After three answers yes, Envelope answers no. The attempt then fails
   with the diagnosis of the plugin and this line:

   ```
   gave up waiting for age-plugin-<name> after 3 attempts
   ```

For example, `restore -identity yk1.txt -identity yk2.txt` with only YK2
plugged in succeeds, in each order. With YK1 first, the terminal shows the
skip prompt one time for each unwrap.

### Install the plugin

Install `age-plugin-yubikey` from Homebrew, Nix, your distro package, or
`cargo install`. Do **not** send Linux operators to the v0.5.1 GitHub release
assets: that release ships darwin (arm64 and x86_64) and windows only, and has
**no Linux artifact**.

Linux and BSD need `pcscd` installed and running. macOS needs nothing extra.
On WSL, put the Windows-host plugin binary on the WSL `PATH`.

The plugin inherits Envelope's entire environment. Envelope execs whichever
`age-plugin-<name>` is first on `PATH`. The resolved absolute path is printed
on stderr the first time one launches, so a surprising binary is visible
rather than silent.

Put the directory of the plugin on `PATH` as an absolute path, for example
`/opt/homebrew/bin`. Envelope does not start a plugin that it finds through
a relative entry of `PATH`. Examples of relative entries are `.`, `bin` and
an empty entry, which is the current directory. If the first hit is in a
relative entry, the plugin does not start. Envelope does not then try a
later entry.

Envelope starts the plugin in the temporary directory of the system, as age
does. The plugin stays in the process group of Envelope. Its stderr goes to
`/dev/null`, except under `AGEDEBUG=plugin` (see [Exit codes](#exit-codes)).

## Prompts and touches

Hardware identities prompt on the terminal (`/dev/tty`), never on stdout.

A run with no controlling terminal and an interactive identity is refused
before any plugin starts, with `this identity needs a PIN and there is no
terminal to ask on`, and writes nothing. Ctrl-C in a terminal cancels the run
and leaves nothing behind — no `.partial`, no `-out`, no partial shard set,
and no `age-plugin-*` process — because the plugin shares Envelope's process group,
so the signal reaches it directly. A programmatic timeout cannot interrupt a
plugin that is blocked waiting for a card, which is why a run with no
terminal is refused up front rather than started and killed.
Envelope never falls back to stdin, which may be the payload.

A SIGINT or a SIGTERM that goes to Envelope only, for example from `kill`,
also cancels the run. The Rust binary then stops the plugin:

1. It stops the read of the plugin output. The read stops also if a second
   process keeps that output open, for example a wrapper script with no
   `exec`.
2. It closes the stdin of the plugin and sends SIGINT to the plugin, as
   age does when it closes a plugin. The plugin gets this one SIGINT only.
3. If the plugin does not stop in 2 seconds after that SIGINT, it sends
   SIGKILL.
4. The run stops with exit code 1 and leaves nothing behind.

`envelope-legacy` does not stop the plugin. It waits until the plugin
answers, for example after the touch, and then stops the run.

There is **no touch prompt for any key**, generated or imported. After five
seconds Envelope prints a wait line (`waiting on age-plugin-<name>…`). Touch
the key when you see it; that wait line is the only indication.

### The PIN prompt

A plugin can ask for a PIN, for example before an unwrap. Each binary shows
the prompt of the plugin on the terminal as the plugin sends it. Then it
reads one line from the terminal:

- Echo is off while you type, so the PIN does not show. After Enter, the
  terminal shows a line break.
- Backspace deletes the last character.
- The PIN goes only to the plugin. It is in no output, no error and no log
  of Envelope. `AGEDEBUG=plugin` is the one exception (see
  [Exit codes](#exit-codes)).
- A plugin can also ask for a value that is not a secret. Then echo stays
  on.

Each plugin interaction of the budget line can ask for the PIN one time.

Ctrl-C at the PIN prompt cancels the run:

1. Envelope turns echo on again at once. A second signal cannot stop
   Envelope before this restore, also if it comes at the same time as the
   first. After the run, `stty -a` shows `echo`.
2. The terminal also sends the signal to the plugin, because the plugin is
   in the process group of Envelope.
3. The run stops with exit code 1. It makes no `-out` file and no
   `.partial`, and no plugin process stays.

After the restore, a second Ctrl-C stops Envelope immediately. SIGTERM at
the prompt also turns echo on again. That signal goes to Envelope only, and
Envelope then stops the plugin. After a cancel, the Rust binary sends
nothing more to the plugin. Thus the error line of a Ctrl-C at the prompt
of the unwrap of `manifest.age` is the same in each binary:

```text
age plugin protocol error: age-plugin-<name>: <path of the manifest.age>
```

### The wait notice

The wait notice is the text `waiting on age-plugin-<name>...` on the
terminal, with three full stops. Each binary writes it when an unwrap waits
5 seconds for the next command of the plugin. The notice comes one time for
each wait, and the run continues when the plugin answers. The unwraps are the
manifest, the pin and the payload of `restore` and `verify`, the pin of a
v2 `split`, and the pin of `bind -add-recipient`. A wrap to a plugin
recipient gives no notice in the Rust binary.

### The budget line

Before any plugin starts, `restore` and `verify` write these lines on stderr
if the identity set has a plugin identity:

1. `using <path>`: the absolute path of the plugin binary of the first plugin
   identity. The line comes only if the set has no native X25519 identity,
   and only if the binary is in an absolute directory of `PATH`.
2. The budget line: the number of plugin interactions of the run.

The budget line counts one interaction for each different manifest copy that
the run reads, one for the payload, and one for the pin if a bundle of the
run has a pin. One plugin identity gives this line:

```
this run needs 3 plugin interactions, each of which may prompt
```

Each plugin identity can be tried at each of these sites. Thus with two or
more plugin identities, the line also gives the upper bound: the number of
plugin identities times the first number.

```
this run needs 3 plugin interactions, up to 6 if every identity is tried — each may prompt
```

With two or more `-in` directories after the dedup, or two or more different
manifest copies, a preamble line comes first. It ends with a semicolon:

```
3 shard directories hold 1 manifest copy;
this run needs 3 plugin interactions, each of which may prompt
```

```
3 shard directories hold 2 different manifest copies;
this run needs 4 plugin interactions, up to 8 if every identity is tried — each may prompt
```

One directory with one manifest copy gives no preamble. The run never uses
more interactions than the upper bound. It can use fewer, for example none
if a native identity opens the set: the budget line still comes. `split` and
`bind` write no `using` line and no budget line.

If the plugin cannot open the card it asks you to insert it. While another
identity is still untried, Envelope offers skip and defaults to skipping so
the next identity can run. On the last identity it presents the insert prompt
and waits. Envelope answers "plugged in" at most three times, then gives up
with `gave up waiting for age-plugin-<name> after 3 attempts` and tries any
remaining identities. That identity is skipped, not treated as a fatal error.

For fewer prompts, create or import the slot with `PinPolicy::Once` and
`TouchPolicy::Cached`. The policy must be set at creation or import: changing
it later has **no effect on existing slots** (age-plugin-yubikey
[issue #107](https://github.com/str4d/age-plugin-yubikey/issues/107)). An
imported key **always** prompts for a PIN, because the plugin can read neither
policy from an imported slot — so the recoverable configuration is the noisier
one.

Two caveats on those counts: `PinPolicy::Once`'s cached-PIN probe does not
work on the YubiKey 4 series, and `TouchPolicy::Cached` is a 15-second
**wall-clock** window, so reading cold USB media between two invocations can
cost a second touch.

### Recipient strings

A hardware identity's public recipient is an `age1…` string. Get it from the
plugin's own listing; for YubiKey that is `age-plugin-yubikey --list-all`.
Envelope never computes it from the identity stub.

The string is public. Encrypting to it does not need the card. Mixing a
hardware recipient with a paper (file-identity) recipient works: either
identity alone can restore.

### Hybrid recipients

A hybrid recipient is a post-quantum `age1pq1…` string. Do not mix a hybrid
recipient and an X25519 `age1…` recipient in one `-recipient` or
`-add-recipient` set. age gives a hybrid recipient the label `postquantum`,
and all recipients of one file must have the same labels. A file that one
X25519 recipient can open is not safe from a quantum computer. Thus `split`
and `bind` refuse a mixed set with this text and exit code 1:

```
incompatible recipients: can't mix post-quantum and classic recipients, or the file would be vulnerable to quantum computers
```

age wraps the file key for each recipient in list order, and compares the
labels after each wrap. Thus a wrap that fails before the first mismatch
comes first, for example `failed to wrap key for recipient #1: crypto/ecdh:
bad X25519 remote ECDH input: low order point` for a low-order key.

The refusal is not a usage error, and the usage line is not printed. A
string that is not a recipient is a usage error, and it comes first. A set
of two or more hybrid recipients is not a mixed set.

A hybrid identity has no X25519 scalar, so it has no MAC key for a manifest.
Use a hybrid identity through a bundle: `bind -identity pq.txt -recipient
age1pq1… -out bundle.txt`, then `split -identity bundle.txt`. A bare hybrid
identity file with no `-recipient` gives `identity is not an X25519
identity`. With a `-recipient` set, it gives `no identity bundle in this run;
create one with envelope bind`.

### The bundle

A hardware identity is stored as one small **bundle** file you back up. It
holds identity lines, the recorded public recipient strings, a public
`mac_key_id`, and a pin — the 32-byte seed, encrypted to those recipients. It
holds no plaintext secret. A stolen bundle yields nothing, because the seed is
encrypted to hardware.

**Its loss makes every shard set unverifiable and therefore unrestorable even
with a working key.** The bundle and the recovery recipient's key material are
the two durable artifacts; losing the bundle is not the same as still having
the card.

The file is still a valid `age` identity file (`age -d -i bundle.txt` works):
metadata lives on `#` lines, and the pin is base64, not age armor. `mac_key_id`
is public metadata — 32 lowercase hex characters on the `envelope-mac-key-id`
line — so you can read a backup and confirm it is the right one without the
card. The seed is long-lived on purpose and is never regenerated: a silently
new seed would look, to you, like every shard set you own had been forged.

A v2 manifest is not readable by a pre-hardware Envelope. Back the bundle up
alongside the key material, and **do not roll back past this release after
splitting with a bundle**.

### bind

`bind` writes the bundle. It is not keygen-for-hardware: it creates **no key
material on a device**. `age-plugin-yubikey --generate` or `ykman piv keys
import` owns that. Envelope never drives the PIV applet, manages PINs, or
writes certificates.

Three modes. Exactly one of `-out` with `-identity`, `-bundle` with
`-add-recipient`, or `-bundle` with `-replace-identity`. A conflict or a
missing pair is usage (exit 2). None of the flags is required on its own,
because there are three shapes.

**Create** costs **0** plugin interactions (encryption is to recipient
strings only):

```sh
envelope bind -identity stub.txt -recipient age1yubikey1… -recipient age1… -out bundle.txt
```

**Add a recipient** re-wraps the **same** seed and costs **1** plugin
interaction (never mints a seed):

```sh
envelope bind -bundle bundle.txt -add-recipient age1…
```

**Replace the identity line** copies the pin ciphertext verbatim, leaves
recipients and `mac_key_id` untouched, and costs **0** plugin interactions:

```sh
envelope bind -bundle bundle.txt -replace-identity stub.txt
```

Create refuses to overwrite: `identity file already exists` (exit 1). The
file is mode `0600`, valid UTF-8, and holds no 32-byte cleartext secret.
Ctrl-C during `bind` leaves the bundle exactly as it was.

The Rust binary and a bundle that records a hardware recipient: the Rust
binary encrypts to the hardware recipient with no card. It unwraps the pin
through the plugin identity of the bundle. If the plugin asks for the PIN,
the Rust binary asks on the terminal. `restore`, `verify`, `split` and
`bind -add-recipient` unwrap the pin one time in a run.
`bind -replace-identity` starts no plugin. See
[Hardware identities and the Rust binary](#hardware-identities-and-the-rust-binary).

#### The rotation trap

`-add-recipient` re-wraps the same seed so every existing *manifest* keeps
verifying, but age has no recipient rotation. Payloads already written remain
decryptable only by the original set. Adding a recipient for the *payload*
means a fresh `split`. See [issue #75](https://github.com/rootwarp/envelope/issues/75).

#### Imported-key recovery

The recoverable configuration is Envelope's recommendation, because a
generated-on-card key dies with the device. Generate a P-256 key offline,
`ykman piv keys import` it, generate a certificate, then
`age-plugin-yubikey --identity --slot N`. Bare `--identity` **hides** imported
keys: the gate is the certificate's Subject Organization attribute, not
attestation. An imported key cannot satisfy attestation, so the plugin reads
neither PIN nor touch policy and **always prompts for a PIN**. The recoverable
configuration is the noisier one.

Record, for each key: model, firmware (5.7+ preferred), serial, retired slot,
generated-on-card vs imported, PIN and touch policies — and that an imported
key's policies are unreadable. Get the recipient string from `--list` /
`--list-all`.

#### Replacement drill

Import the backed-up P-256 key into a replacement YubiKey, regenerate the
stub (`--identity --slot N`), then `envelope bind -replace-identity`. Every
existing shard set restores unchanged, with no re-encryption. The recipient
string is byte-identical (it is the public key); the stub is not, because it
embeds the device serial.

### split with a bundle

```sh
envelope split -identity bundle.txt -in secret.bin -out shards/ -k 3 -n 5
```

- **Encryption does not need the card.** The payload and the manifest go to recorded recipient *strings*, which is pure software — no PC/SC at all. **The pin unwrap does**, and that is the only thing you are prompted for at `split`. With `PinPolicy::Once` + `TouchPolicy::Cached` that is one PIN and one touch for the whole split.
- `-recipient` replaces the recorded set **for this split only** and never rewrites the bundle. Manifest verification still needs a bundle identity; the payload needs a member of the set you encrypted to. Those are two different questions.
- A split to a single plugin recipient warns, before any plugin starts:

  ```
  only one recipient (age1…): if that key is lost, reset or replaced by a firmware recall, this payload is gone. `envelope bind -add-recipient` adds a recovery recipient, but only for future splits.
  ```

- Recipient-side `Wrap` still starts plugin processes: a split to one plugin recipient spawns two (payload and manifest). For PIV both are card-free. Envelope does not budget those, because nothing under `internal/` may assume that of an arbitrary plugin.
- `-recipient` takes only a bech32 age recipient. There is no passphrase path, ever.
- A `-recipient` set of a hybrid recipient and an X25519 recipient is refused. See [Hybrid recipients](#hybrid-recipients).
- The Rust binary encrypts to a plugin recipient such as `age1yubikey1…` in the same way, with the same warning. It unwraps the pin through the plugin identity of the bundle. If the plugin asks for the PIN, the Rust binary asks on the terminal.

#### Indirection (not the default)

Someone who has decided rotation matters more than non-exportability can
encrypt the payload to a master X25519 identity and wrap that master to N
recipients. That pattern is documented here so the cost is visible, not so
it becomes the default.

**Cost to Goal #1 (the decryption key is non-exportable):** the decryption
key becomes a software scalar present in Envelope's address space at every
split and restore. One decryption of the bundle copies it, and the YubiKey
is never needed again. That converts non-exportable custody into a one-time
gate in front of an exportable key.

## Troubleshooting

| Message | Cause | Fix |
|---|---|---|
| `identity file already exists` | `keygen -out` points at an existing file | Choose another path; never overwrite a live identity |
| `identity file is invalid` | Not an age identity file | Point `-identity` at the `keygen` output |
| `identity bundle version is not supported` | The first non-empty line is not `# envelope-bundle: v1` | Use a v1 bundle; a newer format needs a newer Envelope |
| `identity bundle has an unknown or malformed field` | An `# envelope-…` line is unknown or not `# envelope-<key>: <value>` | Restore a known-good copy of the bundle; do not hand-edit envelope fields |
| `identity bundle exceeds size limit` | The file is larger than 64 KiB | Use another copy of the bundle; a real bundle is small |
| `identity file exceeds size limit` | The identity file is larger than 16 MiB | Refused before the file is read. 16 MiB is age's own identity parse limit, so a file age would parse in full is not refused |
| `identity bundle requires at least one recipient` | The bundle would record no public recipient, so it could not split | Get the public recipient from the plugin's own listing (`age-plugin-yubikey --list-all` for YubiKey) and record it |
| `identity bundle pin is corrupt` | The wrapped seed does not match this bundle's `mac_key_id` | Restore a known-good copy of the bundle; do not regenerate a seed |
| `plugin identity has no local recipient string` | A plugin identity stub carries no public key | Record the recipient with `envelope bind`, or get it from the plugin's own listing (`age-plugin-yubikey --list-all` for YubiKey) |
| `no identity bundle in this run; create one with envelope bind` | this shard set was made with a bundle; load it with `-identity bundle.txt` | Point `-identity` at the bundle `envelope bind` wrote |
| `two bundles in one run record different MAC keys; pass one` | two bundles in one run record different MAC keys; pass one | Pass one bundle, or two copies of the same one |
| `age plugin binary is not installed: age-plugin-<name> is not installed; install it with Homebrew, Nix, your distro package, or cargo install` | The plugin named by the identity is not on `PATH` | Install it with Homebrew, Nix, your distro package, or `cargo install`; confirm `age-plugin-<name>` is on `PATH` |
| `age plugin failed: age-plugin-<name> (<path>): <name> plugin: <text>` | The plugin refused the unwrap (no card, wrong card or slot, wrong PIN, blocked PIN, AEAD failure). `<path>` is the `-identity` file, and `<text>` is the first line of the error of the plugin, of 240 bytes or less | Plug in the right key, check the slot, retry with the correct PIN; a wrong PIN is fatal and is not retried |
| `age plugin protocol error: age-plugin-<name>` | The plugin did not start, exited, or broke the age plugin protocol | Reinstall the plugin from Homebrew, Nix, the distro package, or `cargo install`; confirm `age-plugin-<name> --version` runs |
| `<name> plugin: incorrect identity for recipient block` | The plugin found no stanza for this identity: the key of the identity is not a recipient of the file | Use the identity of a recipient of the split, or another `-identity` |
| `algorithm error` from `age-plugin-yubikey --list` / `--generate` / `--identity` | A PIV slot (any slot the plugin enumerates) holds a key with an unsupported algorithm. Decryption of existing files still works; setup breaks. [age-plugin-yubikey#241](https://github.com/str4d/age-plugin-yubikey/issues/241) on v0.5.1 | Use a slot the plugin supports, or retire the offending slot key; do not treat this as an Envelope decrypt failure |
| `Could not open YubiKey` / exclusive-access errors while `yubikey-agent` is running | `yubikey-agent` holds exclusive PC/SC access to the card. [age-plugin-yubikey#136](https://github.com/str4d/age-plugin-yubikey/issues/136) | Stop `yubikey-agent` (and any other exclusive PC/SC client) before Envelope |
| Plugin sees Envelope's whole environment | `cmd.Env` is unset, so the child inherits every variable Envelope has, including anything a wrapper exported | Treat the plugin process as Envelope-equivalent; do not rely on hiding secrets from it by environment |
| `output directory is not empty: …` | `split -out` has files in it | Use a new or empty directory |
| `k must be at least 1` / `n must be greater than k` / `n must not exceed 256` | Invalid `(k, n)` | Pick `1 ≤ k < n ≤ 256` |
| `no manifest.age in the shard directory: …` | `manifest.age` wasn't copied into `-in` | Copy any surviving copy of the manifest in |
| `a .partial file from a previous run is present: …` | An earlier restore was killed hard (e.g. power loss) | Delete the `.partial` — it may hold plaintext — then retry |
| `fatal error: out of memory` | The process ran out of memory. Exit 2 here is not a usage error | Restore exhausts memory before `.partial` exists and leaves nothing. Split leaves an empty `0700` `-out` directory |
| `output written but directory could not be synced: …` | The restored file was renamed into place, then directory fsync failed | Keep the output; treat crash durability of the directory entry as uncertain |
| `need at least K usable shards, have H` | Fewer than `k` shards survived the digest check | Find more shards; check that names/indices are right |
| `unusable shard at index N` | That path exists but is not a usable regular file | Remove the stray directory/FIFO or ignore it if `k` others are good |
| `result: damaged` | At least one shard is corrupt, but `k` usable shards remain | Replace the corrupt shards; restore still works |
| `result: unrestorable` | Fewer than `k` shards are usable, or the reconstructed payload failed | Find more intact shards; a payload failure means the reconstructed ciphertext is bad |
| `shard set is damaged: at least one shard failed its digest` | `verify` found a digest failure on a still-restorable set | Same as `result: damaged`; stderr names the failing indices |
| `H of N shards matched the manifest — the manifest may not belong to this shard set` | The manifest is from a different split than the shards | Use the `manifest.age` that was written with these shards |
| `no identity matched the file: …` | Wrong identity for this manifest | Use the identity the split was made with |
| `conflicting manifests: A/manifest.age and B/manifest.age describe different shard sets` | Two `-in` directories hold authentic manifests of the same version that disagree (a genuine conflict within one version), including two owners' manifests in one run | Use directories from the same split; exits 1 |
| `conflicting manifests: … these directories hold manifests from different splits` | Two `-in` directories hold authentic manifests from different splits (a v1 set and a v2 set in one run) | Run each split separately; exits 1 |
| `-in <path>: <reason>` | A `-in` path does not exist, is not a directory, or cannot be read | Only when two or more `-in` values are given; fix the path. A single missing `-in` still reports `no manifest.age…` |
| `manifest.age exceeds size limit: …` | `manifest.age` is far larger than a real manifest | Use another copy of the manifest |
| `malformed age file: …/manifest.age` | `manifest.age` is not age ciphertext (wrong file, truncated header) | Use another copy of the manifest |
| `failed to decrypt and authenticate payload chunk, file may be corrupted or tampered with: …/manifest.age` | `manifest.age` is damaged or was modified | Use another copy of the manifest |
| `unsupported manifest version` | this shard set was written by a newer binary; a v2 manifest is not readable by a pre-hardware Envelope — upgrade rather than downgrade | Upgrade Envelope |
| `manifest MAC key id mismatch` | this manifest was MAC'd with a pin you do not have (hint; the field is attacker-chosen) | Load the identity bundle used at split |
| `manifest MAC mismatch` | this manifest is forged or damaged (verdict) | Do not restore from this set; use another copy of the manifest only if you trust it |
| `Required flag(s) "…" not set` | A required flag is missing | Pass every flag listed in that command's help |
| `flag provided but not defined: -X` | Unknown flag | Drop it; see that command's help for the flags it accepts |
| `unexpected positional argument` | Extra argument after the flags | Remove it |
| `did you mean "…"?` | Command name is close to a known command | Use the suggested command |

Each binary gives the four plugin diagnoses with the same text. With many
identities, the error has one line for each identity that the run tried,
in the order of the attempts, and the last line ends with the path of the
file.

Interactive identities need a terminal; with none, the run is refused before any plugin starts, with `this identity needs a PIN and there is no terminal to ask on`.

A failed restore never leaves a partial output file behind.

## Hardware identities and the Rust binary

The Rust binary encrypts to a plugin recipient `age1<name>1…`, for example
the recipient of a YubiKey, and it decrypts with a plugin identity
`AGE-PLUGIN-<NAME>-1…`. It asks for a PIN on the terminal, as in
[The PIN prompt](#the-pin-prompt). It answers a confirmation of the plugin,
for example the prompt to insert the key, with the rules of
[Two keys, one shard set](#two-keys-one-shard-set). The texts on the
terminal and on stderr are the texts of the Go binary.
`make -C legacy build` writes the Go binary to
`legacy/bin/envelope-legacy`.

`bind`, `split`, `restore` and `verify` start the plugin `age-plugin-<name>`
from `PATH`, with the rules of [Install the plugin](#install-the-plugin).
`age-plugin-yubikey` wraps the file key with no card, no PIN and no touch.
Each wrap starts the plugin one time:

- `bind` starts it one time for the pin.
- `split` starts it one time for the payload and one time for the manifest.

The recipient strings are public, so the Rust binary needs no card for
these steps. The texts are the texts of the Go binary. For example, if the
plugin is not on `PATH`, `bind` and `split` fail with exit code 1 and this
error, and `split` leaves an empty `-out`:

```
failed to wrap key for recipient #0: <name> plugin: couldn't start plugin: "<name>" plugin not found: exec: "age-plugin-<name>": executable file not found in $PATH
```

A `split` to one plugin recipient only prints the warning of the Go binary
before any plugin starts. See [split with a bundle](#split-with-a-bundle).

The Rust identity set reads a line `AGE-PLUGIN-<NAME>-1…` as a plugin
identity, and keeps the full line as a secret. The load starts no process.
The set tries the native identities first, and then the plugin identities
in `-identity` order. Each attempt of a plugin identity starts the plugin
one time, and gives it the identity line and the stanzas of the file. One
unwrap is one interaction:

- `restore` and `verify` with a plugin identity alone unwrap the manifest,
  the pin of the bundle and the payload: three interactions.
- `split` with a bundle unwraps the pin: one interaction.
- `bind -add-recipient` unwraps the pin: one interaction.

A plugin that is not installed, that fails or that finds no stanza does not
stop the other identities. If no identity decrypts, the error has one line
for each identity that the set tried, with the texts of
[Troubleshooting](#troubleshooting). No output holds a part of the identity
line other than the plugin name.

A `split` with a bundle that has only plugin identities unwraps the pin
through the plugin, so it needs the key and its PIN. To split with no key,
put the paper identity into a copy of the bundle, and split with the copy:

```sh
envelope bind -identity stub.txt -recipient age1yubikey1… \
  -recipient "$(envelope recipient -identity paper.txt)" -out bundle.txt
cp bundle.txt paper-bundle.txt
envelope bind -bundle paper-bundle.txt -replace-identity paper.txt
envelope split -identity paper-bundle.txt -in secret.bin -out shards/
envelope restore -identity bundle.txt -identity paper.txt -in shards/ -out secret.bin
```

> **Warning:** Keep `paper-bundle.txt` as safe as `paper.txt`. The copy
> holds the paper identity, and that identity decrypts each shard set with
> no card.

A plugin identity needs the terminal `/dev/tty`, as in the Go binary. If
the set has no native X25519 identity and there is no terminal, `restore`,
`verify`, `split` and `bind -add-recipient` stop with exit code 1 before any
plugin starts:

```
this identity needs a PIN and there is no terminal to ask on
```

`split` encrypts the payload before the pin, as in Go, so a plugin
recipient starts its plugin before this error. A native identity with a
scalar never needs the terminal, because the natives come first. The Rust
binary never reads a value from stdin, because stdin can be the payload.

With a terminal, the Rust binary writes each `msg` of the plugin, each
insert prompt and the wait notice of [Prompts and touches](#prompts-and-touches)
on it, and it reads each PIN from it. The wait notice is the only notice
of a touch.
`restore` and `verify` write `using <path>` and the budget line on stderr
before any plugin starts, with the texts of the Go binary.

The Rust binary has the hybrid keys of the Go binary. It reads an
`AGE-SECRET-KEY-PQ-1…` identity line, also in a bundle, as a native identity
with no X25519 scalar. It encrypts to an `age1pq1…` recipient, and it reads
the sets of the Go binary that use hybrid keys. Each binary restores a
hybrid set of the other. The rules of [Hybrid recipients](#hybrid-recipients)
apply with the Go texts and exit codes.

The Go binary makes `-out` before it refuses a mixed set on `split`, and
leaves the empty directory. The Rust binary refuses the set before it makes
`-out`. It gives the Go text of a `-out` with an entry, of a `-out` that is
not a directory, and of a `-in` that does not open, because the Go binary
finds these errors before its encrypt.

## Memory of the Rust binary

The Rust binary holds less memory than the Go binary. `split` holds one
ciphertext buffer of `k` stripes and one parity row of one stripe. It sizes
the buffer one time, from the length of the age header and the size of the
input file. `restore` and `verify` join nothing. Each holds at most `k`
shards and the data shards that it reconstructs, for any number of `-in`
directories. `verify` reads each other shard and each other copy in blocks
of 64 KiB and keeps none of it.

`C` is the ciphertext size, and `d` is the number of data shards with no
usable copy. The limits are:

| Command | Design peak | Test limit |
|---|---|---|
| `split` | (1 + 1/k) × C + 16 MiB | (1 + 1/k + 0.5) × C + 16 MiB |
| `restore`, `verify` | (1 + d/k) × C + 16 MiB | (1 + min(k, n − k)/k + 0.5) × C + 16 MiB |

`make measure` runs `scripts/measure.sh`. The script measures the
maximum resident set and the wall time of each binary for a regular file of
36 MiB. In the table, "lost" is a set with min(k, n − k) data shards
deleted: shard-00 and shard-01 at both geometries. The values are from the
release binaries on an Apple M-series Mac (darwin, arm64). Each memory value
is a multiple of C, and C is 36.0 MiB:

| Geometry | Run | Rust | Test factor | Go | Rust s | Go s |
|---|---|---|---|---|---|---|
| (3,5) | split | 1.41 | 1.83 | 4.28 | 0.21 | 0.72 |
| (3,5) | restore, no loss | 1.08 | 2.17 | 5.00 | 0.15 | 0.19 |
| (3,5) | verify, no loss | 1.08 | 2.17 | 5.28 | 0.10 | 0.16 |
| (3,5) | restore, lost | 1.75 | 2.17 | 4.96 | 0.18 | 0.17 |
| (3,5) | verify, lost | 1.75 | 2.17 | 4.99 | 0.13 | 0.32 |
| (2,8) | split | 1.57 | 2.00 | 6.79 | 0.36 | 0.32 |
| (2,8) | restore, no loss | 1.08 | 2.50 | 7.34 | 0.20 | 0.28 |
| (2,8) | verify, no loss | 1.08 | 2.50 | 7.33 | 0.12 | 0.35 |
| (2,8) | restore, lost | 2.08 | 2.50 | 7.36 | 0.22 | 0.42 |
| (2,8) | verify, lost | 2.08 | 2.50 | 7.00 | 0.17 | 0.23 |

The measured values include the 16 MiB, but the test factors do not. Thus a
measured value can be above the design peak and still pass. The script fails
if a Rust value is above its test limit. It also fails if a Rust value is
not below the Go value of the same run. The
times have no limit, and they change from one run to the next.

The memory limit needs a regular input file. For a pipe or a device, for
example `-in /dev/stdin`, the size is not known before the read. The buffer
then grows as the ciphertext comes, and the peak can be about 3 × C. The
split still works, but the limit above does not apply, and no test measures
this case.
