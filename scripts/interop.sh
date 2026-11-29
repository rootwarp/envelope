#!/usr/bin/env bash
# Interop harness of the Rust port.
#
# Usage: scripts/interop.sh [path/to/rust/envelope]
#        scripts/interop.sh identity path/to/rust/envelope
#        scripts/interop.sh restore path/to/rust/envelope
#        scripts/interop.sh verify path/to/rust/envelope
#        scripts/interop.sh age path/to/age-write
#        scripts/interop.sh multidir path/to/rust/envelope
#        scripts/interop.sh matrix
#        scripts/interop.sh differential
#        scripts/interop.sh plugin path/to/age-plugin-envtest
#
# The script builds the Go binary from the Go module in legacy/ as
# envelope-go and prints its version. The optional argument is the Rust binary. Without a stage,
# the script only checks that the Rust binary is an executable file. The
# stages matrix and differential take no argument: they build the release
# Rust binary with cargo, and the stage matrix also builds the example
# parity-check of envelope-erasure. cargo gives the path of each
# executable, so CARGO_TARGET_DIR and CARGO_BUILD_TARGET apply.
#
# The stage identity runs the demo of phase P1 with both binaries:
#   1. Each binary makes an identity with keygen. The mode is 0600, and
#      keygen prints nothing.
#   2. Each binary prints the recipient of each of the two identities. The
#      two lines for one identity are equal, byte for byte.
#   3. Each binary refuses a set of bad identity files, the malformed
#      X25519 identity files of fixtures/malformed, and an existing
#      keygen -out path. The exit codes and the stderr bytes are equal.
#   4. Both binaries print the same recorded set of a Go-written bundle,
#      also of the hybrid bundle of fixtures/v2-hybrid, and give the same
#      stderr for a bundle with no pin, for a malformed plugin line, for a
#      bare hybrid identity and for a hybrid line with a bad checksum.
#
# The stage restore runs the demo of phase P2 and the memory test of
# restore. Give it the release binary, because the memory test measures it:
#   1. The Go binary splits a file of 36 MiB with -k 3 -n 5. The two data
#      shards shard-00 and shard-01 are removed, the Rust binary restores,
#      and cmp compares the file.
#   2. Each binary restores the same shard sets: with lost, corrupt and
#      short shards, too few shards, no matching shard, a wrong identity, no
#      manifest, a leftover .partial, a directory as -out and a file size
#      limit. The exit codes and the stderr bytes are equal, and the
#      restored files are equal.
#   3. The maximum resident set of the Rust restore, with no lost shard and
#      with the n - k data shards lost, is at or below the test factor of
#      architecture section 11 times the ciphertext length, plus 16 MiB.
#      python3 reads the getrusage value of the child. The same test
#      measures the Rust verify of the two sets.
#
# The stage verify runs the demo of phase P3 and compares the reports:
#   0. The Go test TestTamperPayloadWritesAFreshCopy (build tag
#      envelope_tamper) checks the tamper helper of step 3.
#   1. The Rust binary verifies fixtures/geometry/3-5: healthy and exit 0.
#      shard-04 is removed: degraded and exit 0.
#   2. Each binary verifies each one-directory v1 set of fixtures/ in four
#      states: healthy, one parity shard removed, one corrupt shard, and
#      n - k + 1 shards removed. The exit codes, the stdout bytes and the
#      stderr bytes are equal, and the Rust verify changes no file.
#   3. The same for a payload chunk that fails with correct shard digests
#      (the Go helper TestTamperPayload in legacy/test/, build tag
#      envelope_tamper, makes the set in a new copy), no matching shard,
#      a wrong identity, two identities, no manifest, no directory, a
#      read-only -in and paths with ./.
#
# The stage age takes the example age-write of envelope-age, not the Rust
# binary. It is the reverse direction of the age format:
#   1. The Go binary makes three identities and one identity of no
#      recipient. age-keygen -pq of filippo.io/age makes two hybrid
#      identities and one hybrid identity of no recipient.
#   2. age-write encrypts a plaintext of each length 0, 1, 65535, 65536,
#      65537, 131072 and 131073 to one and to three X25519 recipients, and
#      to one and to two hybrid recipients. The length on disk equals the
#      ciphertext_len that age-write prints. age-write refuses a mix of an
#      X25519 and a hybrid recipient with the Go label error, exit 1 and no
#      file.
#   3. TestRustWrittenAgeFilesDecrypt in legacy/test/ decrypts each file with
#      filippo.io/age and each identity of its recipients. The identity of no
#      recipient gets no match.
#
# The stage multidir runs the demo of phase P5 with the set
# fixtures/v1-shardset in more than one -in directory:
#   1. The Rust binary restores and verifies the set with its shards in
#      three directories a, b and c, with a copy of manifest.age in each.
#   2. The Rust verify of the layout of fixtures/v1-multidir (b/manifest.age
#      is a directory) gives the stdout and the stderr of the capture, byte
#      for byte.
#   3. Each binary restores and verifies the same layouts: the demo, the
#      capture, a slot rescued by a later directory, the manifest in the
#      last directory only, three spellings of one directory, two manifests
#      that do not agree, a missing directory, no manifest, and a FIFO at a
#      shard path and at the path of manifest.age. The exit codes, the
#      stdout bytes and the stderr bytes are equal, the restored files are
#      equal, and the Rust verify changes no file. Each run has a limit of
#      60 seconds, so a read that waits on a FIFO fails the stage.
# The stage matrix joins the interop runs of the data phases into one
# matrix. It replaces the stages v1, v2 and hybrid of the earlier phases.
# age-keygen -pq of filippo.io/age makes the hybrid identities:
#   1. The demos: the Rust binary splits a file identity, a Go-written
#      bundle of two X25519 recipients and a Rust-written bundle of two
#      hybrid recipients at (3, 5), with mode 0700 for -out and 0644 for
#      each file. Two shards are removed, and each binary restores. The
#      paper identity alone, in a copy of the X25519 bundle from
#      -replace-identity of each binary, restores the X25519 set with each
#      binary. Each binary restores fixtures/v2-hybrid with its Go-written
#      bundle.
#   2. The Rust binary splits a file of 3 MiB and 1 byte with each key type
#      at (3, 5) and at (2, 8), min(k, n - k) data shards are removed, and
#      the Go binary verifies and restores.
#   3. The matrix: for the three key types and each of the ten geometries
#      of fixtures/geometry, the Go binary splits and the Rust binary
#      verifies and restores, and the Rust binary splits and the Go binary
#      verifies and restores. Each set is checked with no loss and with
#      min(k, n - k) data shards removed. Both binaries give the same split
#      stderr and the same verify report, and each report gives the removed
#      shards as missing and each other shard as ok.
#   4. The bundle directions, for X25519 keys and for hybrid keys: each
#      binary binds a bundle, and the other binary reads it with recipient,
#      split and restore and updates it with -add-recipient. The key id
#      does not change, the first binary restores the old set with the
#      updated bundle, and -replace-identity of the other binary gives a
#      bundle that restores the larger set with each binary.
#   5. The geometry sweep of 40 geometries. The Go binary splits, and the
#      example parity-check computes each parity shard from the Go data
#      shards and compares the bytes. The Rust binary splits, min(k, n - k)
#      data shards are removed, and the Go binary verifies, with the same
#      check of the report, and restores with the Rust parity.
#   The stage prints the wall time of the matrix, of the bundle directions
#   and of the sweep.
# The stage differential runs both binaries on each case of
# fixtures/malformed, as restore, verify and recipient, and on a list of
# wrong command lines. It compares the exit code, stdout, stderr and the
# files of the run directory. scripts/differential-gate.sh checks each case
# against the section "The differential run" of known-differences.md: a
# difference with no row, a row with other results or other exit codes, an
# exit code difference of a case that is not a plugin case or a completion
# case, and an exit code that is not 0, 1 or 2 fail the stage. A row that
# the run does not give, and a refusal of a hybrid key or of a mixed v1 and
# v2 run that gives exit code 0 or changes a file, also fail the stage.
# The script prints recipients and error texts, never an identity line.
# Each binary runs with stdin from /dev/null, so no run waits for input.
#
# The stage plugin takes the Rust fake age plugin age-plugin-envtest (a
# build with the feature fakeplugin), not the Rust binary. The Go client
# runs against it:
#   1. The Go binary binds, splits and restores with the Rust fake as
#      age-plugin-envfixture on its PATH, and the fake wraps each file key.
#   2. A negative control shows that the Go tests use the binary of
#      ENVELOPE_FAKEPLUGIN_BINARY.
#   3. The Go tests of the plugin path run with the Rust fake in place of
#      the Go fake: each mode, the logs, and the restore of
#      fixtures/v2-plugin-and-native through the fake as envfixture.
#   4. The Rust client runs against the Go fake: the Rust binary (a release
#      build of cargo) binds and splits with the Go fake on its PATH, and
#      the Go binary restores that set through the Go fake.
#   5. The plugin path across both binaries (scripts/interop-plugin-cross.sh),
#      one time with the Go fake and one time with the Rust fake. The
#      bundles hold one stub that asks for the PIN, and python3 types the
#      PIN on a pseudo-terminal:
#      - the Go binary binds and splits, and the Rust binary restores and
#        verifies;
#      - the Rust binary binds and splits, and the Go binary restores and
#        verifies;
#      - the Rust binary adds a recipient to the Go bundle with
#        -add-recipient, and the Go binary restores with it, and the
#        reverse;
#      - each binary refuses a stub that the fake does not accept.
#      The protocol log of the fake gives the number of plugin starts of
#      each run, and the PIN is in no output of a run.
#
# ENVELOPE_INTEROP_DIR is the build directory. A relative value resolves
# from the directory of the caller. The default is legacy/bin/ of the
# repository.
# A relative Rust path also resolves from the directory of the caller.
set -euo pipefail

usage() {
	printf '%s\n' "$@" "usage: scripts/interop.sh [path/to/rust/envelope]" >&2
	exit 2
}

# absolute gives the path from the directory of the caller as an absolute path.
absolute() {
	case "$1" in
	/*) printf '%s\n' "$1" ;;
	*) printf '%s/%s\n' "$PWD" "${1#./}" ;;
	esac
}

stage=
case "${1:-}" in
identity | restore | verify | age | multidir | plugin)
	stage=$1
	shift
	[ "$#" -eq 1 ] || usage "interop: the stage $stage needs the Rust binary"
	;;
matrix | differential)
	stage=$1
	shift
	[ "$#" -eq 0 ] || usage "interop: the stage $stage builds both binaries and takes no argument"
	;;
esac
[ "$#" -le 1 ] || usage "interop: too many arguments"

rust=${1:-}
if [ -n "$rust" ]; then
	if [ ! -f "$rust" ] || [ ! -x "$rust" ]; then
		usage "interop: the Rust binary is not an executable file: $rust"
	fi
	rust=$(absolute "$rust")
fi

out=
if [ -n "${ENVELOPE_INTEROP_DIR:-}" ]; then
	out=$(absolute "$ENVELOPE_INTEROP_DIR")
fi
# cargo resolves a relative CARGO_TARGET_DIR from its own directory, which
# is the repository. The script resolves it from the directory of the
# caller, as the other paths.
if [ -n "${CARGO_TARGET_DIR:-}" ]; then
	CARGO_TARGET_DIR=$(absolute "$CARGO_TARGET_DIR")
	export CARGO_TARGET_DIR
fi

cd "$(dirname "$0")/.."
out=${out:-$PWD/legacy/bin}
mkdir -p "$out"
go_bin="$out/envelope-go"
go -C legacy build -o "$go_bin" ./cmd/envelope

printf 'envelope-go: %s\n' "$go_bin"
"$go_bin" -version </dev/null

# cargo_build runs the release build of cargo with the arguments, and
# prints the path of the executable of the target $1 of the kind $2 (bin or
# example). cargo gives the path, so a CARGO_TARGET_DIR, a
# CARGO_BUILD_TARGET or a --target of a cargo configuration needs no rule
# here.
cargo_build() {
	local name=$1 kind=$2
	shift 2
	cargo build --release --locked --message-format=json-render-diagnostics "$@" </dev/null |
		python3 -I -c '
import json, sys
name, kind = sys.argv[1:3]
paths = []
for line in sys.stdin:
    message = json.loads(line)
    target = message.get("target") or {}
    if (message.get("reason") == "compiler-artifact" and target.get("name") == name
            and kind in target.get("kind", []) and message.get("executable")):
        paths.append(message["executable"])
if len(paths) != 1:
    sys.exit("interop: cargo gave %d executables of %s %s" % (len(paths), kind, name))
print(paths[0])
' "$name" "$kind"
}

# The stages matrix and differential build the release Rust binary. The
# stage matrix also builds the example parity-check of envelope-erasure for
# the geometry sweep. The stage plugin builds the release Rust binary as
# $rust_envelope, because its argument is the Rust fake plugin.
parity_check=
rust_envelope=
case $stage in
matrix | differential | plugin)
	if ! command -v python3 >/dev/null; then
		printf 'interop: the stage %s needs python3\n' "$stage" >&2
		exit 1
	fi
	if [ "$stage" = plugin ]; then
		rust_envelope=$(cargo_build envelope bin -p envelope --bin envelope)
		printf 'rust envelope: %s\n' "$rust_envelope"
	else
		rust=$(cargo_build envelope bin -p envelope --bin envelope)
	fi
	if [ "$stage" = matrix ]; then
		parity_check=$(cargo_build parity-check example -p envelope-erasure --example parity-check)
		printf 'parity-check: %s\n' "$parity_check"
	fi
	;;
esac

if [ -z "$rust" ]; then
	exit 0
fi
printf 'rust binary: %s\n' "$rust"
if [ -z "$stage" ]; then
	printf 'interop: no interop run at this stage\n'
	exit 0
fi

fail() {
	printf 'interop: %s\n' "$@" >&2
	exit 1
}

# The identities are secrets: the work directory is private and is removed
# at the end. $legacy is the Go module.
repo=$PWD
legacy=$repo/legacy
stage_restore=$repo/scripts/interop-restore.sh
stage_verify=$repo/scripts/interop-verify.sh
stage_age=$repo/scripts/interop-age.sh
stage_multidir=$repo/scripts/interop-multidir.sh
stage_matrix=$repo/scripts/interop-matrix.sh
stage_differential=$repo/scripts/interop-differential.sh
stage_plugin=$repo/scripts/interop-plugin.sh
stage_plugin_cross=$repo/scripts/interop-plugin-cross.sh
work=$(mktemp -d "${TMPDIR:-/tmp}/envelope-interop.XXXXXX")
trap 'rm -rf "$work"' EXIT
chmod 700 "$work"
cd "$work"

# mode prints the permission bits of a file in octal.
mode() {
	case "$(uname -s)" in
	Darwin) stat -f '%Lp' "$1" ;;
	*) stat -c '%a' "$1" ;;
	esac
}

# keygen runs "$1 keygen -out $2" and checks the mode and the empty streams.
keygen() {
	"$1" keygen -out "$2" </dev/null >keygen.out 2>keygen.err || fail "keygen failed: $1 -out $2"
	[ ! -s keygen.out ] && [ ! -s keygen.err ] || fail "keygen printed: $1"
	[ "$(mode "$2")" = 600 ] || fail "the mode of $2 is $(mode "$2"), not 600"
	printf '%s keygen -out %s: mode 0600, prints nothing\n' "$(basename "$1")" "$2"
}

if [ "$stage" = restore ]; then
	# shellcheck source=scripts/interop-restore.sh
	. "$stage_restore"
	exit 0
fi
if [ "$stage" = verify ]; then
	# shellcheck source=scripts/interop-verify.sh
	. "$stage_verify"
	exit 0
fi
if [ "$stage" = age ]; then
	# shellcheck source=scripts/interop-age.sh
	. "$stage_age"
	exit 0
fi
if [ "$stage" = multidir ]; then
	# shellcheck source=scripts/interop-multidir.sh
	. "$stage_multidir"
	exit 0
fi
if [ "$stage" = matrix ]; then
	# shellcheck source=scripts/interop-matrix.sh
	. "$stage_matrix"
	exit 0
fi
if [ "$stage" = differential ]; then
	# shellcheck source=scripts/interop-differential.sh
	. "$stage_differential"
	exit 0
fi
if [ "$stage" = plugin ]; then
	# shellcheck source=scripts/interop-plugin.sh
	. "$stage_plugin"
	exit 0
fi

keygen "$rust" rust-id.txt
keygen "$go_bin" go-id.txt

# The recipient of each identity, from each binary.
for id in rust-id.txt go-id.txt; do
	"$rust" recipient -identity "$id" </dev/null >rust.out 2>rust.err || fail "rust recipient failed: $id"
	"$go_bin" recipient -identity "$id" </dev/null >go.out 2>go.err || fail "go recipient failed: $id"
	[ ! -s rust.err ] && [ ! -s go.err ] || fail "recipient printed on stderr: $id"
	cmp -s rust.out go.out || fail "the recipients of $id differ"
	printf 'recipient -identity %s: both binaries print %s' "$id" "$(cat rust.out)"
	printf '\n'
done

# Bad identity files. Each line of the identity is made at run time.
line=$(head -n 1 rust-id.txt)
: >bad-empty.txt
printf '# comment\n\n' >bad-comment.txt
printf 'garbage\n' >bad-garbage.txt
printf '%s\n%s\n' "$line" "$line" >bad-two.txt
printf ' %s\n' "$line" >bad-lead.txt
printf '%s \n' "$line" >bad-trail.txt
printf '%s\n' "$line" | tr 'A-Z' 'a-z' >bad-lower.txt
printf '%s\n' "${line%?}" >bad-short.txt
head -c $((16 * 1024 * 1024 + 1)) /dev/zero >bad-big.txt
mkdir bad-dir

# same runs both binaries with the arguments and compares the exit codes and
# the stderr bytes. stdout must be empty.
same() {
	local rc_rust=0 rc_go=0
	"$rust" "$@" </dev/null >rust.out 2>rust.err || rc_rust=$?
	"$go_bin" "$@" </dev/null >go.out 2>go.err || rc_go=$?
	[ "$rc_rust" = "$rc_go" ] || fail "exit $rc_rust (rust) and $rc_go (go): $*"
	cmp -s rust.err go.err || fail "the stderr differs: $*"
	[ ! -s rust.out ] && [ ! -s go.out ] || fail "stdout is not empty: $*"
	printf '%s: exit %s, %s' "$*" "$rc_rust" "$(cat rust.err)"
	printf '\n'
}

for bad in bad-empty.txt bad-comment.txt bad-garbage.txt bad-two.txt \
	bad-lead.txt bad-trail.txt bad-lower.txt bad-short.txt bad-big.txt \
	bad-dir absent.txt; do
	same recipient -identity "$bad"
done
for fixture in identity-empty/id.txt identity-comment-only/id.txt \
	identity-garbage/id.txt; do
	same recipient -identity "$repo/fixtures/malformed/$fixture"
done

# The recorded set of a Go-written bundle: the same stdout, exit 0 and an
# empty stderr with each binary. The hybrid recipient is long, so the
# script prints its number of characters.
for bundle in "$repo/fixtures/v2-plugin-and-native/bundle.txt" "$repo/fixtures/v2-hybrid/bundle.txt"; do
	"$rust" recipient -identity "$bundle" </dev/null >rust.out 2>rust.err || fail "rust recipient failed: $bundle"
	"$go_bin" recipient -identity "$bundle" </dev/null >go.out 2>go.err || fail "go recipient failed: $bundle"
	[ ! -s rust.err ] && [ ! -s go.err ] || fail "recipient printed on stderr: $bundle"
	cmp -s rust.out go.out || fail "the recorded sets differ: $bundle"
	printf 'recipient -identity %s: both binaries print the same %s bytes\n' "$bundle" "$(wc -c <rust.out | tr -d ' ')"
done

printf '# envelope-bundle: v1\n%s\n' "$line" >bundle-native.txt
same recipient -identity bundle-native.txt
same recipient -identity "$repo/fixtures/malformed/identity-plugin-malformed/id.txt"
same recipient -identity "$repo/fixtures/v2-hybrid/pq.identity.txt"
same recipient -identity "$repo/fixtures/malformed/identity-hybrid-corrupt/pq.identity.txt"
same keygen -out rust-id.txt
same keygen -out go-id.txt
same keygen -out nodir/id.txt
printf 'interop: identity stage passed\n'
