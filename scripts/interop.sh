#!/usr/bin/env bash
# Interop harness of the Rust port.
#
# Usage: scripts/interop.sh [path/to/rust/envelope]
#        scripts/interop.sh identity path/to/rust/envelope
#        scripts/interop.sh restore path/to/rust/envelope
#        scripts/interop.sh verify path/to/rust/envelope
#        scripts/interop.sh age path/to/age-write
#        scripts/interop.sh v1 path/to/rust/envelope
#        scripts/interop.sh multidir path/to/rust/envelope
#        scripts/interop.sh v2 path/to/rust/envelope
#        scripts/interop.sh hybrid path/to/rust/envelope
#
# The script builds the Go binary from this tree as envelope-go and prints
# its version. The optional argument is the Rust binary. Without a stage,
# the script only checks that the Rust binary is an executable file.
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
#      (the Go helper TestTamperPayload in test/, build tag envelope_tamper,
#      makes the set in a new copy), no matching
#      shard, a wrong identity, two identities, no manifest, no directory,
#      a read-only -in and paths with ./.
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
#   3. TestRustWrittenAgeFilesDecrypt in test/ decrypts each file with
#      filippo.io/age and each identity of its recipients. The identity of no
#      recipient gets no match.
#
# The stage v1 runs the demo of phase P4, both directions of the v1 format
# and the memory test of split. Give it the release binary:
#   1. The Rust binary makes an identity, splits a file with -k 3 -n 5
#      (mode 0700 for -out, 0644 for each file), shard-03 and shard-04 are
#      removed, and each binary restores the file. cmp compares each file.
#   2. For each of the ten geometries of fixtures/geometry, the Go binary
#      splits and the Rust binary verifies and restores, and the Rust binary
#      splits and the Go binary verifies and restores. Each set is checked
#      with no loss and with min(k, n - k) data shards removed. Both
#      binaries give the same split stderr and the same verify report.
#   3. The maximum resident set of the Rust split of 36 MiB at (3, 5) is at
#      or below (1 + 1/k + 0.5) times the ciphertext length, plus 16 MiB.
#      The Go binary restores that set with two data shards removed.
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
# The stage v2 runs the demo of phase P6 with bundles of X25519 keys:
#   1. The Rust binary makes two identities, a bundle of both recipients
#      and a v2 set. The Rust binary restores with the bundle and the paper
#      identity, and the Go binary restores with the bundle alone.
#   2. The matrix of the stage v1 for that bundle: for each geometry, one
#      binary splits and the other verifies and restores, with no loss and
#      with min(k, n - k) data shards removed. Both binaries give the same
#      split stderr and the same verify report.
#   3. The bundle directions: each binary reads and updates a bundle of the
#      other binary. recipient prints the same set, -add-recipient keeps the
#      key id, a set that was split before the update still restores,
#      -replace-identity keeps the header, and the new identity restores.
#   4. A v1 set and a v2 set in two -in directories give the same stderr.
# The stage hybrid runs the demo of phase P7 with hybrid keys. age-keygen
# -pq of filippo.io/age makes the identities:
#   1. The Rust binary binds a hybrid identity to its recipient, splits to
#      the bundle and restores, and the Go binary restores the same set.
#      The Rust binary restores fixtures/v2-hybrid with its Go-written
#      bundle, and cmp compares the file with the Go restore.
#   2. The matrix of the stage v1 for a bundle of two hybrid recipients: for
#      each geometry, one binary splits and the other verifies and restores,
#      with no loss and with min(k, n - k) data shards removed. Both
#      binaries give the same split stderr and the same verify report.
#   3. The bundle directions: each binary reads and updates a hybrid bundle
#      of the other binary, and the paper identity restores a set of it.
#   4. Both binaries give the same exit code and stderr for a mixed set, a
#      malformed age1pq string and recipient of a bare hybrid identity.
# The script prints recipients and error texts, never an identity line.
# Each binary runs with stdin from /dev/null, so no run waits for input.
#
# ENVELOPE_INTEROP_DIR is the build directory. A relative value resolves
# from the directory of the caller. The default is bin/ of the repository.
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
identity | restore | verify | age | v1 | multidir | v2 | hybrid)
	stage=$1
	shift
	[ "$#" -eq 1 ] || usage "interop: the stage $stage needs the Rust binary"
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

cd "$(dirname "$0")/.."
out=${out:-$PWD/bin}
mkdir -p "$out"
go_bin="$out/envelope-go"
go build -o "$go_bin" ./cmd/envelope

printf 'envelope-go: %s\n' "$go_bin"
"$go_bin" -version </dev/null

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
# at the end.
repo=$PWD
stage_restore=$repo/scripts/interop-restore.sh
stage_verify=$repo/scripts/interop-verify.sh
stage_age=$repo/scripts/interop-age.sh
stage_v1=$repo/scripts/interop-v1.sh
stage_multidir=$repo/scripts/interop-multidir.sh
stage_v2=$repo/scripts/interop-v2.sh
stage_hybrid=$repo/scripts/interop-hybrid.sh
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
if [ "$stage" = v1 ]; then
	# shellcheck source=scripts/interop-v1.sh
	. "$stage_v1"
	exit 0
fi
if [ "$stage" = multidir ]; then
	# shellcheck source=scripts/interop-multidir.sh
	. "$stage_multidir"
	exit 0
fi
if [ "$stage" = v2 ]; then
	# shellcheck source=scripts/interop-v2.sh
	. "$stage_v2"
	exit 0
fi
if [ "$stage" = hybrid ]; then
	# shellcheck source=scripts/interop-hybrid.sh
	. "$stage_hybrid"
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
