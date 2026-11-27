#!/usr/bin/env bash
# Interop harness of the Rust port.
#
# Usage: scripts/interop.sh [path/to/rust/envelope]
#
# The script builds the Go binary from this tree as envelope-go and prints
# its version. The optional argument is the Rust binary. At this stage the
# script only checks that the Rust binary is an executable file. A later
# stage runs both binaries in both directions.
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
"$go_bin" -version

if [ -n "$rust" ]; then
	printf 'rust binary: %s\n' "$rust"
	printf 'interop: no interop run at this stage\n'
fi
