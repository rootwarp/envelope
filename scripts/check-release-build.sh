#!/usr/bin/env bash
# The gate of the release build.
# G1: a release build of the workspace with the default features has no
#     age-plugin-* binary. The fake age plugin of the tests
#     (crates/envelope/fake-plugin) needs the feature fakeplugin, and rule R6
#     of scripts/check-rust-discipline.sh keeps the feature out of each
#     release build.
# The script runs the release build with no C compiler, as make build does.
# cargo gives the path of each executable, so CARGO_TARGET_DIR,
# CARGO_BUILD_TARGET and a --target of a cargo configuration need no rule
# here. The check fails for an age-plugin-* executable of the build, and for
# an age-plugin-* file in a directory of the release executables. A file of an
# earlier build also fails the check: remove it with cargo clean --release.
# A cargo error or a python3 error stops the script with a failure.
set -euo pipefail

cd "$(dirname "$0")/.."

fail() {
	printf '%s\n' "$@" >&2
	exit 1
}

command -v python3 >/dev/null || fail "G1: the gate needs python3"

executables=$(
	CC=false CXX=false cargo build --workspace --release --locked \
		--message-format=json-render-diagnostics </dev/null |
		python3 -I -c '
import json, sys
for line in sys.stdin:
    message = json.loads(line)
    if message.get("reason") == "compiler-artifact" and message.get("executable"):
        print(message["executable"])
'
) || fail "G1: the release build failed"
[ -n "$executables" ] || fail "G1: the release build gave no executable"

found=
dirs=
while IFS= read -r exe; do
	case $(basename "$exe") in
	age-plugin-*) found+="$exe"$'\n' ;;
	esac
	dir=$(dirname "$exe")
	case $'\n'"$dirs" in
	*$'\n'"$dir"$'\n'*) ;;
	*) dirs+="$dir"$'\n' ;;
	esac
done <<<"$executables"
while IFS= read -r dir; do
	[ -n "$dir" ] || continue
	for file in "$dir"/age-plugin-*; do
		if [ -e "$file" ]; then
			found+="$file"$'\n'
		fi
	done
done <<<"$dirs"
if [ -n "$found" ]; then
	fail "G1: an age-plugin-* binary in the release build (the feature fakeplugin is for tests only)" "$found"
fi
printf 'G1: the release build has no age-plugin-* binary:\n%s' "$dirs"
