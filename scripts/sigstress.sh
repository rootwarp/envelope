#!/usr/bin/env bash
# The stress loop of the Rust signal tests.
#
# Usage: scripts/sigstress.sh [runs]
#
# The script builds the test binary of crates/envelope/tests/signal.rs with
# the feature signaltest, and runs it the given number of times (the
# default is 20). Each run has a limit of 300 seconds (timeout) and its own
# empty temporary directory (TMPDIR). After each run, the directory must be
# empty: a test that leaves a file fails the loop, also when the test
# itself passed. The script never runs another test binary with the
# feature.
set -euo pipefail

fail() {
	printf 'sigstress: %s\n' "$@" >&2
	exit 1
}

runs=${1:-20}
case $runs in
'' | *[!0-9]* | 0) fail "the number of runs must be a positive integer: $runs" ;;
esac
command -v timeout >/dev/null || fail "the loop needs timeout(1)"
command -v python3 >/dev/null || fail "the loop needs python3"

cd "$(dirname "$0")/.."
# The JSON messages of cargo give the path of the test binary.
bin=$(cargo test -p envelope --locked --features signaltest --test signal --no-run \
	--message-format=json | python3 -I -c '
import json, sys
for line in sys.stdin:
    message = json.loads(line)
    target = message.get("target", {})
    if message.get("reason") == "compiler-artifact" and target.get("name") == "signal" \
            and "test" in target.get("kind", []) and message.get("executable"):
        print(message["executable"])
')
[ -n "$bin" ] && [ -x "$bin" ] || fail "no test binary of tests/signal.rs"

# A relative TMPDIR gives a relative path. Thus the path is made absolute
# before the trap and the runs use it.
work=$(mktemp -d "${TMPDIR:-/tmp}/envelope-sigstress.XXXXXX")
case $work in
/*) ;;
*) work=$PWD/$work ;;
esac
trap 'rm -rf "$work"' EXIT
chmod 700 "$work"
for i in $(seq 1 "$runs"); do
	tmp=$work/run-$i
	mkdir "$tmp"
	TMPDIR=$tmp timeout 300 "$bin" --quiet </dev/null >"$work/out" 2>&1 ||
		fail "run $i of $runs failed:" "$(cat "$work/out")"
	left=$(cd "$tmp" && ls -A)
	[ -z "$left" ] || fail "run $i of $runs left files in its temporary directory:" "$left"
	rmdir "$tmp"
	printf 'sigstress: run %s of %s: %s\n' "$i" "$runs" "$(grep '^test result' "$work/out")"
done
printf 'sigstress: %s runs passed, no file left in a temporary directory\n' "$runs"
