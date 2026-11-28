#!/usr/bin/env bash
# The memory and time measurement of both binaries (architecture section 11,
# FR-RS-15 and NFR-RS-07).
#
# Usage: scripts/measure.sh path/to/rust/envelope [path/to/go/envelope]
#        scripts/measure.sh check path/to/rows
#        scripts/measure.sh build-go path/to/envelope-go
#
# Give the release binary, because the memory test measures it. Without a
# Go binary, the script builds the Go binary from the Go module in legacy/.
# The mode build-go runs only that build step, with the Go binary at the
# path of its argument, and measures nothing. For each of the
# geometries (3, 5) and (2, 8), each binary splits a regular file of
# 36 MiB, restores it with no lost shard and with min(k, n - k) data shards
# deleted, and verifies the two sets. cmp compares each restored file. The
# usable line of each verify report must give n shards for the full set and
# n - min(k, n - k) shards for the set with the deleted shards.
# python3 runs each command and reads the maximum resident set of the child
# (getrusage) and the wall time. ru_maxrss is bytes on darwin and KiB on
# Linux.
#
# The mode check reads the rows of a measurement, prints the table and
# checks each row. A row is "k n run c rust_rss go_rss rust_s go_s": the
# run (split, restore, restore-lost, verify or verify-lost), the ciphertext
# length and the two maxima in bytes, and the two wall times in seconds.
# Each of the ten pairs of a geometry and a run must have exactly one row.
# A row fails if the Rust maximum is above its limit, or if the Rust
# maximum is not below the Go maximum. The limit is the test factor of
# architecture section 11 times c, plus 16 MiB:
#   split                1 + 1/k + 0.5
#   restore and verify   1 + min(k, n - k)/k + 0.5
# The limit of restore and verify with no lost shard is the same limit, as
# in the Go memory test. The column factor of the table is the test factor,
# without the 16 MiB. The times have no limit (D9).
#
# The script prints recipients and sizes, never an identity line. Each
# binary runs with stdin from /dev/null, so no run waits for input.
set -euo pipefail

fail() {
	printf 'measure: %s\n' "$@" >&2
	exit 1
}

usage() {
	printf '%s\n' "$@" "usage: scripts/measure.sh path/to/rust/envelope [path/to/go/envelope]" \
		"       scripts/measure.sh check path/to/rows" \
		"       scripts/measure.sh build-go path/to/envelope-go" >&2
	exit 2
}

# absolute gives the path from the directory of the caller as an absolute path.
absolute() {
	case "$1" in
	/*) printf '%s\n' "$1" ;;
	*) printf '%s/%s\n' "$PWD" "${1#./}" ;;
	esac
}

overhead=$((16 << 20))
mib=$((1 << 20))

# limit prints the limit in bytes of the run $3 at (k, n) = ($1, $2) for the
# ciphertext length $4. The test factor is a fraction over 6k, so that the
# shell computes the limit with integers.
limit() {
	local k=$1 n=$2 run=$3 c=$4 lost
	case $run in
	split) lost=1 ;;
	restore | restore-lost | verify | verify-lost) lost=$((n - k < k ? n - k : k)) ;;
	*) return 1 ;;
	esac
	printf '%s\n' $((c * (9 * k + 6 * lost) / (6 * k) + overhead))
}

# The geometries and the runs of the measurement. check requires one row
# for each pair, so that a missing run or a lost geometry fails.
geometries="3,5 2,8"
runs="split restore verify restore-lost verify-lost"
expected=
for geometry in $geometries; do
	for run in $runs; do
		expected="$expected $geometry,$run"
	done
done

# check reads the rows of the file $1, prints the table and checks each row.
# Each pair of a geometry and a run of $expected must have exactly one row.
check() {
	local rows=$1 k n run c rust go rust_s go_s extra bound failed=0 count=0 key seen=" " want
	[ -f "$rows" ] || fail "no file of rows: $rows"
	printf '%-8s %-14s %8s %9s %8s %9s %8s %8s %7s %7s\n' \
		geometry run "c MiB" "rust MiB" "rust/c" "factor" "go MiB" "go/c" "rust s" "go s"
	while read -r k n run c rust go rust_s go_s extra; do
		count=$((count + 1))
		if [ -n "$extra" ] || [ -z "$go_s" ]; then
			fail "row $count: want 8 fields: $k $n $run $c $rust $go $rust_s $go_s $extra"
		fi
		for value in "$k" "$n" "$c" "$rust" "$go"; do
			case $value in
			'' | *[!0-9]*) fail "row $count: $value is not a number" ;;
			esac
		done
		[ "$c" -gt 0 ] || fail "row $count: the ciphertext length is 0"
		bound=$(limit "$k" "$n" "$run" "$c") || fail "row $count: unknown run $run"
		key="$k,$n,$run"
		case " $expected " in
		*" $key "*) ;;
		*) fail "row $count: ($k,$n) $run is not a run of the measurement" ;;
		esac
		case $seen in
		*" $key "*) fail "row $count: ($k,$n) $run is a second row of the same run" ;;
		esac
		seen="$seen$key "
		awk -v k="$k" -v n="$n" -v run="$run" -v c="$c" -v r="$rust" -v g="$go" \
			-v b="$bound" -v o="$overhead" -v m="$mib" -v rs="$rust_s" -v gs="$go_s" 'BEGIN {
			printf "(%d,%d)    %-14s %8.1f %9.1f %8.3f %9.3f %8.1f %8.3f %7s %7s\n",
				k, n, run, c / m, r / m, r / c, (b - o) / c, g / m, g / c, rs, gs
		}'
		if [ "$rust" -gt "$bound" ]; then
			printf 'measure: (%s,%s) %s: the Rust maximum %s is above the limit %s\n' \
				"$k" "$n" "$run" "$rust" "$bound" >&2
			failed=1
		fi
		if [ "$rust" -ge "$go" ]; then
			printf 'measure: (%s,%s) %s: the Rust maximum %s is not below the Go maximum %s\n' \
				"$k" "$n" "$run" "$rust" "$go" >&2
			failed=1
		fi
	done <"$rows"
	[ "$count" -gt 0 ] || fail "no row in $rows"
	for want in $expected; do
		case $seen in
		*" $want "*) ;;
		*)
			printf 'measure: no row of (%s) %s\n' "${want%,*}" "${want##*,}" >&2
			failed=1
			;;
		esac
	done
	[ "$failed" = 0 ] || exit 1
	printf 'measure: %s rows, each Rust maximum is at or below its limit and below the Go maximum\n' "$count"
}

repo=$(cd "$(dirname "$0")/.." && pwd)

# build_go builds the Go binary of legacy/ at the absolute path $1. go build
# writes its temporary files in the absolute directory $2.
build_go() {
	(cd "$repo/legacy" && TMPDIR=$2 go build -o "$1" ./cmd/envelope)
}

if [ "${1:-}" = check ]; then
	[ "$#" -eq 2 ] || usage "measure: check needs one file of rows"
	check "$2"
	exit 0
fi

if [ "${1:-}" = build-go ]; then
	[ "$#" -eq 2 ] || usage "measure: build-go needs one path"
	target=$(absolute "$2")
	build_tmp=$(mktemp -d "${TMPDIR:-/tmp}/envelope-measure-go.XXXXXX")
	build_tmp=$(absolute "$build_tmp")
	trap 'rm -rf "$build_tmp"' EXIT
	build_go "$target" "$build_tmp"
	exit 0
fi

[ "$#" -ge 1 ] && [ "$#" -le 2 ] || usage "measure: give the Rust binary and, as an option, the Go binary"
rust=$1
[ -f "$rust" ] && [ -x "$rust" ] || usage "measure: the Rust binary is not an executable file: $rust"
rust=$(absolute "$rust")
go_bin=
if [ "$#" -eq 2 ]; then
	[ -f "$2" ] && [ -x "$2" ] || usage "measure: the Go binary is not an executable file: $2"
	go_bin=$(absolute "$2")
fi
command -v python3 >/dev/null || fail "the measurement needs python3"

script=$repo/scripts/measure.sh
# The identity is a secret: the work directory is private and is removed at
# the end.
# A relative TMPDIR gives a relative path, and the script changes its
# directory. Thus the path is made absolute before the trap uses it.
work=$(mktemp -d "${TMPDIR:-/tmp}/envelope-measure.XXXXXX")
work=$(absolute "$work")
trap 'rm -rf "$work"' EXIT
chmod 700 "$work"
if [ -z "$go_bin" ]; then
	go_bin=$work/envelope-go
	# go build also needs an absolute TMPDIR.
	build_go "$go_bin" "$work"
fi
cd "$work"
printf 'rust binary: %s\ngo binary: %s\n' "$rust" "$go_bin"

# run_measured runs the command $3... with stdout to the file $1 and stderr
# to the file $2, and prints the maximum resident set of the child in bytes and the wall time
# in seconds. A run that does not exit 0 fails, and a run of more than 600
# seconds fails.
run_measured() {
	python3 -I -c '
import resource, subprocess, sys, time
with open(sys.argv[1], "wb") as out, open(sys.argv[2], "wb") as err:
    start = time.monotonic()
    run = subprocess.run(sys.argv[3:], stdin=subprocess.DEVNULL,
                         stdout=out, stderr=err, timeout=600)
    seconds = time.monotonic() - start
if run.returncode != 0:
    sys.exit("exit %d: %s" % (run.returncode, " ".join(sys.argv[3:])))
rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
print(rss if sys.platform == "darwin" else rss * 1024, "%.3f" % seconds)
' "$@"
}

"$rust" keygen -out id.txt </dev/null || fail "rust keygen failed"
head -c $((36 << 20)) /dev/urandom >secret.bin

# measure_binary measures the binary $3 at (k, n) = ($1, $2), in the
# directory $4. It writes one line for each run to $4/runs:
# "run c rss seconds".
measure_binary() {
	local k=$1 n=$2 bin=$3 dir=$4 lost c i measured name shards usable
	lost=$((n - k < k ? n - k : k))
	mkdir "$dir"
	measured=$(run_measured /dev/null "$dir/split.err" "$bin" split -identity id.txt -in secret.bin \
		-out "$dir/shards" -k "$k" -n "$n") || fail "($k,$n) split failed: $bin"
	set -- $measured
	c=$(sed -n 's/^encrypted \([0-9][0-9]*\) bytes$/\1/p' "$dir/split.err")
	[ -n "$c" ] || fail "($k,$n): no ciphertext length in the split status: $bin"
	printf 'split %s %s %s\n' "$c" "$1" "$2" >"$dir/runs"

	cp -R "$dir/shards" "$dir/lost"
	for i in $(seq 0 $((lost - 1))); do
		rm "$dir/lost/$(printf 'shard-%02d' "$i")"
	done
	for shards in shards lost; do
		name=restore
		[ "$shards" = lost ] && name=restore-lost
		rm -f "$dir/out.bin"
		measured=$(run_measured /dev/null "$dir/$name.err" "$bin" restore -identity id.txt \
			-in "$dir/$shards" -out "$dir/out.bin") || fail "($k,$n) $name failed: $bin"
		set -- $measured
		cmp -s secret.bin "$dir/out.bin" || fail "($k,$n) $name: the restored file differs: $bin"
		printf '%s %s %s %s\n' "$name" "$c" "$1" "$2" >>"$dir/runs"
		name=verify${name#restore}
		measured=$(run_measured "$dir/$name.out" "$dir/$name.err" "$bin" verify -identity id.txt \
			-in "$dir/$shards") || fail "($k,$n) $name failed: $bin"
		set -- $measured
		# The report proves the set of the run: n usable shards with no loss,
		# and n - lost usable shards with the data shards deleted.
		usable=$n
		[ "$shards" = lost ] && usable=$((n - lost))
		grep -qx "usable $usable of $n, need $k" "$dir/$name.out" ||
			fail "($k,$n) $name: the report does not give usable $usable of $n: $bin"
		printf '%s %s %s %s\n' "$name" "$c" "$1" "$2" >>"$dir/runs"
	done
	rm -f "$dir/out.bin"
	rm -rf "$dir/shards" "$dir/lost"
}

: >rows
for geometry in $geometries; do
	k=${geometry%,*} n=${geometry#*,}
	measure_binary "$k" "$n" "$rust" "rust-$k-$n"
	measure_binary "$k" "$n" "$go_bin" "go-$k-$n"
	while read -r run c rss seconds && read -r go_run go_c go_rss go_seconds <&3; do
		[ "$run" = "$go_run" ] || fail "($k,$n): the runs $run and $go_run do not agree"
		[ "$c" = "$go_c" ] || fail "($k,$n): the ciphertext lengths $c and $go_c differ"
		printf '%s %s %s %s %s %s %s %s\n' "$k" "$n" "$run" "$c" "$rss" "$go_rss" \
			"$seconds" "$go_seconds" >>rows
	done <"rust-$k-$n/runs" 3<"go-$k-$n/runs"
done
"$script" check rows
