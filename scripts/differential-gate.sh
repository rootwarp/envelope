#!/usr/bin/env bash
# The gate of the stage differential of scripts/interop.sh.
#
# Usage: scripts/differential-gate.sh rows path/to/known-differences.md
#        scripts/differential-gate.sh check path/to/rows key results rust_exit go_exit
#
# The mode rows reads the table of the section "The differential run" of
# known-differences.md. A row of the table has this form:
#
#   | `<key>` | <results> | <Rust exit code>, <Go exit code> | <section> |
#
# <results> is a list of exit, files, stderr and stdout, separated by
# commas. The mode prints one line "<key> <results> <rust> <go>" for each
# row, with the results in alphabetic order and joined with commas. It
# fails in these conditions:
#   - The section has no row, or a row does not have the form.
#   - A key is in two rows, or a row names an unknown result.
#   - A row names exit, and the two exit codes of the row are equal. Or a
#     row does not name exit, and the two exit codes are not equal.
#   - A row names exit, and its key is not a plugin case (plugin/) or a
#     case of the completion protocol of the Go binary (completion/).
#
# The mode check compares the results of one case with the rows that the
# mode rows printed. <results> is the list of the results that differ, in
# the same form, and an empty argument if no result differs. It fails in
# these conditions:
#   - An exit code is not 0, 1 or 2. A panic of the Rust binary gives 101,
#     a run that the stage stopped gives 124, and a signal gives more.
#   - The results that differ are not the results of the row of the key.
#     A key with no row accepts no difference.
#   - The key has a row, and the exit codes are not the codes of the row.
#
# Each failure prints one line on stderr and gives exit code 1. A usage
# error gives exit code 2.
set -euo pipefail

usage() {
	printf '%s\n' "$@" "usage: scripts/differential-gate.sh rows path/to/known-differences.md" \
		"       scripts/differential-gate.sh check path/to/rows key results rust_exit go_exit" >&2
	exit 2
}

fail() {
	printf 'differential: %s\n' "$@" >&2
	exit 1
}

# rows prints the checked rows of the table of the file $1.
rows() {
	awk '
	function bad(message) {
		printf "differential: known-differences.md line %d: %s\n", NR, message > "/dev/stderr"
		failed = 1
	}
	/^## / { section = ($0 == "## The differential run"); next }
	!section || !/^\| `/ { next }
	{
		if (!match($0, /^\| `[^`]+` \| [a-z, ]+ \| [0-9]+, [0-9]+ \|/)) {
			bad("the row does not have the form | `key` | results | rust, go | section |")
			next
		}
		split($0, cell, "|")
		key = cell[2]; gsub(/[ `]/, "", key)
		list = cell[3]; gsub(/ /, "", list)
		pair = cell[4]; gsub(/ /, "", pair)
		split(pair, code, ",")
		n = split(list, result, ",")
		# A sort of the few results, so that the order of the row does not matter.
		for (i = 1; i <= n; i++)
			for (j = i + 1; j <= n; j++)
				if (result[j] < result[i]) { t = result[i]; result[i] = result[j]; result[j] = t }
		sorted = ""
		exit_named = 0
		for (i = 1; i <= n; i++) {
			if (result[i] !~ /^(exit|files|stderr|stdout)$/) bad("unknown result " result[i] " of " key)
			if (i > 1 && result[i] == result[i - 1]) bad("the result " result[i] " of " key " is there two times")
			if (result[i] == "exit") exit_named = 1
			sorted = sorted (i > 1 ? "," : "") result[i]
		}
		if (key in seen) bad("the key " key " is in two rows")
		seen[key] = 1
		if (exit_named && code[1] == code[2]) bad(key " names exit, but its exit codes are equal")
		if (!exit_named && code[1] != code[2]) bad(key " does not name exit, but its exit codes differ")
		if (exit_named && key !~ /^(plugin|completion)\//)
			bad(key " names exit, and the key is not a plugin case or a completion case")
		print key, sorted, code[1], code[2]
		count++
	}
	END {
		if (count == 0) bad("the section The differential run has no row")
		exit failed
	}
	' "$1"
}

# check checks the results of the case $2 against the rows of the file $1.
check() {
	local rows_file=$1 key=$2 got=$3 rc_rust=$4 rc_go=$5 row want
	for rc in "$rc_rust" "$rc_go"; do
		case $rc in
		0 | 1 | 2) ;;
		*) fail "$key: exit code $rc (rust $rc_rust, go $rc_go) is not 0, 1 or 2" ;;
		esac
	done
	row=$(awk -v key="$key" '$1 == key { print $2, $3, $4 }' "$rows_file")
	want=${row%% *}
	if [ "$got" != "$want" ]; then
		fail "$key: the results that differ are \"${got:-none}\", and known-differences.md accepts \"${want:-none}\""
	fi
	if [ -n "$row" ] && [ "${row#* }" != "$rc_rust $rc_go" ]; then
		fail "$key: the exit codes are $rc_rust (rust) and $rc_go (go), and known-differences.md gives $(printf '%s' "${row#* }" | sed 's/ / (rust) and /') (go)"
	fi
}

case "${1:-}" in
rows)
	[ "$#" -eq 2 ] || usage "differential: rows needs the path of known-differences.md"
	[ -f "$2" ] || fail "no file $2"
	rows "$2"
	;;
check)
	[ "$#" -eq 6 ] || usage "differential: check needs the rows, the key, the results and two exit codes"
	check "$2" "$3" "$4" "$5" "$6"
	;;
*)
	usage "differential: the mode is rows or check"
	;;
esac
