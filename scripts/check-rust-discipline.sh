#!/usr/bin/env bash
# Grep gates for the Rust workspace. The crate graph test
# (crates/envelope/tests/graph.rs) checks the layers. This script checks the
# rules that are text searches.
# R0: crates/ exists. A gate with nothing to search fails.
# R1: the literal yubikey appears nowhere under crates/ (any case).
# R2: tracked files do not contain a native identity line (X25519 or hybrid).
# R3: std::io::stdout and std::io::stderr appear only in crates/envelope/src/main.rs.
# R4: no print macro (print, println, eprint, eprintln, dbg) names plaintext,
#     payload, secret, scalar or mac_key.
# R5: no process::Command and no Command::new under crates/, except in tests/
#     directories (AD-13). clippy.toml has the type-aware form of R3 and R5.
# A search error stops the script with a failure, so a broken search cannot
# pass a gate.
set -euo pipefail

cd "$(dirname "$0")/.."

fail() {
	printf '%s\n' "$@" >&2
	exit 1
}

# find_matches runs grep with the arguments and puts the output in $matches.
# It returns 0 if grep finds a match and 1 if not. Each other grep status
# stops the script.
find_matches() {
	local rc=0
	matches=$(grep "$@") || rc=$?
	case $rc in
	0) return 0 ;;
	1) return 1 ;;
	*) fail "grep error (status $rc): grep $*" ;;
	esac
}

# R0: crates/ exists.
[ -d crates ] || fail "R0: no crates/ directory in $(pwd)"

# R1: the literal yubikey appears nowhere under crates/.
if find_matches -rniI 'yubikey' crates; then
	fail "R1: yubikey literal under crates/" "$matches"
fi

# R2: tracked files do not contain a native identity line (X25519 or hybrid).
# The needles are assembled at run time, so this file does not contain them.
# The X25519 needle is the prefix, and it applies to each tracked file.
# The hybrid needle is the prefix and 58 bech32 characters, so a text that only
# names the prefix passes. It applies to each tracked file except the
# Go-written fixtures that hold a hybrid test identity. hybrid_fixtures names
# those files by name, so a new file under fixtures/ does not pass.
hybrid_fixtures=(
	':(exclude,glob)fixtures/**/pq.identity.txt'
	':(exclude,glob)fixtures/**/bundle.txt'
	':(exclude,glob)fixtures/vectors/age/*hybrid*'
)
# tracked_matches puts the tracked files that match in $matches. $1 is the
# git grep mode (-F or -E), $2 is the pattern and the other arguments are
# pathspecs. It returns 0 if a file matches and 1 if not. A git error stops
# the script.
tracked_matches() {
	local mode=$1 pattern=$2 rc=0
	shift 2
	matches=$(git grep -l "$mode" -e "$pattern" -- "$@") || rc=$?
	case $rc in
	0) return 0 ;;
	1) return 1 ;;
	*) fail "R2: git grep error (status $rc)" ;;
	esac
}
needle="AGE-SECRET-KEY-$((1))"
if tracked_matches -F "$needle" .; then
	fail "R2: native identity line ($needle) in tracked files" "$matches"
fi
pq_prefix="AGE-SECRET-KEY-PQ-$((1))"
if tracked_matches -E "${pq_prefix}[02-9AC-HJ-NP-Z]{58}" . "${hybrid_fixtures[@]}"; then
	fail "R2: hybrid identity line ($pq_prefix...) in a tracked file that is not a known fixture" "$matches"
fi

# R3: only main names the process streams.
stream_re='io::(std|Std)(out|err)\b|\bstd(out|err)[[:space:]]*\([[:space:]]*\)'
if find_matches -rnE --include='*.rs' "$stream_re" crates; then
	matches=$(printf '%s\n' "$matches" | grep -v '^crates/envelope/src/main\.rs:' || true)
	if [ -n "$matches" ]; then
		fail "R3: std::io::stdout or std::io::stderr outside crates/envelope/src/main.rs" "$matches"
	fi
fi

# R4: no print macro names a secret.
print_re='\b(e?print(ln)?|dbg)![[:space:]]*\(.*(plaintext|payload|secret|scalar|mac_key)'
if find_matches -rnE --include='*.rs' "$print_re" crates; then
	fail "R4: a print macro names a secret (plaintext, payload, secret, scalar or mac_key)" "$matches"
fi

# R5: no workspace crate starts a process (AD-13).
command_re='Command::new|process::.*\bCommand\b'
if find_matches -rnE --include='*.rs' --exclude-dir=tests "$command_re" crates; then
	fail "R5: process::Command outside tests/ (AD-13)" "$matches"
fi
