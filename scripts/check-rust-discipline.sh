#!/usr/bin/env bash
# Grep gates for the Rust workspace. The crate graph test
# (crates/envelope/tests/graph.rs) checks the layers. This script checks the
# rules that are text searches.
# R0: crates/ exists. A gate with nothing to search fails.
# R1: the literal yubikey appears nowhere under crates/ (any case).
# R2: tracked files do not contain a native identity line (X25519 or hybrid).
# R3: std::io::stdout and std::io::stderr appear only in crates/envelope/src/main.rs
#     and in crates/envelope/fake-plugin/main.rs, the main of the fake age
#     plugin of the tests.
# R4: no print macro (print, println, eprint, eprintln, dbg) names plaintext,
#     payload, secret, scalar or mac_key.
# R5: no process::Command and no Command::new under crates/, except in tests/
#     directories and in crates/envelope/src/plugin_process.rs, the process
#     transport of the age plugins (AD-13). A second file fails the rule.
#     clippy.toml has the type-aware form of R3 and R5.
# R6: no test run turns on the feature signaltest, except --test signal.
#     No release build turns on the feature fakeplugin.
# R7: no Rust file under crates/ names Zeroizing, the wrapper type of the
#     zeroize crate. Its Debug output prints the secret. A secret is an
#     envelope_age::Secret (I-17). clippy.toml has the type-aware form of R7.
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

# R3: only main names the process streams. The filter removes the lines of
# the main of the binary and of the main of the fake age plugin, by their
# full paths.
stream_re='io::(std|Std)(out|err)\b|\bstd(out|err)[[:space:]]*\([[:space:]]*\)'
if find_matches -rnE --include='*.rs' "$stream_re" crates; then
	matches=$(printf '%s\n' "$matches" |
		grep -v -e '^crates/envelope/src/main\.rs:' -e '^crates/envelope/fake-plugin/main\.rs:' ||
		true)
	if [ -n "$matches" ]; then
		fail "R3: std::io::stdout or std::io::stderr outside crates/envelope/src/main.rs and the main of the fake plugin" "$matches"
	fi
fi

# R4: no print macro names a secret.
print_re='\b(e?print(ln)?|dbg)![[:space:]]*\(.*(plaintext|payload|secret|scalar|mac_key)'
if find_matches -rnE --include='*.rs' "$print_re" crates; then
	fail "R4: a print macro names a secret (plaintext, payload, secret, scalar or mac_key)" "$matches"
fi

# R5: no workspace crate starts a process (AD-13). The one exception is the
# process transport of the age plugins. The filter removes the lines of that
# file only, by its full path.
command_re='Command::new|process::.*\bCommand\b'
if find_matches -rnE --include='*.rs' --exclude-dir=tests "$command_re" crates; then
	matches=$(printf '%s\n' "$matches" | grep -v '^crates/envelope/src/plugin_process\.rs:' || true)
	if [ -n "$matches" ]; then
		fail "R5: process::Command outside tests/ and crates/envelope/src/plugin_process.rs (AD-13)" "$matches"
	fi
fi

# R6: no test run turns on the feature signaltest, except the run of the
# signal tests (architecture section 9.1). With the feature, each restore,
# verify and split of the other test binaries parks until its token is set.
# The rule reads each tracked Makefile, script and workflow as command
# lines: it removes each shell comment (a # at the start or after white
# space), and it joins a line that ends in \ to the next line. A command
# line of a test run (cargo test, cargo nextest, cargo llvm-cov) that names
# the feature or --all-features must name --test signal exactly one time,
# and no other target selection (--tests, --workspace, --all, --all-targets,
# --lib, --bins, --examples, --benches, --doc). In a Cargo.toml, the
# feature can only be defined: a default set or a dependency that turns it
# on fails.
feature_re='signaltest|--all-features'
run_re='\bcargo\b.*\b(test|nextest|llvm-cov)\b'
signal_re='--test[= ]signal([[:space:]]|$)'
target_re='--test[= ]'
other_re='--(tests|workspace|all|all-targets|lib|bins|examples|benches|doc)([[:space:]=]|$)'

# tracked_lines puts the tracked lines that match the extended pattern $1
# in $matches, as file:line:text. The other arguments are pathspecs. It
# returns 0 if a line matches and 1 if not. A git error stops the script.
tracked_lines() {
	local pattern=$1 rc=0
	shift
	matches=$(git grep -nE -e "$pattern" -- "$@") || rc=$?
	case $rc in
	0) return 0 ;;
	1) return 1 ;;
	*) fail "R6: git grep error (status $rc)" ;;
	esac
}

# command_lines prints each command line of the file $1 as file:line:text,
# with the shell comments removed and the continued lines joined. The line
# is the number of the first physical line.
command_lines() {
	awk -v file="$1" '
	function flush() {
		if (joined != "") print file ":" first ":" joined
		joined = ""
	}
	{
		text = $0
		sub(/(^|[ \t])#.*$/, "", text)
		if (joined == "") first = FNR
		continued = sub(/\\[ \t]*$/, "", text)
		joined = joined " " text
		if (!continued) flush()
	}
	END { flush() }
	' "$1"
}

# is_comment returns 0 if the text $1 starts with # after white space.
is_comment() {
	local text=${1#"${1%%[![:space:]]*}"}
	[[ $text == '#'* ]]
}

# has_one_signal_target returns 0 if the command line $1 names --test
# signal, names no other --test, and names no other target selection.
has_one_signal_target() {
	local rest=$1 count=0
	printf '%s\n' "$1" | grep -qE -e "$signal_re" || return 1
	printf '%s\n' "$1" | grep -qE -e "$other_re" && return 1
	while [[ $rest =~ $target_re ]]; do
		count=$((count + 1))
		rest=${rest#*"${BASH_REMATCH[0]}"}
	done
	[ "$count" -eq 1 ]
}

bad=
files=$(git ls-files -- Makefile '*.mk' 'scripts/*' '.github/workflows/*') ||
	fail "R6: git ls-files error"
while IFS= read -r file; do
	[ -n "$file" ] || continue
	lines=$(command_lines "$file") || fail "R6: awk error: $file"
	while IFS= read -r hit; do
		text=${hit#*:*:}
		printf '%s\n' "$text" | grep -qE -e "$feature_re" || continue
		printf '%s\n' "$text" | grep -qE -e "$run_re" || continue
		has_one_signal_target "$text" && continue
		bad+="$hit"$'\n'
	done <<<"$lines"
done <<<"$files"
if tracked_lines 'signaltest' Cargo.toml 'crates/*/Cargo.toml'; then
	while IFS= read -r hit; do
		text=${hit#*:*:}
		is_comment "$text" && continue
		[[ $text =~ ^[[:space:]]*signaltest[[:space:]]*= ]] && continue
		bad+="$hit"$'\n'
	done <<<"$matches"
fi
if [ -n "$bad" ]; then
	fail "R6: a test run with the feature signaltest that is not the run of --test signal" "$bad"
fi

# R6, the feature fakeplugin: the feature builds the fake age plugin
# age-plugin-envtest (crates/envelope/Cargo.toml). A test run, a clippy run
# and a debug build can turn it on. A cargo command line that names the
# feature or --all-features must not make a release: it names no
# --release, -r, --profile or install. A group of short flags with r, for
# example -rF, is -r. A flag ends at a character that is not a letter, a
# digit, _ or -, for example ; ) or >. In a Cargo.toml, the feature can only
# be defined or be a required feature of a target. A default set, another
# feature or a dependency that turns it on fails.
fake_re='fakeplugin|--all-features'
cargo_re='\bcargo\b'
release_re='(^|[^[:alnum:]_-])(--release|-[[:alpha:]]*r[[:alnum:]]*|--profile([= ].*)?|install)([^[:alnum:]_-]|$)'
while IFS= read -r file; do
	[ -n "$file" ] || continue
	lines=$(command_lines "$file") || fail "R6: awk error: $file"
	while IFS= read -r hit; do
		text=${hit#*:*:}
		printf '%s\n' "$text" | grep -qE -e "$fake_re" || continue
		printf '%s\n' "$text" | grep -qE -e "$cargo_re" || continue
		printf '%s\n' "$text" | grep -qE -e "$release_re" || continue
		bad+="$hit"$'\n'
	done <<<"$lines"
done <<<"$files"
if tracked_lines 'fakeplugin' Cargo.toml 'crates/*/Cargo.toml'; then
	while IFS= read -r hit; do
		text=${hit#*:*:}
		is_comment "$text" && continue
		[[ $text =~ ^[[:space:]]*fakeplugin[[:space:]]*= ]] && continue
		[[ $text =~ ^[[:space:]]*required-features[[:space:]]*= ]] && continue
		bad+="$hit"$'\n'
	done <<<"$matches"
fi
if [ -n "$bad" ]; then
	fail "R6: a release build or a manifest entry that turns on the feature fakeplugin" "$bad"
fi

# R7: no Rust file names the wrapper type of the zeroize crate. The type
# prints its value in its Debug output, so a {:?} of a secret in a log, a
# panic or a failed assert shows the secret. The search finds the name
# in each form: a path, an import, an alias and a comment.
if find_matches -rnI --include='*.rs' 'Zeroizing' crates; then
	fail "R7: Zeroizing under crates/: hold a secret in envelope_age::Secret (I-17)" "$matches"
fi
