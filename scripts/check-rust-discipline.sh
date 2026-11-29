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
# R8: no text under crates/ names the Go binary envelope-legacy or the part
#     -legacy (any case), so no message of the Rust binary sends the user to
#     the Go binary. A line that holds only a comment of a Rust file or a
#     TOML file can name it.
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

# R8: no text under crates/ names the Go binary. The Rust binary supports
# each identity of the Go binary, so no error, help text, doc or test
# string sends the user to the Go binary. The search finds -legacy in any
# case, so it finds the full name and a name in two parts with the dash on
# the second part, for example concat!("envelope", "-legacy"). A text
# search cannot find each form that code can assemble. The string
# "# envelope-" of the bundle header is not a part of the name, so the
# search does not find envelope- alone. A line that holds only a comment
# can name it:
# - In a Rust file, a scan of the file finds the comments. It knows line
#   comments, nested block comments, strings, raw strings and char
#   literals. A line that starts with * is code if it is not in a block
#   comment. A line with code and a comment fails, because the code can
#   hold the name. Put the comment on its own line.
# - In a TOML file, a line that starts with # after white space, if the
#   file has no string of more than one line (""" or ''').
# - In each other file, for example the Markdown of a crate, each line is
#   text that ships. A Markdown heading is text.
# If the scan of a Rust file ends in a string or a block comment, it lost
# its place, and no line of the file is a comment line.

# rust_comment_lines prints the number of each line of the Rust file $1
# that holds no code, one number on each line. It prints no number if the
# file ends in a string or in a block comment. The state of the scan: depth
# is the depth of the block comments, str is 1 in a string and 2 in a raw
# string, and ending is the text that ends the raw string.
rust_comment_lines() {
	LC_ALL=C awk '
	function ident(ch) { return ch ~ /[A-Za-z0-9_]/ }
	{
		line = $0
		n = length(line)
		i = 1
		code = (str > 0)
		while (i <= n) {
			c = substr(line, i, 1)
			c2 = substr(line, i, 2)
			if (depth > 0) {
				if (c2 == "/*") { depth++; i += 2 }
				else if (c2 == "*/") { depth--; i += 2 }
				else i++
				continue
			}
			if (str == 1) {
				if (c == "\\") i += 2
				else { if (c == "\"") str = 0; i++ }
				continue
			}
			if (str == 2) {
				if (substr(line, i, length(ending)) == ending) { str = 0; i += length(ending) }
				else i++
				continue
			}
			if (c2 == "//") break
			if (c2 == "/*") { depth = 1; i += 2; continue }
			if (c == " " || c == "\t" || c == "\r") { i++; continue }
			code = 1
			if (c == "\"") { str = 1; i++; continue }
			if ((i == 1 || !ident(substr(line, i - 1, 1))) &&
			    match(substr(line, i), /^[bc]?r#*"/)) {
				ending = substr(line, i, RLENGTH)
				gsub(/[^#]/, "", ending)
				ending = "\"" ending
				str = 2
				i += RLENGTH
				continue
			}
			if (c == "\047") {
				if (substr(line, i + 1, 1) == "\\") {
					j = index(substr(line, i + 3), "\047")
					i += (j > 0) ? 3 + j : 1
				} else if (substr(line, i + 2, 1) == "\047") {
					i += 3
				} else {
					i++
				}
				continue
			}
			i++
		}
		if (!code) skip = skip FNR "\n"
	}
	END { if (depth == 0 && str == 0) printf "%s", skip }
	' "$1"
}

# toml_comment_lines prints the number of each line of the TOML file $1
# that starts with # after white space. It prints no number if the file
# has a string of more than one line.
toml_comment_lines() {
	awk -v dq='"""' -v sq="'''" '
	index($0, dq) || index($0, sq) { multi = 1 }
	/^[ \t]*#/ { skip = skip FNR "\n" }
	END { if (!multi) printf "%s", skip }
	' "$1"
}

# comment_lines prints the number of each comment line of the file $1.
comment_lines() {
	case $1 in
	*.rs) rust_comment_lines "$1" ;;
	*.toml) toml_comment_lines "$1" ;;
	esac
}

if find_matches -rniI -e '-legacy' crates; then
	bad=
	scanned=
	skip=
	while IFS= read -r hit; do
		[ -n "$hit" ] || continue
		file=${hit%%:*}
		rest=${hit#*:}
		number=${rest%%:*}
		if [ "$file" != "$scanned" ]; then
			scanned=$file
			skip=$(comment_lines "$file") || fail "R8: awk error: $file"
			skip=" $(printf '%s\n' "$skip" | tr '\n' ' ') "
		fi
		[[ $skip == *" $number "* ]] && continue
		bad+="$hit"$'\n'
	done <<<"$matches"
	if [ -n "$bad" ]; then
		fail "R8: a text under crates/ names the Go binary envelope-legacy or the part -legacy" "$bad"
	fi
fi
