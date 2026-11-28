# The stage differential of scripts/interop.sh. interop.sh builds both
# binaries and sources this file in its private work directory, with $rust,
# $go_bin, $repo, $work and fail defined.
#
# The stage runs both binaries on the same input and compares four results:
# the exit code (exit), the stdout bytes (stdout), the stderr bytes (stderr)
# and the files of the run directory after the run (files). The input is
# each case of fixtures/malformed and a list of wrong command lines. Each
# case has a key, for example cli/split-k-zero.
#
# The section "The differential run" of known-differences.md has one table
# row for each accepted difference: the key, the results that differ and
# the exit codes of the two binaries. scripts/differential-gate.sh reads the
# rows and checks each case against them. The header of that script gives
# its rules. This file adds two rules:
#   - A table row has a key that the stage does not run.
#   - A case of the keys hybrid/ and mixed/ (the refusals of the earlier
#     stages hybrid and v2) gives exit code 0 in a binary, or the run
#     changes a file of the run directory. A Go run with an accepted files
#     difference can change files.
#
# Each binary runs in the same run directory, a new copy of the template of
# the case, so the paths in the texts are equal. Each run has stdin from
# /dev/null, no AGEDEBUG variable but that of the case, a limit of 60
# seconds and PATH=/usr/bin:/bin. The stage fails if age-plugin-envfixture
# is on that PATH. The script prints keys, exit codes and the results that
# differ, never an identity line. xtrace is off when the script writes an
# identity line.

known=$repo/known-differences.md
[ -f "$known" ] || fail "no known-differences.md in $repo"

gate=$repo/scripts/differential-gate.sh
"$gate" rows "$known" >accepted.txt || fail "the table of known-differences.md has an error"
child_path=/usr/bin:/bin
if PATH=$child_path command -v age-plugin-envfixture >/dev/null; then
	fail "age-plugin-envfixture is on $child_path, so the plugin cases do not give the texts with no plugin"
fi
: >seen.txt

# snapshot prints the path, the type, the mode, the size and the SHA-256 of
# each entry under $1, in path order. The time of the last change is not in
# the snapshot, because the two runs are at different times.
snapshot() {
	python3 -I -c '
import hashlib, os, stat, sys
root = sys.argv[1]
for base, dirs, files in sorted(os.walk(root)):
    dirs.sort()
    for name in [""] + sorted(files):
        path = os.path.join(base, name) if name else base
        st = os.lstat(path)
        digest = ""
        if stat.S_ISREG(st.st_mode) and os.access(path, os.R_OK):
            with open(path, "rb") as f:
                digest = hashlib.sha256(f.read()).hexdigest()
        print(os.path.relpath(path, root), oct(st.st_mode), st.st_size, digest)
' "$1"
}

# bounded runs "$4..." in the directory $1 with stdin from /dev/null,
# stdout to $2 and stderr to $3, and gives its exit code. A run that takes
# more than 60 seconds is stopped and gives 124.
bounded() {
	python3 -I -c '
import subprocess, sys
cwd, out, err = sys.argv[1:4]
with open(out, "wb") as o, open(err, "wb") as e:
    try:
        code = subprocess.run(sys.argv[4:], cwd=cwd, stdin=subprocess.DEVNULL,
                              stdout=o, stderr=e, timeout=60).returncode
    except subprocess.TimeoutExpired:
        e.write(b"timed out after 60 seconds\n")
        code = 124
sys.exit(code)
' "$@"
}

# run_one runs the binary $1 with the arguments "$4..." in a new copy of the
# template directory $2. $3 is the name of the binary in the result files.
# The variable case_env holds the environment of the case, for example
# AGEDEBUG=plugin.
run_one() {
	local bin=$1 template=$2 name=$3 rc=0
	shift 3
	rm -rf run
	cp -R "$template" run
	# A refusal case compares the files after the run with the files
	# before the run.
	if [ "$refusal" = 1 ]; then
		snapshot run >"$name.before"
	fi
	# The word split of case_env is intended: one variable for each word.
	# shellcheck disable=SC2086
	bounded run "$name.out" "$name.err" env -u AGEDEBUG PATH="$child_path" $case_env "$bin" "$@" || rc=$?
	printf '%s\n' "$rc" >"$name.code"
	snapshot run >"$name.files"
}

# redact prints the first 2000 bytes of the file $1, with each identity
# line in any case replaced by <identity line>. A Go text can quote the
# string that it refuses.
redact() {
	head -c 2000 "$1" | sed -E 's/[Aa][Gg][Ee]-([Pp][Ll][Uu][Gg][Ii][Nn]-[A-Za-z0-9]+-|[Ss][Ee][Cc][Rr][Ee][Tt]-[Kk][Ee][Yy]-)[A-Za-z0-9-]*/<identity line>/g'
}

# check_refusal checks a refusal of the key $1, after compare: exit code 1
# or 2 in each binary, and no file change in the run directory. $2 is the
# list of the results that differ. If it names files, the Go run can change
# files.
check_refusal() {
	local key=$1 got=$2 name
	for name in rust go; do
		[ "$(cat "$name.code")" != 0 ] || fail "$key: exit code 0 ($name), not a refusal"
		case $name,$got in
		go,*files*) continue ;;
		esac
		cmp -s "$name.before" "$name.files" || fail "$key: the refusal of the $name binary changed a file"
	done
}

refusal=0
cases=0
differences=0
exit_keys=

# compare runs the case of the key $1 with the template $2 and the
# arguments "$3...", with each binary, and compares the results with the
# table row of the key.
compare() {
	local key=$1 template=$2 got result code
	shift 2
	case $key in
	hybrid/* | mixed/*) refusal=1 ;;
	*) refusal=0 ;;
	esac
	grep -q -x -F "$key" seen.txt && fail "$key: two cases have this key"
	printf '%s\n' "$key" >>seen.txt
	run_one "$rust" "$template" rust "$@"
	run_one "$go_bin" "$template" go "$@"
	# The results in alphabetic order, as accepted prints them.
	got=
	for result in exit files stderr stdout; do
		case $result in
		exit) code=code ;;
		*) code=${result/stdout/out} code=${code/stderr/err} ;;
		esac
		cmp -s "rust.$code" "go.$code" || got="${got:+$got,}$result"
	done
	cases=$((cases + 1))
	if ! "$gate" check accepted.txt "$key" "$got" "$(cat rust.code)" "$(cat go.code)"; then
		printf '%s: rust exit %s, go exit %s\n' "$key" "$(cat rust.code)" "$(cat go.code)" >&2
		printf -- '--- rust stderr\n' >&2
		redact rust.err >&2
		printf -- '--- go stderr\n' >&2
		redact go.err >&2
		fail "$key: the case does not agree with known-differences.md"
	fi
	[ "$refusal" = 0 ] || check_refusal "$key" "$got"
	if [ -n "$got" ]; then
		differences=$((differences + 1))
		case ",$got," in
		*,exit,*) exit_keys="$exit_keys $key" ;;
		esac
		printf '%s: exit %s (rust) %s (go), accepted difference: %s\n' "$key" "$(cat rust.code)" "$(cat go.code)" "$got"
	else
		printf '%s: exit %s, the same results\n' "$key" "$(cat rust.code)"
	fi
}

# 1. The template of the command lines: an X25519 identity and its bundle,
# a v1 set and a v2 set of them, the Go-written hybrid bundle of
# fixtures/v2-hybrid, and the Go-written set of fixtures/v2-plugin-and-native
# with its paper identity. Each identity line of a fixture is assembled at
# run time.
identity_prefix="AGE-SECRET-KEY-$((1))"

# assemble writes the identity line of the bech32 data file $1 to $2 with
# mode 0600. xtrace is off for the write, so a run with bash -x does not
# print the line.
assemble() {
	local trace=0
	case $- in
	*x*)
		trace=1
		set +x
		;;
	esac
	printf '%s%s\n' "$identity_prefix" "$(cat "$1")" >"$2"
	chmod 600 "$2"
	[ "$trace" = 0 ] || set -x
}
start=$SECONDS
mkdir cli
"$rust" keygen -out cli/x.txt </dev/null || fail "rust keygen failed"
"$go_bin" keygen -out cli/other.txt </dev/null || fail "go keygen failed"
x_rec=$("$rust" recipient -identity cli/x.txt </dev/null) || fail "rust recipient failed"
other_rec=$("$go_bin" recipient -identity cli/other.txt </dev/null) || fail "go recipient failed"
"$rust" bind -identity cli/x.txt -recipient "$x_rec" -out cli/bundle.txt </dev/null || fail "rust bind failed"
head -c 3000 /dev/urandom >cli/payload.bin
"$rust" split -identity cli/x.txt -in cli/payload.bin -out cli/v1 </dev/null >/dev/null 2>&1 ||
	fail "rust v1 split failed"
"$rust" split -identity cli/bundle.txt -in cli/payload.bin -out cli/v2 </dev/null >/dev/null 2>&1 ||
	fail "rust v2 split failed"
cp "$repo/fixtures/v2-hybrid/pq.identity.txt" cli/
cp "$repo/fixtures/v2-hybrid/bundle.txt" cli/pq-bundle.txt
pq_rec=$(cat "$repo/fixtures/v2-hybrid/pq.recipient.txt")
mkdir cli/plugin
cp "$repo"/fixtures/v2-plugin-and-native/shard-* "$repo/fixtures/v2-plugin-and-native/manifest.age" \
	"$repo/fixtures/v2-plugin-and-native/bundle.txt" cli/plugin/
assemble "$repo/fixtures/v2-plugin-and-native/paper.identity.bech32data" cli/plugin/paper.txt
chmod 600 cli/pq.identity.txt cli/pq-bundle.txt
mkdir cli/empty

# 2. The command lines. The key names the group of the case:
#   cli/        a usage error or a refusal of a command
#   help/       a help page
#   version/    the -version lines
#   completion/ the completion command and the hidden flag of the Go scripts
#   hybrid/     a refusal of a hybrid key or of a mixed recipient set
#   mixed/      a v1 set and a v2 set in one run
#   plugin/     a bundle of the fake plugin envfixture, with no plugin on PATH
#   env/        a run with AGEDEBUG=plugin
case_env=
compare cli/no-arguments cli
compare cli/unknown-command cli bogus
compare cli/unknown-flag cli -bogus
compare cli/keygen-no-out cli keygen
compare cli/keygen-out-no-value cli keygen -out
compare cli/keygen-out-exists cli keygen -out x.txt
compare cli/keygen-out-no-directory cli keygen -out nodir/id.txt
compare cli/keygen-bad-flag cli keygen -out new.txt -bogus
compare cli/split-no-flags cli split
compare cli/split-k-zero cli split -identity x.txt -in payload.bin -out o -k 0
compare cli/split-n-equals-k cli split -identity x.txt -in payload.bin -out o -k 3 -n 3
compare cli/split-n-257 cli split -identity x.txt -in payload.bin -out o -k 3 -n 257
compare cli/split-k-word cli split -identity x.txt -in payload.bin -out o -k three
compare cli/split-k-negative cli split -identity x.txt -in payload.bin -out o -k -1
compare cli/split-in-missing cli split -identity x.txt -in absent.bin -out o
compare cli/split-out-not-empty cli split -identity x.txt -in payload.bin -out v1
compare cli/split-identity-missing cli split -identity absent.txt -in payload.bin -out o
compare cli/split-recipient-bad cli split -identity bundle.txt -recipient bogus -in payload.bin -out o
compare cli/split-recipient-no-bundle cli split -identity x.txt -recipient "$x_rec" -in payload.bin -out o
compare cli/restore-no-flags cli restore
compare cli/restore-in-missing cli restore -identity x.txt -in absent -out out.bin
compare cli/restore-in-empty cli restore -identity x.txt -in empty -out out.bin
compare cli/restore-in-file cli restore -identity x.txt -in payload.bin -out out.bin
compare cli/restore-identity-missing cli restore -identity absent.txt -in v1 -out out.bin
compare cli/restore-wrong-identity cli restore -identity other.txt -in v1 -out out.bin
compare cli/restore-out-directory cli restore -identity x.txt -in v1 -out empty
compare cli/verify-no-flags cli verify
compare cli/verify-in-missing cli verify -identity x.txt -in absent
compare cli/verify-wrong-identity cli verify -identity other.txt -in v2
compare cli/verify-bad-flag cli verify -identity x.txt -in v1 -out out.bin
compare cli/recipient-no-flags cli recipient
compare cli/recipient-identity-missing cli recipient -identity absent.txt
compare cli/recipient-identity-directory cli recipient -identity v1
compare cli/bind-no-flags cli bind
compare cli/bind-no-recipient cli bind -identity x.txt -out b.txt
compare cli/bind-recipient-bad cli bind -identity x.txt -recipient bogus -out b.txt
compare cli/bind-out-exists cli bind -identity x.txt -recipient "$x_rec" -out bundle.txt
compare cli/bind-two-modes cli bind -identity x.txt -out b.txt -bundle bundle.txt -add-recipient "$other_rec"
compare cli/bind-bundle-missing cli bind -bundle absent.txt -add-recipient "$other_rec"
compare cli/bind-add-recipient-bad cli bind -bundle bundle.txt -add-recipient bogus
compare cli/bind-add-recipient-identity-file cli bind -bundle x.txt -add-recipient "$other_rec"
compare cli/bind-replace-identity-missing cli bind -bundle bundle.txt -replace-identity absent.txt

compare help/root-flag cli -h
compare help/root-command cli help
compare help/unknown-topic cli help bogus
for command in keygen bind split restore verify recipient completion help; do
	compare "help/$command" cli help "$command"
	compare "help/$command-flag" cli "$command" -h
done

compare version/flag cli -version
compare version/extra-argument cli -version extra

compare completion/no-shell cli completion
compare completion/two-shells cli completion bash zsh
for shell in bash zsh fish; do
	compare "completion/$shell" cli completion "$shell"
done
compare completion/pwsh cli completion pwsh
compare completion/hidden-flag-root cli --generate-shell-completion
compare completion/hidden-flag-keygen cli keygen -out id.txt --generate-shell-completion

compare hybrid/add-x25519-recipient cli bind -bundle pq-bundle.txt -add-recipient "$x_rec"
compare hybrid/recipient-bare-identity cli recipient -identity pq.identity.txt
compare hybrid/bind-malformed-recipient cli bind -identity x.txt -recipient age1pq1kvzza2 -out never.txt
compare hybrid/bind-mixed-malformed cli bind -identity x.txt -recipient "$x_rec" -recipient age1pq1kvzza2 -out never.txt
compare hybrid/bind-mixed cli bind -identity x.txt -recipient "$x_rec" -recipient "$pq_rec" -out never.txt
compare hybrid/split-mixed cli split -identity pq-bundle.txt -recipient "$x_rec" -recipient "$pq_rec" -in payload.bin -out mixed
compare hybrid/split-malformed-recipient cli split -identity x.txt -recipient age1pq1kvzza2 -in payload.bin -out mixed
compare hybrid/restore-bare-identity cli restore -identity pq.identity.txt -in v2 -out out.bin

compare mixed/v1-and-v2 cli restore -identity x.txt -identity bundle.txt -in v1 -in v2 -out mixed.bin
compare mixed/v1-and-v2-verify cli verify -identity x.txt -identity bundle.txt -in v1 -in v2

compare plugin/recipient cli recipient -identity plugin/bundle.txt
compare plugin/restore cli restore -identity plugin/bundle.txt -in plugin -out out.bin
compare plugin/verify cli verify -identity plugin/bundle.txt -in plugin
compare plugin/restore-with-paper cli restore -identity plugin/bundle.txt -identity plugin/paper.txt -in plugin -out out.bin
compare plugin/verify-with-paper cli verify -identity plugin/bundle.txt -identity plugin/paper.txt -in plugin
compare plugin/split cli split -identity plugin/bundle.txt -in payload.bin -out o
compare plugin/split-native-recipient cli split -identity plugin/bundle.txt -recipient "$x_rec" -in payload.bin -out o
compare plugin/add-recipient cli bind -bundle plugin/bundle.txt -add-recipient "$x_rec"

case_env=AGEDEBUG=plugin
compare env/agedebug-version cli -version
compare env/agedebug-keygen cli keygen
compare env/agedebug-restore cli restore -identity x.txt -in v1 -out out.bin
compare env/agedebug-recipient cli recipient -identity x.txt
case_env=
cli_cases=$cases
cli_seconds=$((SECONDS - start))

# 3. Each case of fixtures/malformed, in a copy of its directory: the
# recorded restore command line, the same line as verify with no -out, and
# recipient of the identity file of the line.
start=$SECONDS
malformed=0
for case_dir in "$repo"/fixtures/malformed/*/; do
	name=$(basename "$case_dir")
	template=malformed-$name
	mkdir "$template"
	for file in "$case_dir"*; do
		case $(basename "$file") in
		README.md | args | exit-code | stderr | identity.bech32data) ;;
		*) cp "$file" "$template/" ;;
		esac
	done
	if [ -f "$case_dir/identity.bech32data" ]; then
		assemble "$case_dir/identity.bech32data" "$template/identity.txt"
	fi
	args=()
	while IFS= read -r line; do
		args+=("$line")
	done <"$case_dir/args"
	[ "${args[0]}" = restore ] && [ "${args[1]}" = -identity ] || fail "$name: the args are not a restore line"
	[ "${args[5]}" = -out ] && [ "${#args[@]}" = 7 ] || fail "$name: the args do not end with -out"
	compare "malformed/$name/restore" "$template" "${args[@]}"
	compare "malformed/$name/verify" "$template" verify "${args[@]:1:4}"
	compare "malformed/$name/recipient" "$template" recipient -identity "${args[2]}"
	malformed=$((malformed + 1))
	rm -rf "$template"
done
[ "$malformed" = 29 ] || fail "fixtures/malformed has $malformed cases, not 29"
malformed_seconds=$((SECONDS - start))

# 4. Each row of the table must be a key of a case, so the table holds no
# old row.
stale=$(cut -d ' ' -f 1 accepted.txt | grep -v -x -F -f seen.txt || true)
[ -z "$stale" ] || fail "known-differences.md accepts a key that the stage does not run: $stale"

printf 'differential: %s cases of command lines in %s s, %s cases of %s fixtures of fixtures/malformed in %s s\n' \
	"$cli_cases" "$cli_seconds" $((cases - cli_cases)) "$malformed" "$malformed_seconds"
printf 'differential: %s cases, %s accepted differences, exit code differences only in:%s\n' \
	"$cases" "$differences" "${exit_keys:- none}"
printf 'interop: differential stage passed\n'
