# Step 5 of the stage plugin of scripts/interop.sh: the plugin path across
# both binaries. scripts/interop-plugin.sh sources this file in its private
# work directory, after step 4, with $rust_envelope (the Rust binary),
# $go_bin, $plugins (the directory of the Rust fake), $go_plugins (the
# directory of the Go fake), payload.bin and fail defined.
#
# The steps run one time with the Go fake and one time with the Rust fake,
# each in its own directory. The bundles hold one stub of age-plugin-envtest
# in the mode PIN and no native identity line. Thus each unwrap of the pin,
# of the manifest and of the payload goes through the fake, and the fake
# asks for its PIN on the terminal.
#   1. The Go binary binds a bundle to the plugin recipient and to a new
#      X25519 recipient, and splits a file with it at (3, 5). The Rust
#      binary restores and verifies the set.
#   2. The Rust binary binds and splits, and the Go binary restores and
#      verifies.
#   3. The Rust binary adds a recipient to the Go bundle with
#      -add-recipient. The updated bundle records the old recipients in
#      the same order and the new recipient last. The Go binary restores
#      the set of step 1 with the updated bundle, one time with the paper
#      identity and one time through the fake. The new recipient opens a
#      new split.
#   4. Step 3 with the two binaries in the other order, on the Rust bundle.
#   5. A negative control: each binary refuses a set with a stub that the
#      fake does not accept, with exit code 1 and no output file.
# Each restore and each verify starts the fake three times: the manifest,
# the pin and the payload. A split and an -add-recipient start it one time
# for the pin. The protocol log of the fake gives each count, and the
# terminal shows one PIN prompt for each start. The restored file is the
# payload, and the stderr of each restore is the same text in each binary.
#
# A run that needs the terminal runs on a new pseudo-terminal (pty) of the
# python3 helper on_terminal. The helper types the PIN of the fake, a test
# value, after the prompt and after echo is off. It fails if the PIN is in
# the stdout, the stderr or the terminal text of the run. The script prints
# recipients, counts and error texts, never an identity line or the PIN.

# The plugin recipient (mode OK) and the stubs (mode PIN and mode
# IncorrectIdentity) of the fake age-plugin-envtest.
cross_recipient=age1envtest1qyx5xun9
cross_stub=AGE-PLUGIN-ENVTEST-1QSEFN7PY
cross_wrong_stub=AGE-PLUGIN-ENVTEST-1QGJUL222

python_bin=$(command -v python3) || fail "the stage plugin needs python3"

# The helper of on_terminal. Arguments: the prefix of the result files, the
# program and its arguments. It runs the program in a new session with the
# slave end of a new pty as its controlling terminal, stdin from /dev/null,
# stdout in <prefix>.out and stderr in <prefix>.err. At each PIN prompt, it
# waits until echo is off and types the PIN and Enter. It writes the
# terminal text to <prefix>.tty and the number of prompts to
# <prefix>.prompts. The exit code is the exit code of the program, 124
# after 120 seconds, and 125 if the PIN is in an output.
tty_helper='
import fcntl, os, select, subprocess, sys, termios, time

prefix, program, args = sys.argv[1], sys.argv[2], sys.argv[3:]
prompt = b"enter PIN"
pin = b"424242"
deadline = time.monotonic() + 120
master, slave = os.openpty()
os.set_blocking(master, False)

def take_terminal():
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

def echo_on():
    return bool(termios.tcgetattr(slave)[3] & termios.ECHO)

shown = bytearray()

def pump():
    while True:
        try:
            chunk = os.read(master, 4096)
        except BlockingIOError:
            return
        except OSError:
            return
        if not chunk:
            return
        shown.extend(chunk)

with open(os.devnull, "rb") as null, open(prefix + ".out", "wb") as out, \
        open(prefix + ".err", "wb") as err:
    child = subprocess.Popen([program] + args, stdin=null, stdout=out,
                             stderr=err, preexec_fn=take_terminal)
answered = 0
code = None
while code is None:
    pump()
    if shown.count(prompt) > answered and not echo_on():
        os.write(master, pin + b"\n")
        answered += 1
        continue
    code = child.poll()
    if code is None and time.monotonic() > deadline:
        child.kill()
        child.wait()
        sys.stderr.write("interop: no exit of %s after 120 seconds\n" % program)
        sys.exit(124)
    select.select([master], [], [], 0.01)
pump()
with open(prefix + ".tty", "wb") as tty:
    tty.write(shown)
with open(prefix + ".prompts", "w") as count:
    count.write("%d\n" % shown.count(prompt))
for suffix in (".out", ".err", ".tty"):
    with open(prefix + suffix, "rb") as text:
        if pin in text.read():
            sys.stderr.write("interop: the PIN is in %s%s\n" % (prefix, suffix))
            sys.exit(125)
sys.exit(code if code >= 0 else 128 - code)
'

# cross_env runs the arguments with the plugin directory $cross_dir as the
# full PATH, no AGEDEBUG and the protocol log of the fake.
cross_env() {
	env -u AGEDEBUG PATH="$cross_dir" ENVELOPE_FAKEPLUGIN_PROTOCOL="$cross_log" "$@"
}

# plain runs a program with stdin from /dev/null and no terminal. The tag
# $1 names the result files <tag>.out and <tag>.err.
plain() {
	local tag=$1
	shift
	cross_env "$@" </dev/null >"$tag.out" 2>"$tag.err"
}

# on_terminal runs a program on a new pty with the helper. The tag $1 names
# the result files. It returns the exit code of the helper.
on_terminal() {
	local tag=$1
	shift
	cross_env "$python_bin" -I -c "$tty_helper" "$tag" "$@" </dev/null
}

# count prints the number of lines of the protocol log that are $1.
count() {
	grep -c -x -e "$1" "$cross_log" || true
}

# expect_starts checks the protocol log against the starts of the fake for
# the run $1: $2 identity-v1 starts and $3 recipient-v1 starts, and no other
# line. It also checks that the terminal of the run showed $2 PIN prompts,
# if the run had a terminal. Then it empties the log.
expect_starts() {
	local tag=$1 unwraps=$2 wraps=$3 got_unwraps got_wraps total
	got_unwraps=$(count 'identity-v1 add-identity')
	got_wraps=$(count 'recipient-v1 add-recipient')
	total=$(wc -l <"$cross_log" | tr -d ' ')
	[ "$got_unwraps" -eq "$unwraps" ] ||
		fail "$cross_fake fake, $tag: $got_unwraps identity-v1 starts, want $unwraps"
	[ "$got_wraps" -eq "$wraps" ] ||
		fail "$cross_fake fake, $tag: $got_wraps recipient-v1 starts, want $wraps"
	[ "$total" -eq $((unwraps + wraps)) ] ||
		fail "$cross_fake fake, $tag: the protocol log has $total lines, want $((unwraps + wraps))"
	if [ -f "$tag.prompts" ]; then
		[ "$(cat "$tag.prompts")" -eq "$unwraps" ] ||
			fail "$cross_fake fake, $tag: $(cat "$tag.prompts") PIN prompts, want $unwraps"
	fi
	: >"$cross_log"
}

# run_failed stops the stage for the run of the tag $1 with the exit code
# $2. $3 is an optional text after the exit code. After the exit code 124
# (no exit before the deadline) or 125 (the PIN is in an output) of the
# helper, the stderr of the run can hold the PIN. Then the message gives
# only the tag and the exit code. Each other message also gives the stderr.
run_failed() {
	local tag=$1 rc=$2 want=${3:-}
	case $rc in
	124 | 125) fail "$cross_fake fake, $tag: exit $rc$want" ;;
	esac
	fail "$cross_fake fake, $tag: exit $rc$want: $(cat "$tag.err" 2>/dev/null)"
}

# run_ok runs the tag $1 with the runner $2 (plain or on_terminal) and the
# program and arguments after them. A failure stops the stage with
# run_failed.
run_ok() {
	local tag=$1 runner=$2 rc=0
	shift 2
	"$runner" "$tag" "$@" || rc=$?
	[ "$rc" -eq 0 ] || run_failed "$tag" "$rc"
}

# restored checks the restore of the tag $1 to the file $2: the file is the
# payload, and stderr is the plugin path, the budget line and the result.
restored() {
	local tag=$1 file=$2
	cmp -s payload.bin "$file" || fail "$cross_fake fake, $tag: $file is not the payload"
	printf 'using %s\nthis run needs 3 plugin interactions, each of which may prompt\nrestored %s bytes to %s\n' \
		"$cross_dir/age-plugin-envtest" "$(wc -c <payload.bin | tr -d ' ')" "$file" >"$tag.want"
	cmp -s "$tag.want" "$tag.err" || fail "$cross_fake fake, $tag: the stderr is not the budget and the result: $(cat "$tag.err")"
}

# healthy checks that the verify of the tag $1 reports a healthy set.
healthy() {
	grep -qx 'result: healthy' "$1.out" ||
		fail "$cross_fake fake, $1: the set is not healthy: $(cat "$1.out" "$1.err")"
}

# key_id prints the mac-key-id line of the bundle $1, or nothing.
key_id() {
	grep '^# envelope-mac-key-id: ' "$1" || true
}

# bind_and_split binds the bundle <name>-bundle.txt with the binary $2 and
# splits payload.bin with it into <name>-shards. $1 is the name.
bind_and_split() {
	local name=$1 binary=$2 paper
	run_ok "$name-keygen" plain "$binary" keygen -out "$name-paper.txt"
	paper=$(cross_env "$binary" recipient -identity "$name-paper.txt" </dev/null) ||
		fail "$cross_fake fake: $name recipient failed"
	run_ok "$name-bind" plain "$binary" bind -identity stub.txt \
		-recipient "$cross_recipient" -recipient "$paper" -out "$name-bundle.txt"
	expect_starts "$name-bind" 0 1
	run_ok "$name-split" on_terminal "$binary" split -identity "$name-bundle.txt" \
		-in payload.bin -out "$name-shards" -k 3 -n 5
	expect_starts "$name-split" 1 2
	for file in "$name-shards/manifest.age" "$name-shards/shard-00"; do
		head -c 200 "$file" | grep -aqx -e '-> envtest' || fail "no envtest stanza in $file"
	done
}

# read_set restores and verifies the set <name>-shards with the binary $2
# and the bundle <name>-bundle.txt. $3 names the reader in the tags.
read_set() {
	local name=$1 binary=$2 reader=$3
	run_ok "$reader-restore-$name" on_terminal "$binary" restore -identity "$name-bundle.txt" \
		-in "$name-shards" -out "$reader-restored-$name.bin"
	expect_starts "$reader-restore-$name" 3 0
	restored "$reader-restore-$name" "$reader-restored-$name.bin"
	run_ok "$reader-verify-$name" on_terminal "$binary" verify -identity "$name-bundle.txt" \
		-in "$name-shards"
	expect_starts "$reader-verify-$name" 3 0
	healthy "$reader-verify-$name"
}

# add_recipient runs -add-recipient of the binary $2 on a copy of the
# bundle <name>-bundle.txt, made by the other binary $3. $1 is the name and
# $4 names the binary of $2 in the tags.
#   - The copy keeps its mac-key-id. The other binary lists the recipients
#     of the copy: the recipients of the bundle in the same order, then the
#     new recipient.
#   - The other binary restores the set <name>-shards with the copy and the
#     paper identity <name>-paper.txt, with no terminal. Thus the paper
#     recipient of the copy opens the pin that $2 wrapped again, and no
#     plugin starts.
#   - The other binary restores the set <name>-shards with the copy, so
#     the fake opens the pin that $2 wrapped again.
#   - The other binary puts the new identity into a second copy with
#     -replace-identity. With the second copy, it splits and restores a new
#     set with no plugin unwrap: the new recipient opens the pin of $2.
add_recipient() {
	local name=$1 binary=$2 other=$3 who=$4 extra tag id
	tag=$who-add-$name
	run_ok "$tag-keygen" plain "$binary" keygen -out "$tag-extra.txt"
	extra=$(cross_env "$binary" recipient -identity "$tag-extra.txt" </dev/null) ||
		fail "$cross_fake fake: $who recipient failed"
	cross_env "$other" recipient -identity "$name-bundle.txt" </dev/null >"$tag.recipients-before" ||
		fail "$cross_fake fake, $tag: recipient of $name-bundle.txt failed"
	[ "$(wc -l <"$tag.recipients-before" | tr -d ' ')" -eq 2 ] ||
		fail "$cross_fake fake, $tag: $name-bundle.txt does not record two recipients"
	cp "$name-bundle.txt" "$tag-bundle.txt"
	run_ok "$tag" on_terminal "$binary" bind -bundle "$tag-bundle.txt" -add-recipient "$extra"
	expect_starts "$tag" 1 1
	[ ! -s "$tag.out" ] && [ ! -s "$tag.err" ] ||
		fail "$cross_fake fake, $tag: bind -add-recipient printed: $(cat "$tag.err")"
	id=$(key_id "$name-bundle.txt")
	[ -n "$id" ] || fail "$cross_fake fake, $tag: no mac-key-id line in $name-bundle.txt"
	[ "$(key_id "$tag-bundle.txt")" = "$id" ] ||
		fail "$cross_fake fake, $tag: the mac-key-id changed"
	cross_env "$other" recipient -identity "$tag-bundle.txt" </dev/null >"$tag.recipients" ||
		fail "$cross_fake fake, $tag: recipient of the updated bundle failed"
	{
		cat "$tag.recipients-before"
		printf '%s\n' "$extra"
	} >"$tag.recipients-want"
	cmp -s "$tag.recipients-want" "$tag.recipients" ||
		fail "$cross_fake fake, $tag: the updated bundle records $(tr '\n' ' ' <"$tag.recipients"), want $(tr '\n' ' ' <"$tag.recipients-want")"

	run_ok "$tag-paper-restore" plain "$other" restore -identity "$tag-bundle.txt" \
		-identity "$name-paper.txt" -in "$name-shards" -out "$tag-paper-restored.bin"
	expect_starts "$tag-paper-restore" 0 0
	cmp -s payload.bin "$tag-paper-restored.bin" ||
		fail "$cross_fake fake, $tag: the paper identity does not restore the set with the updated bundle"

	run_ok "$tag-restore" on_terminal "$other" restore -identity "$tag-bundle.txt" \
		-in "$name-shards" -out "$tag-restored.bin"
	expect_starts "$tag-restore" 3 0
	restored "$tag-restore" "$tag-restored.bin"

	cp "$tag-bundle.txt" "$tag-extra-bundle.txt"
	run_ok "$tag-replace" plain "$other" bind -bundle "$tag-extra-bundle.txt" \
		-replace-identity "$tag-extra.txt"
	expect_starts "$tag-replace" 0 0
	run_ok "$tag-split" plain "$other" split -identity "$tag-extra-bundle.txt" \
		-in payload.bin -out "$tag-shards" -k 3 -n 5
	expect_starts "$tag-split" 0 2
	run_ok "$tag-new-restore" plain "$other" restore -identity "$tag-extra-bundle.txt" \
		-in "$tag-shards" -out "$tag-new-restored.bin"
	expect_starts "$tag-new-restore" 0 0
	cmp -s payload.bin "$tag-new-restored.bin" ||
		fail "$cross_fake fake, $tag: the new set does not restore with the new recipient"
}

# refuses checks that the binary $2 refuses the set <name>-shards with a
# copy of its bundle that holds the stub of the mode IncorrectIdentity: the
# fake finds no stanza for it. $3 names the binary in the tags.
refuses() {
	local name=$1 binary=$2 who=$3 tag rc=0
	tag=$who-refuses-$name
	cp "$name-bundle.txt" "$tag-bundle.txt"
	run_ok "$tag-replace" plain "$binary" bind -bundle "$tag-bundle.txt" -replace-identity wrong.txt
	expect_starts "$tag-replace" 0 0
	on_terminal "$tag" "$binary" restore -identity "$tag-bundle.txt" \
		-in "$name-shards" -out "$tag.bin" || rc=$?
	[ "$rc" -eq 1 ] || run_failed "$tag" "$rc" ", want 1"
	grep -q 'incorrect identity for recipient block' "$tag.err" ||
		fail "$cross_fake fake, $tag: no diagnosis of the fake: $(cat "$tag.err")"
	[ ! -e "$tag.bin" ] && [ ! -e "$tag.bin.partial" ] ||
		fail "$cross_fake fake, $tag: the refused restore left a file"
	: >"$cross_log"
	printf 'plugin: %s fake, %s refuses a stub that the fake does not accept: %s\n' \
		"$cross_fake" "$who" "$(tail -n 1 "$tag.err")"
}

# cross runs the steps with the fake $1 (go or rust) in the directory $2.
cross() {
	cross_fake=$1
	# The binaries print the plugin path with no // in it, and $TMPDIR can
	# end with a /.
	cross_dir=$(cd "$2" && pwd)
	cross_log=$cross_dir/cross-protocol.log
	: >"$cross_log"
	mkdir -m 700 "cross-$cross_fake"
	cp payload.bin "cross-$cross_fake/payload.bin"
	cd "cross-$cross_fake"
	printf '%s\n' "$cross_stub" >stub.txt
	printf '%s\n' "$cross_wrong_stub" >wrong.txt

	bind_and_split go "$go_bin"
	read_set go "$rust_envelope" rust
	printf 'plugin: %s fake, go bind and split, rust restore and verify\n' "$cross_fake"

	bind_and_split rust "$rust_envelope"
	read_set rust "$go_bin" go
	printf 'plugin: %s fake, rust bind and split, go restore and verify\n' "$cross_fake"

	add_recipient go "$rust_envelope" "$go_bin" rust
	printf 'plugin: %s fake, rust bind -add-recipient on a go bundle, go restore\n' "$cross_fake"
	add_recipient rust "$go_bin" "$rust_envelope" go
	printf 'plugin: %s fake, go bind -add-recipient on a rust bundle, rust restore\n' "$cross_fake"

	refuses go "$rust_envelope" rust
	refuses rust "$go_bin" go
	cd ..
}

cross go "$go_plugins"
cross rust "$plugins"
printf 'plugin: the plugin path across both binaries passed with each fake\n'
