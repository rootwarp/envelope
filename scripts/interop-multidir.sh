# The stage multidir of scripts/interop.sh. interop.sh sources this file in
# its private work directory, with $rust, $go_bin, $repo, fail and mode
# defined. Each binary runs with stdin from /dev/null, so no run waits for
# input.
#
# The set is the Go-written fixtures/v1-shardset, a (3, 5) set with a
# payload of 4096 bytes. Each case runs in its own copy for each binary, with
# relative -in paths, so each path on stderr is the path as given.

command -v python3 >/dev/null || fail "the multidir stage needs python3"

fixture=$repo/fixtures/v1-shardset
capture=$repo/fixtures/v1-multidir

# The identity line of the fixture is assembled at run time, so no tracked
# file holds it. The work directory is private and is removed at the end.
identity_prefix="AGE-SECRET-KEY-$((1))"

# shard prints the file name of the shard of index $1.
shard() { printf 'shard-%02d' "$1"; }

# tree prints the path, the mode, the size, the time of the last change and
# the SHA-256 of each entry under $1, in path order.
tree() {
	python3 -I -c '
import hashlib, os, sys
root = sys.argv[1]
for base, dirs, files in sorted(os.walk(root)):
    dirs.sort()
    for name in [""] + sorted(files):
        path = os.path.join(base, name) if name else base
        st = os.lstat(path)
        digest = ""
        if os.path.isfile(path) and os.access(path, os.R_OK):
            with open(path, "rb") as f:
                digest = hashlib.sha256(f.read()).hexdigest()
        print(os.path.relpath(path, root), oct(st.st_mode), st.st_size, st.st_mtime_ns, digest)
' "$1"
}

# sha256 prints the SHA-256 of the file $1.
sha256() {
	python3 -I -c '
import hashlib, sys
with open(sys.argv[1], "rb") as f:
    print(hashlib.sha256(f.read()).hexdigest())
' "$1"
}

# flip changes the first byte of the file $1, so its digest fails.
flip() {
	python3 -I -c '
import sys
path = sys.argv[1]
with open(path, "r+b") as f:
    first = f.read(1)
    f.seek(0)
    f.write(bytes([first[0] ^ 1]))
' "$1"
}

want_payload=$(cut -d' ' -f1 "$fixture/payload.sha256")

# bounded runs "$4..." in the directory $1 with stdin from /dev/null,
# stdout to $2 and stderr to $3, and gives its exit code. A run that takes
# more than 60 seconds is stopped and gives 124, so a read that blocks, for
# example on a FIFO, fails the stage and does not stop it.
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

# add makes the directory $1 with the shards of the indices $3... and, if
# $2 is 1, with manifest.age.
add() {
	local dir=$1 manifest=$2 i
	shift 2
	mkdir -p "$dir"
	[ "$manifest" = 1 ] && cp "$fixture/manifest.age" "$dir/"
	for i in "$@"; do
		cp "$fixture/$(shard "$i")" "$dir/"
	done
	return 0
}

# Each layout makes its directories in the current directory.
layout_demo() {
	add a 1 0
	add b 1 1
	add c 1 2 3 4
}
layout_capture() {
	add a 1 0 1 2 3 4
	add b 0 0 1 2 3 4
	mkdir b/manifest.age
	add c 1 0 1 2 3 4
}
layout_rescued() {
	add a 1 0 1 2 3 4
	add b 1 0 1 2 3 4
	flip a/shard-00
	flip b/shard-04
	printf 'short' >a/shard-03
}
layout_manifest_last() {
	add a 0 0 1 2 3 4
	add b 1
}
layout_spellings() {
	add d 1 0 1 2 3 4
	flip d/shard-02
}
layout_conflict() {
	add a 1 0 1 2 3 4
	"$go_bin" split -identity id.txt -in other.bin -out b </dev/null >/dev/null 2>&1 ||
		fail "go split of the conflict set failed"
}
layout_missing() {
	add a 1 0 1 2 3 4
}
layout_none() {
	mkdir a b
}
# A FIFO with no writer at a shard path and at the path of manifest.age.
# Each binary opens with O_NONBLOCK, so the open does not wait for a
# writer: the shard is unusable, and the manifest is not a regular file.
layout_fifo_shard() {
	add a 1 0 1 2 3 4
	add b 1 0 1 2 3 4
	rm a/shard-02
	mkfifo a/shard-02
}
layout_fifo_manifest() {
	add a 0 0 1 2 3 4
	mkfifo a/manifest.age
	add b 1
}

# make_case makes the case directory $1 for the layout $2, with id.txt.
make_case() {
	rm -rf "$1"
	mkdir "$1"
	printf '%s%s\n' "$identity_prefix" "$(cat "$fixture/identity.bech32data")" >"$1/id.txt"
	chmod 600 "$1/id.txt"
	head -c 4096 /dev/zero >"$1/other.bin"
	(cd "$1" && "$2")
}

# same runs "<binary> $3..." in a copy of the layout $2 for each binary.
# The exit codes, the stdout bytes and the stderr bytes must be equal. A
# restore must give equal files, and a verify must change no file of the
# Rust copy. The conflict layout splits a new set with the Go binary, so
# the Rust copy gets the bytes of the Go copy.
same() {
	local name=$1 layout=$2 rc_rust=0 rc_go=0 before
	shift 2
	make_case go-case "$layout"
	if [ "$layout" = layout_conflict ]; then
		rm -rf rust-case
		cp -Rp go-case rust-case
	else
		make_case rust-case "$layout"
	fi
	before=$(tree rust-case)
	bounded rust-case rust.out rust.err "$rust" "$@" || rc_rust=$?
	bounded go-case go.out go.err "$go_bin" "$@" || rc_go=$?
	[ "$rc_rust" != 124 ] || fail "$name: the rust run timed out"
	[ "$rc_go" != 124 ] || fail "$name: the go run timed out"
	[ "$rc_rust" = "$rc_go" ] || fail "$name: exit $rc_rust (rust) and $rc_go (go): $(cat rust.err)"
	cmp -s rust.out go.out || fail "$name: the stdout differs: $(tr '\n' '|' <rust.out) | $(tr '\n' '|' <go.out)"
	cmp -s rust.err go.err || fail "$name: the stderr differs: $(cat rust.err) | $(cat go.err)"
	if [ "$1" = verify ]; then
		[ "$(tree rust-case)" = "$before" ] || fail "$name: rust verify changed a file"
	elif [ -e go-case/secret.bin ] || [ -e rust-case/secret.bin ]; then
		cmp -s rust-case/secret.bin go-case/secret.bin || fail "$name: the restored files differ"
		[ "$(sha256 rust-case/secret.bin)" = "$want_payload" ] || fail "$name: the payload differs"
	fi
	printf '%s: exit %s, %s\n' "$name" "$rc_rust" "$(tr '\n' '|' <rust.err)"
}

restore_args="restore -identity id.txt"
verify_args="verify -identity id.txt"

# 1. The demo of the phase with the Rust binary: three directories with
# a copy of manifest.age in each.
make_case demo layout_demo
(cd demo && "$rust" restore -identity id.txt -in a -in b -in c -out secret.bin \
	</dev/null >../demo.out 2>../demo.err) || fail "rust restore of the demo failed: $(cat demo.err)"
[ ! -s demo.out ] || fail "rust restore printed on stdout"
[ "$(cat demo.err)" = "restored 4096 bytes to secret.bin" ] || fail "rust restore stderr: $(cat demo.err)"
[ "$(sha256 demo/secret.bin)" = "$want_payload" ] || fail "the restored demo payload differs"
(cd demo && "$rust" verify -identity id.txt -in a -in b -in c </dev/null >../demo.out 2>../demo.err) ||
	fail "rust verify of the demo failed: $(cat demo.err)"
[ "$(sed -n '$p' demo.out)" = "result: healthy" ] || fail "the demo set is not healthy"
[ ! -s demo.err ] || fail "rust verify printed on stderr: $(cat demo.err)"
printf 'demo: rust restore -in a -in b -in c: 4096 bytes; rust verify: healthy\n'

# 2. The recorded command of fixtures/v1-multidir: the stdout and the
# stderr of the Rust verify equal the capture byte for byte.
make_case capture layout_capture
(cd capture && "$rust" verify -identity id.txt -in a -in b -in c </dev/null >../cap.out 2>../cap.err) ||
	fail "rust verify of the capture layout failed: $(cat cap.err)"
cmp -s cap.out "$capture/stdout" || fail "the stdout differs from fixtures/v1-multidir"
cmp -s cap.err "$capture/stderr" || fail "the stderr differs from fixtures/v1-multidir"
printf 'capture: rust verify equals fixtures/v1-multidir\n'

# 3. Each binary runs the same cases.
# shellcheck disable=SC2086
{
	same "demo restore" layout_demo $restore_args -in a -in b -in c -out secret.bin
	same "demo verify" layout_demo $verify_args -in a -in b -in c
	same "capture restore" layout_capture $restore_args -in a -in b -in c -out secret.bin
	same "capture verify" layout_capture $verify_args -in a -in b -in c
	same "rescued restore" layout_rescued $restore_args -in a -in b -out secret.bin
	same "rescued verify" layout_rescued $verify_args -in a -in b
	same "rescued verify b first" layout_rescued $verify_args -in b -in a
	same "manifest last restore" layout_manifest_last $restore_args -in a -in b -out secret.bin
	same "manifest last verify" layout_manifest_last $verify_args -in a -in b
	same "spellings restore" layout_spellings $restore_args -in d -in ./d -in d/ -out secret.bin
	same "spellings verify" layout_spellings $verify_args -in d -in ./d
	same "conflict restore" layout_conflict $restore_args -in a -in b -out secret.bin
	same "conflict verify" layout_conflict $verify_args -in b -in a
	same "missing restore" layout_missing $restore_args -in a -in nope -out secret.bin
	same "missing verify" layout_missing $verify_args -in a -in id.txt
	same "no manifest restore" layout_none $restore_args -in a -in b -out secret.bin
	same "no manifest verify" layout_none $verify_args -in a -in b
	same "fifo shard restore" layout_fifo_shard $restore_args -in a -in b -out secret.bin
	same "fifo shard verify" layout_fifo_shard $verify_args -in a -in b
	same "fifo manifest restore" layout_fifo_manifest $restore_args -in a -in b -out secret.bin
	same "fifo manifest verify" layout_fifo_manifest $verify_args -in a -in b
}
printf 'interop: multidir stage passed\n'
