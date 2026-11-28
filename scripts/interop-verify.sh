# The stage verify of scripts/interop.sh. interop.sh sources this file in
# its private work directory, with $rust, $go_bin, $repo, $legacy, fail and
# mode defined. Each binary runs with stdin from /dev/null, so no run waits for
# input.

command -v python3 >/dev/null || fail "the verify stage needs python3"

# The one-directory v1 sets of fixtures/, each with its (k, n).
sets="v1-shardset:3:5"
for geometry in 1-2 2-3 3-5 4-5 10-14 17-20 100-101 1-256 128-256 255-256; do
	sets="$sets geometry/$geometry:${geometry%-*}:${geometry#*-}"
done

# The identity line of a fixture is assembled at run time, so no tracked
# file holds it. The work directory is private and is removed at the end.
identity_prefix="AGE-SECRET-KEY-$((1))"

# shard prints the file name of the shard of index $1.
shard() { printf 'shard-%02d' "$1"; }

# make_set makes the case directory $1 from the fixture set $2: shards/
# with manifest.age and each shard, id.txt, and other.txt, the identity of
# another set.
make_set() {
	local dir=$1 fixture=$repo/fixtures/$2 file
	rm -rf "$dir"
	mkdir -p "$dir/shards"
	for file in "$fixture"/manifest.age "$fixture"/shard-*; do
		cp "$file" "$dir/shards/"
	done
	printf '%s%s\n' "$identity_prefix" "$(cat "$fixture/identity.bech32data")" >"$dir/id.txt"
	printf '%s%s\n' "$identity_prefix" "$(cat "$repo/fixtures/geometry/2-3/identity.bech32data")" \
		>"$dir/other.txt"
	chmod 600 "$dir/id.txt" "$dir/other.txt"
}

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

keep() { :; }
# degrade removes the last shard, a parity shard. $k and $n are the
# geometry of the current set.
degrade() { rm "shards/$(shard $((n - 1)))"; }
damage() { flip "shards/$(shard 0)"; }
# lose_too_many removes n - k + 1 shards: one more than the set can lose.
lose_too_many() {
	local i
	for i in $(seq 0 $((n - k))); do
		rm "shards/$(shard "$i")"
	done
}
stale() {
	local i
	for i in $(seq 0 $((n - 1))); do
		flip "shards/$(shard "$i")"
	done
}
no_manifest() { rm shards/manifest.age; }
read_only() { chmod 444 shards/* && chmod 555 shards; }
# tamper replaces shards/ with a copy in which one byte of the first
# payload chunk is changed and the manifest is sealed again with the digest
# of the changed shard (legacy/test/tamper_test.go, build tag envelope_tamper). The
# helper writes the new directory tampered/ and never changes its source.
# The helper must report a pass, and tampered/ must exist.
tamper() {
	local case=$PWD
	(cd "$legacy" && ENVELOPE_TAMPER_IN=$case ENVELOPE_TAMPER_OUT=$case/tampered \
		go test -count=1 -tags envelope_tamper -run '^TestTamperPayload$' -v ./test \
		>"$case/tamper.log" 2>&1) || fail "the tamper helper failed: $(cat "$case/tamper.log")"
	grep -qx -- '--- PASS: TestTamperPayload .*' "$case/tamper.log" ||
		fail "the tamper helper did not run: $(cat "$case/tamper.log")"
	[ -d tampered/shards ] || fail "the tamper helper made no copy"
	rm -rf shards tamper.log
	mv tampered/shards shards
	rmdir tampered
}

# same_verify runs "<binary> verify $4..." in a copy of the set $2, made by
# the function $3, for each binary. The exit codes, the stdout bytes and the
# stderr bytes must be equal, and no entry of the Rust copy may change.
same_verify() {
	local name=$1 fixture=$2 prepare=$3 rc_rust=0 rc_go=0 before
	shift 3
	make_set "rust-case" "$fixture"
	make_set "go-case" "$fixture"
	(cd rust-case && "$prepare")
	(cd go-case && "$prepare")
	before=$(tree rust-case)
	(cd rust-case && "$rust" verify "$@" </dev/null >../rust.out 2>../rust.err) || rc_rust=$?
	(cd go-case && "$go_bin" verify "$@" </dev/null >../go.out 2>../go.err) || rc_go=$?
	[ "$(tree rust-case)" = "$before" ] || fail "$name: rust verify changed a file"
	[ "$rc_rust" = "$rc_go" ] || fail "$name: exit $rc_rust (rust) and $rc_go (go)"
	last_rc=$rc_rust
	cmp -s rust.out go.out || fail "$name: the report differs: $(tr '\n' '|' <rust.out) | $(tr '\n' '|' <go.out)"
	cmp -s rust.err go.err || fail "$name: the stderr differs: $(cat rust.err) | $(cat go.err)"
	printf 'verify %s: exit %s, %s %s, %s\n' "$name" "$rc_rust" "$(sed -n '$p' rust.out)" \
		"$(grep '^payload' rust.out || true)" "$(tr '\n' '|' <rust.err)"
	chmod -R u+w rust-case go-case
}

# 0. The tamper helper itself: it never changes its source, a failure
# leaves no copy, and the Go binary reports the payload failure of the
# copy. The test must report a pass, so a -run pattern that selects no test
# fails here.
stage_dir=$PWD
(cd "$legacy" && ENVELOPE_GO_BIN=$go_bin go test -count=1 -tags envelope_tamper \
	-run '^TestTamperPayloadWritesAFreshCopy$' -v ./test >"$stage_dir/helper.log" 2>&1) ||
	fail "the test of the tamper helper failed: $(cat helper.log)"
grep -qx -- '--- PASS: TestTamperPayloadWritesAFreshCopy .*' helper.log ||
	fail "the test of the tamper helper did not run: $(cat helper.log)"
printf 'tamper helper: TestTamperPayloadWritesAFreshCopy passed\n'

# 1. The demo of the phase, with the Rust binary.
k=3 n=5
make_set demo geometry/3-5
(cd demo && "$rust" verify -identity id.txt -in shards/ </dev/null >../demo.out 2>../demo.err) ||
	fail "rust verify of the healthy set failed: $(cat demo.err)"
[ "$(sed -n '$p' demo.out)" = "result: healthy" ] || fail "the demo set is not healthy"
rm demo/shards/shard-04
(cd demo && "$rust" verify -identity id.txt -in shards/ </dev/null >../demo.out 2>../demo.err) ||
	fail "rust verify of the degraded set failed: $(cat demo.err)"
[ "$(sed -n '$p' demo.out)" = "result: degraded" ] || fail "the demo set is not degraded"
[ ! -s demo.err ] || fail "rust verify printed on stderr: $(cat demo.err)"
printf 'demo: rust verify: healthy, exit 0; rm shard-04, rust verify: degraded, exit 0\n'

# 2. Each binary verifies each v1 set in the four states.
for entry in $sets; do
	set=${entry%%:*}
	k=${entry#*:}
	k=${k%%:*}
	n=${entry##*:}
	same_verify "$set healthy" "$set" keep -identity id.txt -in shards
	same_verify "$set degraded" "$set" degrade -identity id.txt -in shards
	same_verify "$set damaged" "$set" damage -identity id.txt -in shards
	same_verify "$set unrestorable" "$set" lose_too_many -identity id.txt -in shards
done

# 3. More cases on the (3, 5) set: a payload chunk that fails with correct
# shard digests, no matching shard, a wrong identity, two identities, no
# manifest, a read-only -in and paths with ./.
k=3 n=5
same_verify "payload tampered" geometry/3-5 tamper -identity id.txt -in shards
# The case must fail at the payload, so a helper that did not run cannot
# pass it.
[ "$last_rc" = 1 ] || fail "payload tampered: exit $last_rc, not 1"
grep -qx 'usable 5 of 5, need 3' rust.out || fail "payload tampered: a shard does not match"
grep -qx 'payload failed' rust.out || fail "payload tampered: the payload did not fail"
grep -qx 'result: unrestorable' rust.out || fail "payload tampered: the set is not unrestorable"
same_verify "stale" geometry/3-5 stale -identity id.txt -in shards
same_verify "wrong identity" geometry/3-5 keep -identity other.txt -in shards
same_verify "two identities" geometry/3-5 keep -identity other.txt -identity id.txt -in shards
same_verify "no manifest" geometry/3-5 no_manifest -identity id.txt -in shards
same_verify "no directory" geometry/3-5 keep -identity id.txt -in absent
same_verify "read-only" geometry/3-5 read_only -identity id.txt -in shards
same_verify "dot-slash" geometry/3-5 damage -identity ./id.txt -in ./shards/
printf 'interop: verify stage passed\n'
