# The stage restore of scripts/interop.sh. interop.sh sources this file in
# its private work directory, with $rust, $go_bin, fail and mode defined.
# Each binary runs with stdin from /dev/null, so no run waits for input.

# The input of the demo and of the memory test: 36 MiB, the size of the Go
# memory test. (3, 5) is the default geometry.
input_bytes=$((36 << 20))
k=3
n=5
overhead=$((16 << 20))

command -v python3 >/dev/null || fail "the memory test needs python3"

"$go_bin" keygen -out id.txt </dev/null || fail "go keygen failed"
"$go_bin" keygen -out other.txt </dev/null || fail "go keygen failed"
head -c "$input_bytes" /dev/urandom >secret.bin
"$go_bin" split -identity id.txt -in secret.bin -out shards -k "$k" -n "$n" \
	</dev/null >split.out 2>split.err || fail "go split failed"
ciphertext=$(sed -n 's/^encrypted \([0-9][0-9]*\) bytes$/\1/p' split.err)
[ -n "$ciphertext" ] || fail "no ciphertext length in the split status"

# 1. The demo of the phase.
cp -R shards demo
rm demo/shard-00 demo/shard-01
"$rust" restore -identity id.txt -in demo/ -out restored.bin </dev/null \
	>demo.out 2>demo.err || fail "rust restore failed: $(cat demo.err)"
cmp secret.bin restored.bin || fail "the restored file differs"
[ ! -s demo.out ] || fail "rust restore printed on stdout"
printf 'demo: go split -k %s -n %s, rm shard-00 shard-01, rust restore, cmp: equal\n' "$k" "$n"
printf 'demo stderr: %s\n' "$(cat demo.err)"

# 2. Both binaries on the same shard sets. The small set keeps the runs
# fast. same_restore runs each binary in a fresh copy of the case directory
# and compares the exit codes, the stderr bytes and the output files.
head -c 5000 /dev/urandom >small.bin
"$go_bin" split -identity id.txt -in small.bin -out small -k "$k" -n "$n" \
	</dev/null >/dev/null 2>&1 || fail "go split failed"

# make_case makes the case directory $1 from the small set. The rest of the
# arguments is a shell function that changes the copy.
make_case() {
	rm -rf "$1"
	mkdir "$1"
	cp -R small "$1/shards"
	cp id.txt other.txt "$1/"
	(cd "$1" && "${@:2}")
}

# same_restore runs "<binary> restore $3..." in a copy of case $1, made by
# the function $2, for each binary.
same_restore() {
	local name=$1 prepare=$2 rc_rust=0 rc_go=0
	shift 2
	make_case "rust-$name" "$prepare"
	make_case "go-$name" "$prepare"
	(cd "rust-$name" && "$rust" restore "$@" </dev/null >../rust.out 2>../rust.err) || rc_rust=$?
	(cd "go-$name" && "$go_bin" restore "$@" </dev/null >../go.out 2>../go.err) || rc_go=$?
	[ "$rc_rust" = "$rc_go" ] || fail "$name: exit $rc_rust (rust) and $rc_go (go)"
	cmp -s rust.err go.err || fail "$name: the stderr differs: $(cat rust.err) | $(cat go.err)"
	[ ! -s rust.out ] && [ ! -s go.out ] || fail "$name: stdout is not empty"
	if [ -f "go-$name/out.bin" ]; then
		cmp -s "rust-$name/out.bin" "go-$name/out.bin" || fail "$name: the files differ"
		[ "$(mode "rust-$name/out.bin")" = 600 ] || fail "$name: the mode is not 600"
	fi
	[ -e "go-$name/out.bin.partial" ] || [ ! -e "rust-$name/out.bin.partial" ] ||
		fail "$name: rust left a .partial"
	printf 'restore %s: exit %s, %s\n' "$name" "$rc_rust" "$(tr '\n' '|' <rust.err)"
}

keep() { :; }
lose_data() { rm shards/shard-00 shards/shard-01; }
lose_three() { rm shards/shard-00 shards/shard-01 shards/shard-02; }
# flip writes 8 bytes into shard $1. The chance that the 8 bytes are already
# there is 2^-64.
flip() { printf 'corrupt!' | dd of="shards/shard-0$1" bs=1 seek=7 conv=notrunc 2>/dev/null; }
corrupt_one() { flip 1; }
two_phase() {
	flip 0
	head -c 10 shards/shard-01 >short && mv short shards/shard-01
}
corrupt_and_lose() {
	lose_data
	flip 3
}
corrupt_all() { for i in 0 1 2 3 4; do flip "$i"; done; }
no_manifest() { rm shards/manifest.age; }
leftover() { printf 'leftover' >out.bin.partial; }
out_dir() { mkdir out.bin && printf 'keep\n' >out.bin/keep; }
old_out() { printf 'older' >out.bin && chmod 644 out.bin; }

same_restore no-loss keep -identity id.txt -in shards -out out.bin
same_restore lost-data lose_data -identity id.txt -in shards -out out.bin
same_restore corrupt corrupt_one -identity id.txt -in shards -out out.bin
same_restore two-phase two_phase -identity id.txt -in shards -out out.bin
same_restore too-few lose_three -identity id.txt -in shards -out out.bin
same_restore corrupt-too-few corrupt_and_lose -identity id.txt -in shards -out out.bin
same_restore stale corrupt_all -identity id.txt -in shards -out out.bin
same_restore wrong-identity keep -identity other.txt -in shards -out out.bin
same_restore two-identities keep -identity other.txt -identity id.txt -in shards -out out.bin
same_restore no-manifest no_manifest -identity id.txt -in shards -out out.bin
same_restore no-directory keep -identity id.txt -in absent -out out.bin
same_restore leftover-partial leftover -identity id.txt -in shards -out out.bin
same_restore out-is-a-directory out_dir -identity id.txt -in shards -out out.bin
same_restore old-out old_out -identity id.txt -in shards -out out.bin
same_restore dot-slash keep -identity ./id.txt -in ./shards/ -out ./out.bin
same_restore absent-identity keep -identity absent.txt -in shards -out out.bin

# A file size limit of one block: the write of the .partial fails. stderr
# goes through a pipe to cat, so the limit does not cover it. The exit code
# is the exit code of the binary.
limited_restore() {
	local bin=$1 dir=$2
	(
		cd "$dir" &&
			sh -c 'ulimit -f 1 && exec "$@"' sh "$bin" restore -identity id.txt \
				-in shards -out out.bin </dev/null 2>&1 >/dev/null | cat >../limited.err
		exit "${PIPESTATUS[0]}"
	)
}
make_case rust-limited keep
make_case go-limited keep
rc_rust=0 rc_go=0
limited_restore "$rust" rust-limited || rc_rust=$?
mv limited.err rust.err
limited_restore "$go_bin" go-limited || rc_go=$?
mv limited.err go.err
[ "$rc_rust" = "$rc_go" ] || fail "file size limit: exit $rc_rust (rust) and $rc_go (go)"
cmp -s rust.err go.err || fail "file size limit: the stderr differs: $(cat rust.err) | $(cat go.err)"
[ ! -e rust-limited/out.bin.partial ] || fail "file size limit: rust left a .partial"
printf 'restore under a file size limit: exit %s, %s\n' "$rc_rust" "$(tr '\n' '|' <rust.err)"

# 3. The memory test of restore and verify (architecture section 11).
# maxrss runs the command and prints the maximum resident set of the child
# in bytes. ru_maxrss is bytes on darwin and KiB on Linux.
maxrss() {
	python3 -I -c '
import resource, subprocess, sys
run = subprocess.run(sys.argv[1:], stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
if run.returncode != 0:
    sys.exit("exit %d: %s" % (run.returncode, " ".join(sys.argv[1:])))
rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
print(rss if sys.platform == "darwin" else rss * 1024)
' "$@"
}

# The test factor of restore: 1 + min(k, n - k) / k + 0.5, as a fraction
# over 6k so that the shell computes it with integers.
lost=$((n - k < k ? n - k : k))
factor_num=$((6 * k + 6 * lost + 3 * k))
factor_den=$((6 * k))
bound=$((ciphertext * factor_num / factor_den + overhead))

# check_bound prints the measurement $2 of the case $1 and checks the
# bound.
check_bound() {
	printf 'memory %s: maxrss %s bytes, %s x c, bound %s bytes (%s x c + 16 MiB)\n' \
		"$1" "$2" "$(awk -v r="$2" -v c="$ciphertext" 'BEGIN { printf "%.3f", r / c }')" \
		"$bound" "$(awk -v a="$factor_num" -v b="$factor_den" 'BEGIN { printf "%.3f", a / b }')"
	[ "$2" -le "$bound" ] || fail "memory $1: maxrss $2 is above the bound $bound"
}

# measure restores the shard directory $2 and checks the bound. $1 is the
# name of the case.
measure() {
	local rss
	rm -f measured.bin
	rss=$(maxrss "$rust" restore -identity id.txt -in "$2" -out measured.bin) ||
		fail "memory $1: the restore failed"
	cmp -s secret.bin measured.bin || fail "memory $1: the restored file differs"
	check_bound "$1" "$rss"
}

# measure_verify verifies the shard directory $2 and checks the bound of
# restore, as the Go memory test does. $1 is the name of the case. maxrss
# fails for an exit code that is not 0, so the set is healthy or degraded.
measure_verify() {
	local rss
	rss=$(maxrss "$rust" verify -identity id.txt -in "$2") ||
		fail "memory $1: the verify failed"
	check_bound "$1" "$rss"
}

measure "no loss" shards
measure_verify "verify, no loss" shards
cp -R shards lost
for i in $(seq 0 $((n - k - 1))); do
	rm "lost/shard-0$i"
done
measure "n - k data shards lost" lost
measure_verify "verify, n - k data shards lost" lost
printf 'interop: restore stage passed\n'
