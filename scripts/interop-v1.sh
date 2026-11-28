# The stage v1 of scripts/interop.sh. interop.sh sources this file in its
# private work directory, with $rust, $go_bin, fail and mode defined. Give it
# the release binary, because the memory test measures it. Each binary runs
# with stdin from /dev/null, so no run waits for input.

command -v python3 >/dev/null || fail "the v1 stage needs python3"

# shard prints the file name of the shard of index $1.
shard() { printf 'shard-%02d' "$1"; }

# check_set checks the files and the modes of the shard set $1 of $2
# shards: mode 0700 for the directory, mode 0644 for each file, n shards
# and manifest.age, and nothing else.
check_set() {
	local dir=$1 n=$2 i want got
	[ "$(mode "$dir")" = 700 ] || fail "the mode of $dir is $(mode "$dir"), not 700"
	want=manifest.age
	for i in $(seq 0 $((n - 1))); do
		want="$want $(shard "$i")"
	done
	got=$(cd "$dir" && ls -A | sort | tr '\n' ' ')
	[ "$got" = "$(printf '%s\n' $want | sort | tr '\n' ' ')" ] || fail "the files of $dir: $got"
	for i in $want; do
		[ "$(mode "$dir/$i")" = 644 ] || fail "the mode of $dir/$i is $(mode "$dir/$i"), not 644"
	done
}

# 1. The demo of the phase: the Rust binary makes the identity and the
# set, two parity shards are removed, and each binary restores the file.
"$rust" keygen -out id.txt </dev/null || fail "rust keygen failed"
head -c 5000 /dev/urandom >secret.bin
"$rust" split -identity id.txt -in secret.bin -out shards/ -k 3 -n 5 </dev/null \
	>split.out 2>split.err || fail "rust split failed: $(cat split.err)"
[ ! -s split.out ] || fail "rust split printed on stdout"
check_set shards 5
rm shards/shard-03 shards/shard-04
"$rust" restore -identity id.txt -in shards/ -out restored.bin </dev/null >/dev/null 2>&1 ||
	fail "rust restore failed"
cmp secret.bin restored.bin || fail "the rust restore differs"
"$go_bin" restore -identity id.txt -in shards/ -out go.bin </dev/null >/dev/null 2>&1 ||
	fail "go restore failed"
cmp secret.bin go.bin || fail "the go restore differs"
printf 'demo: rust keygen, rust split -k 3 -n 5, rm shard-03 shard-04, rust restore, go restore, cmp: equal\n'
printf 'demo stderr: %s\n' "$(tr '\n' '|' <split.err)"

# 2. Both directions for the ten geometries of fixtures/geometry. One
# binary splits, and the other binary verifies and restores the set, with
# no loss and with min(k, n - k) data shards removed. Both binaries give
# the same stderr for the split, and the same report for each verify.
head -c 5000 /dev/urandom >payload.bin

# same_verify runs "verify" in the set directory $1 with each binary. The
# exit codes, the stdout bytes and the stderr bytes must be equal, and the
# exit code must be 0.
same_verify() {
	local dir=$1 rc_rust=0 rc_go=0
	(cd "$dir" && "$rust" verify -identity ../id.txt -in shards </dev/null >../rust.out 2>../rust.err) || rc_rust=$?
	(cd "$dir" && "$go_bin" verify -identity ../id.txt -in shards </dev/null >../go.out 2>../go.err) || rc_go=$?
	[ "$rc_rust" = 0 ] && [ "$rc_go" = 0 ] || fail "$dir: verify exit $rc_rust (rust) and $rc_go (go)"
	cmp -s rust.out go.out || fail "$dir: the verify reports differ"
	cmp -s rust.err go.err || fail "$dir: the verify stderr differs"
	tail -n 1 rust.out
}

# restore_with restores the set directory $2 with the binary $1, and
# compares the file.
restore_with() {
	rm -f "$2/out.bin"
	"$1" restore -identity id.txt -in "$2/shards" -out "$2/out.bin" </dev/null >/dev/null 2>restore.err ||
		fail "$2: restore failed: $(cat restore.err)"
	cmp -s payload.bin "$2/out.bin" || fail "$2: the restored file differs"
}

for geometry in 1-2 2-3 3-5 4-5 10-14 17-20 100-101 1-256 128-256 255-256; do
	k=${geometry%-*}
	n=${geometry#*-}
	lost=$((n - k < k ? n - k : k))
	for writer in go rust; do
		dir=$writer-$geometry
		mkdir "$dir"
		if [ "$writer" = go ]; then
			split_bin=$go_bin reader=$rust
		else
			split_bin=$rust reader=$go_bin
		fi
		(cd "$dir" && "$split_bin" split -identity ../id.txt -in ../payload.bin -out shards \
			-k "$k" -n "$n" </dev/null >split.out 2>split.err) ||
			fail "$dir: split failed: $(cat "$dir/split.err")"
		[ ! -s "$dir/split.out" ] || fail "$dir: split printed on stdout"
		check_set "$dir/shards" "$n"
		healthy=$(same_verify "$dir")
		restore_with "$reader" "$dir"
		for i in $(seq 0 $((lost - 1))); do
			rm "$dir/shards/$(shard "$i")"
		done
		degraded=$(same_verify "$dir")
		restore_with "$reader" "$dir"
		printf '%s split -k %s -n %s, %s verify and restore: %s; %s data shards removed: %s\n' \
			"$writer" "$k" "$n" "$(basename "$reader")" "$healthy" "$lost" "$degraded"
	done
	cmp -s "go-$geometry/split.err" "rust-$geometry/split.err" ||
		fail "($k, $n): the split stderr differs"
done

# 3. The memory test of split (architecture section 11): the maximum
# resident set of the Rust split of a regular file of 36 MiB at (3, 5) is at
# or below (1 + 1/k + 0.5) times the ciphertext length, plus 16 MiB.
# ru_maxrss is bytes on darwin and KiB on Linux.
maxrss() {
	python3 -I -c '
import resource, subprocess, sys
run = subprocess.run(sys.argv[1:], stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=open("measured.err", "w"))
if run.returncode != 0:
    sys.exit("exit %d: %s" % (run.returncode, " ".join(sys.argv[1:])))
rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
print(rss if sys.platform == "darwin" else rss * 1024)
' "$@"
}

k=3
n=5
head -c $((36 << 20)) /dev/urandom >large.bin
rss=$(maxrss "$rust" split -identity id.txt -in large.bin -out measured -k "$k" -n "$n") ||
	fail "memory: the split failed"
ciphertext=$(sed -n 's/^encrypted \([0-9][0-9]*\) bytes$/\1/p' measured.err)
[ -n "$ciphertext" ] || fail "memory: no ciphertext length in the split status"
# The test factor 1 + 1/k + 0.5, as a fraction over 6k.
factor_num=$((6 * k + 6 + 3 * k))
factor_den=$((6 * k))
bound=$((ciphertext * factor_num / factor_den + (16 << 20)))
printf 'memory split: maxrss %s bytes, %s x c, bound %s bytes (%s x c + 16 MiB)\n' \
	"$rss" "$(awk -v r="$rss" -v c="$ciphertext" 'BEGIN { printf "%.3f", r / c }')" \
	"$bound" "$(awk -v a="$factor_num" -v b="$factor_den" 'BEGIN { printf "%.3f", a / b }')"
[ "$rss" -le "$bound" ] || fail "memory split: maxrss $rss is above the bound $bound"
rm measured/shard-00 measured/shard-01
"$go_bin" restore -identity id.txt -in measured -out large.out </dev/null >/dev/null 2>&1 ||
	fail "memory: go restore failed"
cmp -s large.bin large.out || fail "memory: the go restore differs"
printf 'memory split: shard-00 and shard-01 removed, go restore, cmp: equal\n'
printf 'interop: v1 stage passed\n'
