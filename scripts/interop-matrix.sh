# The stage matrix of scripts/interop.sh. interop.sh builds both binaries
# and sources this file in its private work directory, with $rust, $go_bin,
# $parity_check, $repo, $legacy, $work, fail and mode defined. Each program runs with
# stdin from /dev/null, so no run waits for input. The identities are new
# identities of this run. age-keygen -pq of filippo.io/age makes the hybrid
# identities, because neither binary has a hybrid keygen. The script prints
# recipient lengths, key ids and status lines, never an identity line or a
# pin.
#
# An operator can keep the Go binary for hardware keys and use the Rust
# binary for each other task. Thus a set or a bundle that one binary writes
# and the other binary refuses is a data-loss defect, and the stage fails on
# it.

# shard prints the file name of the shard of index $1.
shard() { printf 'shard-%02d' "$1"; }

# key_id prints the MAC key id of the bundle $1.
key_id() { sed -n 's/^# envelope-mac-key-id: //p' "$1"; }

# header prints the lines of the bundle $1 that start with #: the header,
# the key id, the recipients and the pin. They hold no identity line.
header() { grep '^#' "$1"; }

# identities prints the identity lines of the file $1 to a private file $2,
# so that two files can be compared with cmp and nothing is printed.
identities() { grep -v '^#' "$1" | grep -v '^$' >"$2"; }

# age_keygen runs age-keygen of the filippo.io/age version of legacy/go.mod. The
# stderr of age-keygen can hold a key line: -y quotes the full input line
# when it refuses it. Thus the stderr stays in $work/age-keygen.err, and a
# failure prints only the arguments and the exit status.
age_keygen() {
	local rc=0
	(cd "$legacy" && go run filippo.io/age/cmd/age-keygen "$@" </dev/null 2>"$work/age-keygen.err") || rc=$?
	[ "$rc" -eq 0 ] || fail "age-keygen $1 failed with exit status $rc. The stage does not print its stderr."
}

# check_set checks the files and the modes of the shard set $1 of $2
# shards: mode 0700 for the directory, mode 0644 for each file, n shards
# and manifest.age, and nothing else. The word split of $want is intended:
# one name for each word.
check_set() {
	local dir=$1 n=$2 i want got
	[ "$(mode "$dir")" = 700 ] || fail "the mode of $dir is $(mode "$dir"), not 700"
	want=manifest.age
	for i in $(seq 0 $((n - 1))); do
		want="$want $(shard "$i")"
	done
	got=$(cd "$dir" && ls -A | sort | tr '\n' ' ')
	# shellcheck disable=SC2086
	[ "$got" = "$(printf '%s\n' $want | sort | tr '\n' ' ')" ] || fail "the files of $dir: $got"
	# shellcheck disable=SC2086
	got=$(cd "$dir" && modes $want | grep -v '^644 ' || true)
	[ -z "$got" ] || fail "the mode of a file of $dir is not 644: $got"
}

# modes prints "<mode> <name>" for each file of the arguments, with one stat
# process for all files.
modes() {
	case "$(uname -s)" in
	Darwin) stat -f '%Lp %N' "$@" ;;
	*) stat -c '%a %n' "$@" ;;
	esac
}

# remove_data removes the data shards 0 to $2 - 1 of the shard directory $1.
remove_data() {
	local i
	for i in $(seq 0 $(($2 - 1))); do
		rm "$1/$(shard "$i")"
	done
}

# check_report checks the shard lines and the usable line of the verify
# report $1 of a set at (k, n) = ($2, $3) whose data shards 0 to $4 - 1 are
# removed: each removed shard is missing, each other shard is ok, and
# n - $4 shards are usable. Thus a run that removes other shards fails.
check_report() {
	local report=$1 k=$2 n=$3 lost=$4 want got
	got=$(grep -E '^(shard-[0-9]+ |usable )' "$report" || true)
	want=$(awk -v k="$k" -v n="$n" -v lost="$lost" 'BEGIN {
		for (i = 0; i < n; i++) printf "shard-%02d %s\n", i, (i < lost ? "missing" : "ok")
		printf "usable %d of %d, need %d\n", n - lost, n, k
	}')
	[ "$got" = "$want" ] || fail "$report: the shard lines are not those of $lost removed data shards at ($k, $n): $(printf '%s' "$got" | grep -v ' ok$' | tr '\n' '|')"
}

# lost_count prints min(k, n - k) for the geometry "k-n" $1.
lost_count() {
	local k=${1%-*} n=${1#*-}
	printf '%s\n' $((n - k < k ? n - k : k))
}

# 0. The keys of the matrix. id.txt is a file identity of the Rust binary
# for the v1 rows. x25519.txt is a bundle that the Go binary binds to two
# X25519 recipients. hybrid.txt is a bundle that the Rust binary binds to
# two hybrid recipients. Thus each binary reads a bundle of the other binary
# in the matrix.
"$rust" keygen -out id.txt </dev/null || fail "rust keygen failed"
"$rust" keygen -out main.txt </dev/null || fail "rust keygen failed"
"$go_bin" keygen -out paper.txt </dev/null || fail "go keygen failed"
main_rec=$("$go_bin" recipient -identity main.txt </dev/null) || fail "go recipient failed"
paper_rec=$("$rust" recipient -identity paper.txt </dev/null) || fail "rust recipient failed"
"$go_bin" bind -identity main.txt -recipient "$main_rec" -recipient "$paper_rec" -out x25519.txt \
	</dev/null >bind.out 2>bind.err || fail "go bind failed: $(cat bind.err)"

for name in pq-main pq-paper; do
	age_keygen -pq -o "$work/$name.txt" >"$work/age-keygen.out"
	[ ! -s "$work/age-keygen.out" ] || fail "age-keygen -pq -o wrote to stdout: $name"
done
pq_main_rec=$(age_keygen -y "$work/pq-main.txt") || fail "age-keygen -y failed: pq-main"
pq_paper_rec=$(age_keygen -y "$work/pq-paper.txt") || fail "age-keygen -y failed: pq-paper"
case "$pq_main_rec$pq_paper_rec" in
age1pq1*age1pq1*) ;;
*) fail "age-keygen -y gave no hybrid recipient" ;;
esac
"$rust" bind -identity pq-main.txt -recipient "$pq_main_rec" -recipient "$pq_paper_rec" -out hybrid.txt \
	</dev/null >bind.out 2>bind.err || fail "rust bind of two hybrid recipients failed: $(cat bind.err)"
[ ! -s bind.out ] && [ ! -s bind.err ] || fail "rust bind printed"
for bundle in x25519.txt hybrid.txt; do
	[ "$(mode "$bundle")" = 600 ] || fail "the mode of $bundle is $(mode "$bundle"), not 600"
done
printf 'keys: a file identity, a go bundle of two x25519 recipients, a rust bundle of two hybrid recipients of %s characters\n' \
	"${#pq_main_rec}"

# 1. The demos of the earlier phases. The Rust binary splits each key type
# at (3, 5), two shards are removed, and each binary restores the file. Each
# binary replaces the identity of a copy of the X25519 bundle with the paper
# identity, and each binary restores the set with each copy alone. Each
# binary restores the Go-written set of fixtures/v2-hybrid with its
# Go-written bundle.
head -c 5000 /dev/urandom >secret.bin
for identity in id.txt x25519.txt hybrid.txt; do
	dir=demo-${identity%.txt}
	mkdir "$dir"
	"$rust" split -identity "$identity" -in secret.bin -out "$dir/shards/" -k 3 -n 5 </dev/null \
		>split.out 2>split.err || fail "$dir: rust split failed: $(cat split.err)"
	[ ! -s split.out ] || fail "$dir: rust split printed on stdout"
	check_set "$dir/shards" 5
	rm "$dir/shards/shard-03" "$dir/shards/shard-01"
	for bin in "$rust" "$go_bin"; do
		rm -f "$dir/restored.bin"
		"$bin" restore -identity "$identity" -in "$dir/shards/" -out "$dir/restored.bin" </dev/null \
			>/dev/null 2>restore.err || fail "$dir: restore of $(basename "$bin") failed: $(cat restore.err)"
		cmp -s secret.bin "$dir/restored.bin" || fail "$dir: the restore of $(basename "$bin") differs"
	done
	printf '%s: rust split -k 3 -n 5, rm shard-01 shard-03, rust restore, go restore, cmp: equal\n' "$dir"
done
printf 'demo stderr: %s\n' "$(tr '\n' '|' <split.err)"
identities paper.txt want.txt
for writer in "$rust" "$go_bin"; do
	copy=paper-$(basename "$writer").txt
	cp x25519.txt "$copy"
	"$writer" bind -bundle "$copy" -replace-identity paper.txt </dev/null >bind.out 2>bind.err ||
		fail "bind -replace-identity paper.txt of $(basename "$writer") failed: $(cat bind.err)"
	identities "$copy" got.txt
	cmp -s got.txt want.txt || fail "$copy does not hold only the paper identity"
	for bin in "$rust" "$go_bin"; do
		rm -f paper.bin
		"$bin" restore -identity "$copy" -in demo-x25519/shards -out paper.bin </dev/null >/dev/null 2>restore.err ||
			fail "restore of $(basename "$bin") with $copy alone failed: $(cat restore.err)"
		cmp -s secret.bin paper.bin || fail "the restore of $(basename "$bin") with $copy differs"
	done
done
cp "$repo/fixtures/v2-hybrid/bundle.txt" go-pq-bundle.txt
mkdir fixture-shards
cp "$repo"/fixtures/v2-hybrid/shard-* "$repo/fixtures/v2-hybrid/manifest.age" fixture-shards/
"$rust" restore -identity go-pq-bundle.txt -in fixture-shards/ -out rust-fixture.bin </dev/null >/dev/null 2>restore.err ||
	fail "rust restore of fixtures/v2-hybrid failed: $(cat restore.err)"
"$go_bin" restore -identity go-pq-bundle.txt -in fixture-shards/ -out go-fixture.bin </dev/null >/dev/null 2>restore.err ||
	fail "go restore of fixtures/v2-hybrid failed: $(cat restore.err)"
cmp -s rust-fixture.bin go-fixture.bin || fail "the rust restore of fixtures/v2-hybrid differs"
[ "$(wc -c <rust-fixture.bin | tr -d ' ')" = "$(cut -d ' ' -f 3 "$repo/fixtures/v2-hybrid/payload.sha256")" ] ||
	fail "the restore of fixtures/v2-hybrid has a wrong length"
printf 'demo: each binary puts the paper identity in a copy of the x25519 bundle, and each binary restores with each copy alone: equal\n'
printf 'demo: rust restore and go restore of fixtures/v2-hybrid, cmp: equal\n'

# 2. A multi-chunk set: the Rust binary splits a file of 3 MiB and 1 byte
# (49 age chunks of the payload) for each key type at (3, 5) and at (2, 8).
# min(k, n - k) data shards are removed, the Go binary verifies and
# restores, and cmp compares the file.
start=$SECONDS
head -c $((3 * 1024 * 1024 + 1)) /dev/urandom >large.bin
for identity in id.txt x25519.txt hybrid.txt; do
	for geometry in 3-5 2-8; do
		k=${geometry%-*}
		n=${geometry#*-}
		lost=$(lost_count "$geometry")
		dir=large-${identity%.txt}-$geometry
		"$rust" split -identity "$identity" -in large.bin -out "$dir" -k "$k" -n "$n" </dev/null \
			>/dev/null 2>split.err || fail "$dir: rust split failed: $(cat split.err)"
		remove_data "$dir" "$lost"
		"$go_bin" verify -identity "$identity" -in "$dir" </dev/null >verify.out 2>verify.err ||
			fail "$dir: go verify failed: $(cat verify.err)"
		check_report verify.out "$k" "$n" "$lost"
		"$go_bin" restore -identity "$identity" -in "$dir" -out "$dir.bin" </dev/null >/dev/null 2>restore.err ||
			fail "$dir: go restore failed: $(cat restore.err)"
		cmp -s large.bin "$dir.bin" || fail "$dir: the go restore differs"
		printf '%s: rust split of %s bytes at (%s, %s), %s data shards removed, go verify and go restore, cmp: equal\n' \
			"$dir" "$(wc -c <large.bin | tr -d ' ')" "$k" "$n" "$lost"
		rm -rf "$dir" "$dir.bin"
	done
done
large_seconds=$((SECONDS - start))
printf 'multi-chunk: 6 sets in %s s\n' "$large_seconds"

# 3. The matrix. For each key type and each of the ten geometries of
# fixtures/geometry, one binary splits and the other binary verifies and
# restores the set, with no loss and with min(k, n - k) data shards
# removed. Each verify runs with both binaries, and the exit codes, the
# reports and the stderr bytes must be equal. Both binaries give the same
# split stderr for each geometry.
start=$SECONDS
head -c 5000 /dev/urandom >payload.bin

# same_verify runs "verify" with the identity $2 in the set directory $1
# with each binary. The exit codes, the stdout bytes and the stderr bytes
# must be equal, the exit code must be 0, and the result must be $3. The
# report must give the data shards 0 to $6 - 1 as missing at
# (k, n) = ($4, $5), and each other shard as ok.
same_verify() {
	local dir=$1 identity=$2 want=$3 k=$4 n=$5 lost=$6 rc_rust=0 rc_go=0 result
	(cd "$dir" && "$rust" verify -identity "../$identity" -in shards </dev/null >../rust.out 2>../rust.err) || rc_rust=$?
	(cd "$dir" && "$go_bin" verify -identity "../$identity" -in shards </dev/null >../go.out 2>../go.err) || rc_go=$?
	[ "$rc_rust" = 0 ] && [ "$rc_go" = 0 ] || fail "$dir: verify exit $rc_rust (rust) and $rc_go (go)"
	cmp -s rust.out go.out || fail "$dir: the verify reports differ"
	cmp -s rust.err go.err || fail "$dir: the verify stderr differs"
	check_report rust.out "$k" "$n" "$lost"
	result=$(tail -n 1 rust.out)
	case $result in
	*"$want"*) ;;
	*) fail "$dir: the verify result is not $want: $result" ;;
	esac
	printf '%s\n' "$result"
}

# restore_with restores the set directory $2 with the binary $1 and the
# identity $3, and compares the file.
restore_with() {
	rm -f "$2/out.bin"
	"$1" restore -identity "$3" -in "$2/shards" -out "$2/out.bin" </dev/null >/dev/null 2>restore.err ||
		fail "$2: restore with $3 failed: $(cat restore.err)"
	cmp -s payload.bin "$2/out.bin" || fail "$2: the restored file differs"
}

geometries="1-2 2-3 3-5 4-5 10-14 17-20 100-101 1-256 128-256 255-256"
rows=0
for keys in v1:id.txt x25519:x25519.txt hybrid:hybrid.txt; do
	kind=${keys%%:*}
	identity=${keys#*:}
	for geometry in $geometries; do
		k=${geometry%-*}
		n=${geometry#*-}
		lost=$(lost_count "$geometry")
		for writer in go rust; do
			dir=$kind-$writer-$geometry
			mkdir "$dir"
			if [ "$writer" = go ]; then
				split_bin=$go_bin reader=$rust
			else
				split_bin=$rust reader=$go_bin
			fi
			(cd "$dir" && "$split_bin" split -identity "../$identity" -in ../payload.bin -out shards \
				-k "$k" -n "$n" </dev/null >split.out 2>split.err) ||
				fail "$dir: split failed: $(cat "$dir/split.err")"
			[ ! -s "$dir/split.out" ] || fail "$dir: split printed on stdout"
			check_set "$dir/shards" "$n"
			healthy=$(same_verify "$dir" "$identity" healthy "$k" "$n" 0)
			restore_with "$reader" "$dir" "$identity"
			remove_data "$dir/shards" "$lost"
			degraded=$(same_verify "$dir" "$identity" degraded "$k" "$n" "$lost")
			restore_with "$reader" "$dir" "$identity"
			rows=$((rows + 1))
			printf '%s: %s split -k %s -n %s, %s verify and restore: %s; %s data shards removed: %s\n' \
				"$kind" "$writer" "$k" "$n" "$(basename "$reader")" "$healthy" "$lost" "$degraded"
		done
		cmp -s "$kind-go-$geometry/split.err" "$kind-rust-$geometry/split.err" ||
			fail "$kind ($k, $n): the split stderr differs"
		rm -rf "$kind-go-$geometry" "$kind-rust-$geometry"
	done
done
[ "$rows" = 60 ] || fail "the matrix ran $rows rows, not 60"
matrix_seconds=$((SECONDS - start))
printf 'matrix: %s rows (3 key types, 10 geometries, 2 directions) in %s s\n' "$rows" "$matrix_seconds"

# 4. The bundle directions. Each binary reads and updates a bundle that the
# other binary wrote, for X25519 keys and for hybrid keys.
start=$SECONDS

# check_bundle compares the recipient output of both binaries for the
# bundle $1.
check_bundle() {
	"$rust" recipient -identity "$1" </dev/null >rust.out 2>rust.err || fail "rust recipient failed: $1"
	"$go_bin" recipient -identity "$1" </dev/null >go.out 2>go.err || fail "go recipient failed: $1"
	[ ! -s rust.err ] && [ ! -s go.err ] || fail "recipient printed on stderr: $1"
	cmp -s rust.out go.out || fail "the recorded sets of $1 differ"
	[ "$(wc -l <rust.out | tr -d ' ')" = "$2" ] || fail "$1 records $(wc -l <rust.out | tr -d ' ') recipients, not $2"
}

# split_to splits payload.bin with the binary $1 and the bundle $2 into the
# new shard directory $3/shards.
split_to() {
	mkdir "$3"
	"$1" split -identity "$2" -in payload.bin -out "$3/shards" </dev/null >/dev/null 2>split.err ||
		fail "$3: split of $(basename "$1") with $2 failed: $(cat split.err)"
}

# direction runs the bundle round trip of the key type $4 with $1 as the
# writer and $2 as the other binary. $3 is the name of the direction. The
# writer binds the identity a to its recipient. The other binary reads the
# bundle with recipient, split and restore, and adds the recipient of b
# with bind -add-recipient. The writer reads the updated bundle, restores
# the old set and splits to the larger set. The other binary replaces the
# identity of a copy with b, and both binaries restore the larger set with
# that copy.
direction() {
	local writer=$1 other=$2 name=$3 kind=$4 a b rec_a rec_b id bin
	if [ "$kind" = hybrid ]; then
		a=pq-main.txt b=pq-paper.txt rec_a=$pq_main_rec rec_b=$pq_paper_rec
	else
		a=$name-a.txt b=$name-b.txt
		"$writer" keygen -out "$a" </dev/null || fail "$name: keygen failed"
		"$other" keygen -out "$b" </dev/null || fail "$name: keygen failed"
		rec_a=$("$writer" recipient -identity "$a" </dev/null) || fail "$name: recipient failed"
		rec_b=$("$other" recipient -identity "$b" </dev/null) || fail "$name: recipient failed"
	fi
	"$writer" bind -identity "$a" -recipient "$rec_a" -out "$name-bundle.txt" </dev/null ||
		fail "$name: bind create failed"
	[ "$(mode "$name-bundle.txt")" = 600 ] || fail "$name: the mode of the bundle is not 600"
	check_bundle "$name-bundle.txt" 1
	id=$(key_id "$name-bundle.txt")
	[ "${#id}" = 32 ] || fail "$name: the key id is not 32 characters"

	# The other binary splits and restores with the bundle of the writer.
	split_to "$other" "$name-bundle.txt" "$name-old"
	restore_with "$other" "$name-old" "$name-bundle.txt"

	# The other binary adds the recipient of b. The writer reads the
	# updated bundle and restores the old set.
	"$other" bind -bundle "$name-bundle.txt" -add-recipient "$rec_b" </dev/null >bind.out 2>bind.err ||
		fail "$name: bind -add-recipient failed: $(cat bind.err)"
	[ ! -s bind.out ] && [ ! -s bind.err ] || fail "$name: bind -add-recipient printed"
	[ "$(key_id "$name-bundle.txt")" = "$id" ] || fail "$name: -add-recipient changed the key id"
	[ "$(mode "$name-bundle.txt")" = 600 ] || fail "$name: the mode of the bundle is not 600"
	check_bundle "$name-bundle.txt" 2
	restore_with "$writer" "$name-old" "$name-bundle.txt"

	# The writer splits to the larger set. The other binary replaces the
	# identity of a copy with b: the header does not change. Both binaries
	# restore the larger set with b.
	split_to "$writer" "$name-bundle.txt" "$name-new"
	cp "$name-bundle.txt" "$name-b-bundle.txt"
	header "$name-bundle.txt" >before.txt
	"$other" bind -bundle "$name-b-bundle.txt" -replace-identity "$b" </dev/null ||
		fail "$name: bind -replace-identity failed"
	header "$name-b-bundle.txt" | cmp -s before.txt - || fail "$name: -replace-identity changed the header"
	identities "$name-b-bundle.txt" got.txt
	identities "$b" want.txt
	cmp -s got.txt want.txt || fail "$name: -replace-identity did not write the identity of b"
	for bin in "$writer" "$other"; do
		restore_with "$bin" "$name-new" "$name-b-bundle.txt"
	done
	printf '%s: bind, recipient, split and restore of the other binary, -add-recipient (key id %s kept), restore of the old set, -replace-identity, restore with b by each binary: equal\n' \
		"$name" "$id"
}

direction "$go_bin" "$rust" x25519-go-to-rust x25519
direction "$rust" "$go_bin" x25519-rust-to-go x25519
direction "$go_bin" "$rust" hybrid-go-to-rust hybrid
direction "$rust" "$go_bin" hybrid-rust-to-go hybrid
bundle_seconds=$((SECONDS - start))
printf 'bundles: 4 directions in %s s\n' "$bundle_seconds"

# 5. The geometry sweep of 40 geometries with the file identity.
#   Direction 1: the Go binary splits, and the example parity-check of
#   envelope-erasure computes each parity shard from the Go data shards and
#   compares the bytes.
#   Direction 2: the Rust binary splits, min(k, n - k) data shards are
#   removed, and the Go binary restores. Thus the Go coder uses the Rust
#   parity.
# The payload length changes with each geometry, so the padding of the last
# data shard changes too.
start=$SECONDS
sweep="1-2 1-3 2-3 2-4 3-5 3-6 4-5 4-8 5-7 5-10 6-9 7-10 8-12 9-16 10-14
11-13 12-20 13-17 16-17 16-32 17-20 20-30 24-25 31-33 32-64 33-99 50-100
63-64 64-128 85-170 100-101 127-128 128-256 129-200 170-255 200-256 254-255
255-256 1-256 2-256"
head -c 20100 /dev/urandom >sweep-source.bin
count=0
for geometry in $sweep; do
	k=${geometry%-*}
	n=${geometry#*-}
	lost=$(lost_count "$geometry")
	count=$((count + 1))
	head -c $((20000 + count)) sweep-source.bin >payload.bin

	dir=sweep-go-$geometry
	"$go_bin" split -identity id.txt -in payload.bin -out "$dir" -k "$k" -n "$n" </dev/null \
		>/dev/null 2>split.err || fail "$dir: go split failed: $(cat split.err)"
	"$parity_check" "$dir" "$k" "$n" </dev/null >parity.out 2>parity.err ||
		fail "$dir: $(cat parity.err)"
	grep -q "^parity-check: ($k, $n): $((n - k)) parity shards of [0-9]* bytes are equal\$" parity.out ||
		fail "$dir: parity-check did not compare $((n - k)) parity shards: $(cat parity.out)"

	set_dir=sweep-rust-$geometry
	mkdir "$set_dir"
	"$rust" split -identity id.txt -in payload.bin -out "$set_dir/shards" -k "$k" -n "$n" </dev/null \
		>/dev/null 2>split.err || fail "$set_dir: rust split failed: $(cat split.err)"
	remove_data "$set_dir/shards" "$lost"
	"$go_bin" verify -identity id.txt -in "$set_dir/shards" </dev/null >verify.out 2>verify.err ||
		fail "$set_dir: go verify failed: $(cat verify.err)"
	check_report verify.out "$k" "$n" "$lost"
	restore_with "$go_bin" "$set_dir" id.txt
	printf 'sweep (%s, %s): %s; rust split, %s data shards removed, go verify and go restore: equal\n' \
		"$k" "$n" "$(sed 's/^parity-check: ([0-9]*, [0-9]*): //' parity.out)" "$lost"
	rm -rf "$dir" "$set_dir"
done
[ "$count" = 40 ] || fail "the sweep has $count geometries, not 40"
sweep_seconds=$((SECONDS - start))
printf 'sweep: %s geometries in %s s\n' "$count" "$sweep_seconds"
printf 'interop: matrix stage passed (multi-chunk %s s, matrix %s s, bundles %s s, sweep %s s)\n' \
	"$large_seconds" "$matrix_seconds" "$bundle_seconds" "$sweep_seconds"
