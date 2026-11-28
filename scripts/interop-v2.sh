# The stage v2 of scripts/interop.sh. interop.sh sources this file in its
# private work directory, with $rust, $go_bin, $repo, fail and mode defined.
# Each binary runs with stdin from /dev/null, so no run waits for input.
# The identities are new X25519 identities of this run. The script prints
# recipients, key ids and status lines, never an identity line or a pin.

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

# 1. The demo of the phase. The Rust binary makes two identities and a
# bundle of both recipients, and splits to the bundle. The Rust binary
# restores with the bundle and the paper identity, and the Go binary
# restores with the bundle alone.
"$rust" keygen -out main.txt </dev/null || fail "rust keygen failed"
"$rust" keygen -out paper.txt </dev/null || fail "rust keygen failed"
main_rec=$("$rust" recipient -identity main.txt </dev/null) || fail "rust recipient failed"
paper_rec=$("$rust" recipient -identity paper.txt </dev/null) || fail "rust recipient failed"
"$rust" bind -identity main.txt -recipient "$main_rec" -recipient "$paper_rec" -out bundle.txt \
	</dev/null >bind.out 2>bind.err || fail "rust bind failed: $(cat bind.err)"
[ ! -s bind.out ] && [ ! -s bind.err ] || fail "rust bind printed"
[ "$(mode bundle.txt)" = 600 ] || fail "the mode of bundle.txt is $(mode bundle.txt), not 600"
head -c 3000 /dev/urandom >secret.bin
"$rust" split -identity bundle.txt -in secret.bin -out shards/ </dev/null >split.out 2>split.err ||
	fail "rust split failed: $(cat split.err)"
[ ! -s split.out ] || fail "rust split printed on stdout"
"$rust" restore -identity bundle.txt -identity paper.txt -in shards/ -out restored.bin \
	</dev/null >/dev/null 2>restore.err || fail "rust restore failed: $(cat restore.err)"
cmp secret.bin restored.bin || fail "the rust restore differs"
"$go_bin" restore -identity bundle.txt -in shards/ -out go.bin </dev/null >/dev/null 2>restore.err ||
	fail "go restore failed: $(cat restore.err)"
cmp secret.bin go.bin || fail "the go restore differs"
printf 'demo: rust keygen x2, rust bind, rust split, rust restore with the paper identity, go restore, cmp: equal\n'
printf 'demo stderr: %s\n' "$(tr '\n' '|' <split.err)"

# 2. The matrix of the v1 stage for a bundle of two X25519 recipients. For
# each geometry, one binary splits with the bundle, and the other binary
# verifies and restores the set, with no loss and with min(k, n - k) data
# shards removed. Both binaries give the same split stderr and the same
# verify report.
head -c 5000 /dev/urandom >payload.bin

# same_verify runs "verify" in the set directory $1 with each binary. The
# exit codes, the stdout bytes and the stderr bytes must be equal, and the
# exit code must be 0.
same_verify() {
	local dir=$1 rc_rust=0 rc_go=0
	(cd "$dir" && "$rust" verify -identity ../bundle.txt -in shards </dev/null >../rust.out 2>../rust.err) || rc_rust=$?
	(cd "$dir" && "$go_bin" verify -identity ../bundle.txt -in shards </dev/null >../go.out 2>../go.err) || rc_go=$?
	[ "$rc_rust" = 0 ] && [ "$rc_go" = 0 ] || fail "$dir: verify exit $rc_rust (rust) and $rc_go (go)"
	cmp -s rust.out go.out || fail "$dir: the verify reports differ"
	cmp -s rust.err go.err || fail "$dir: the verify stderr differs"
	tail -n 1 rust.out
}

# restore_with restores the set directory $2 with the binary $1 and the
# bundle, and compares the file.
restore_with() {
	rm -f "$2/out.bin"
	"$1" restore -identity bundle.txt -in "$2/shards" -out "$2/out.bin" </dev/null >/dev/null 2>restore.err ||
		fail "$2: restore failed: $(cat restore.err)"
	cmp -s payload.bin "$2/out.bin" || fail "$2: the restored file differs"
}

for geometry in 1-2 2-3 3-5 4-5 10-14 17-20 100-101 1-256 128-256 255-256; do
	k=${geometry%-*}
	n=${geometry#*-}
	lost=$((n - k < k ? n - k : k))
	for writer in go rust; do
		dir=v2-$writer-$geometry
		mkdir "$dir"
		if [ "$writer" = go ]; then
			split_bin=$go_bin reader=$rust
		else
			split_bin=$rust reader=$go_bin
		fi
		(cd "$dir" && "$split_bin" split -identity ../bundle.txt -in ../payload.bin -out shards \
			-k "$k" -n "$n" </dev/null >split.out 2>split.err) ||
			fail "$dir: split failed: $(cat "$dir/split.err")"
		[ ! -s "$dir/split.out" ] || fail "$dir: split printed on stdout"
		healthy=$(same_verify "$dir")
		restore_with "$reader" "$dir"
		for i in $(seq 0 $((lost - 1))); do
			rm "$dir/shards/$(shard "$i")"
		done
		degraded=$(same_verify "$dir")
		restore_with "$reader" "$dir"
		printf 'bundle: %s split -k %s -n %s, %s verify and restore: %s; %s data shards removed: %s\n' \
			"$writer" "$k" "$n" "$(basename "$reader")" "$healthy" "$lost" "$degraded"
	done
	cmp -s "v2-go-$geometry/split.err" "v2-rust-$geometry/split.err" ||
		fail "($k, $n): the split stderr differs"
done

# 3. The bundle directions: each binary reads and updates a bundle that the
# other binary wrote. recipient prints the same recorded set with each
# binary. Each update keeps the key id, and a set that was split before the
# update still restores with the other binary.

# check_bundle compares the recipient output of both binaries for the
# bundle $1, and prints it.
check_bundle() {
	"$rust" recipient -identity "$1" </dev/null >rust.out 2>rust.err || fail "rust recipient failed: $1"
	"$go_bin" recipient -identity "$1" </dev/null >go.out 2>go.err || fail "go recipient failed: $1"
	[ ! -s rust.err ] && [ ! -s go.err ] || fail "recipient printed on stderr: $1"
	cmp -s rust.out go.out || fail "the recorded sets of $1 differ"
	printf 'recipient -identity %s: both binaries print %s\n' "$1" "$(tr '\n' ' ' <rust.out)"
}

# direction runs the bundle round trip with $1 as the writer and $2 as the
# other binary. $3 is the name of the direction.
direction() {
	local writer=$1 other=$2 name=$3 id before
	"$writer" keygen -out "$name-a.txt" </dev/null || fail "$name: keygen failed"
	"$other" keygen -out "$name-b.txt" </dev/null || fail "$name: keygen failed"
	local rec_a rec_b
	rec_a=$("$writer" recipient -identity "$name-a.txt" </dev/null)
	rec_b=$("$other" recipient -identity "$name-b.txt" </dev/null)
	"$writer" bind -identity "$name-a.txt" -recipient "$rec_a" -out "$name-bundle.txt" </dev/null ||
		fail "$name: bind create failed"
	check_bundle "$name-bundle.txt"
	id=$(key_id "$name-bundle.txt")
	[ "$(printf '%s' "$id" | wc -c | tr -d ' ')" = 32 ] || fail "$name: the key id is not 32 characters"

	# The other binary splits with the bundle, then adds a recipient.
	(mkdir "$name-old" && cd "$name-old" && "$other" split -identity "../$name-bundle.txt" \
		-in ../payload.bin -out shards </dev/null >/dev/null 2>split.err) ||
		fail "$name: split with the bundle of the other binary failed"
	"$other" bind -bundle "$name-bundle.txt" -add-recipient "$rec_b" </dev/null >bind.out 2>bind.err ||
		fail "$name: bind -add-recipient failed: $(cat bind.err)"
	[ ! -s bind.out ] && [ ! -s bind.err ] || fail "$name: bind -add-recipient printed"
	[ "$(key_id "$name-bundle.txt")" = "$id" ] || fail "$name: -add-recipient changed the key id"
	[ "$(mode "$name-bundle.txt")" = 600 ] || fail "$name: the mode of the bundle is not 600"
	check_bundle "$name-bundle.txt"
	"$writer" restore -identity "$name-bundle.txt" -in "$name-old/shards" -out "$name-old.bin" \
		</dev/null >/dev/null 2>restore.err || fail "$name: restore of the old set failed: $(cat restore.err)"
	cmp -s payload.bin "$name-old.bin" || fail "$name: the old set differs"

	# The writer splits to the larger set. The other binary replaces the
	# identity of a copy with b: the header does not change, and b restores.
	(mkdir "$name-new" && cd "$name-new" && "$writer" split -identity "../$name-bundle.txt" \
		-in ../payload.bin -out shards </dev/null >/dev/null 2>split.err) ||
		fail "$name: split to the larger set failed"
	cp "$name-bundle.txt" "$name-b-bundle.txt"
	header "$name-bundle.txt" >before.txt
	"$other" bind -bundle "$name-b-bundle.txt" -replace-identity "$name-b.txt" </dev/null ||
		fail "$name: bind -replace-identity failed"
	header "$name-b-bundle.txt" | cmp -s before.txt - || fail "$name: -replace-identity changed the header"
	identities "$name-b-bundle.txt" got.txt
	identities "$name-b.txt" want.txt
	cmp -s got.txt want.txt || fail "$name: -replace-identity did not write the identity of b"
	"$writer" restore -identity "$name-b-bundle.txt" -in "$name-new/shards" -out "$name-new.bin" \
		</dev/null >/dev/null 2>restore.err || fail "$name: restore with b failed: $(cat restore.err)"
	cmp -s payload.bin "$name-new.bin" || fail "$name: the new set differs"
	printf '%s: bind, recipient, split, -add-recipient (key id %s kept), restore of the old set, -replace-identity, restore: equal\n' \
		"$name" "$id"
}

direction "$go_bin" "$rust" go-to-rust
direction "$rust" "$go_bin" rust-to-go

# 4. The same stderr for a v1 set and a v2 set in two -in directories:
# both manifests authenticate, and both binaries refuse the mixed run with
# the same text.
"$rust" split -identity main.txt -in payload.bin -out mixed-v1 </dev/null >/dev/null 2>&1 ||
	fail "rust v1 split failed"
rc_rust=0
rc_go=0
"$rust" restore -identity main.txt -identity bundle.txt -in mixed-v1 -in shards -out mixed.bin \
	</dev/null >rust.out 2>rust.err || rc_rust=$?
"$go_bin" restore -identity main.txt -identity bundle.txt -in mixed-v1 -in shards -out mixed.bin \
	</dev/null >go.out 2>go.err || rc_go=$?
[ "$rc_rust" = 1 ] && [ "$rc_go" = 1 ] || fail "mixed: exit $rc_rust (rust) and $rc_go (go)"
cmp -s rust.err go.err || fail "mixed: the stderr differs"
[ ! -e mixed.bin ] || fail "mixed: a restore wrote -out"
printf 'mixed v1 and v2: exit 1, %s\n' "$(cat rust.err)"
printf 'interop: v2 stage passed\n'
