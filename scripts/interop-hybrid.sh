# The stage hybrid of scripts/interop.sh. interop.sh sources this file in its
# private work directory, with $rust, $go_bin, $repo, $work, fail and mode
# defined. Each program runs with stdin from /dev/null, so no run waits for
# input. The hybrid identities are new identities of this run: age-keygen
# -pq of filippo.io/age makes them, because neither binary has a hybrid
# keygen. The script prints recipient lengths, key ids and status lines,
# never an identity line or a pin.

# shard prints the file name of the shard of index $1.
shard() { printf 'shard-%02d' "$1"; }

# key_id prints the MAC key id of the bundle $1.
key_id() { sed -n 's/^# envelope-mac-key-id: //p' "$1"; }

# age_keygen runs age-keygen of the filippo.io/age version of go.mod. The
# stderr of age-keygen can hold a key line: -y quotes the full input line
# when it refuses it. Thus the stderr stays in $work/age-keygen.err, and a
# failure prints only the arguments and the exit status.
age_keygen() {
	local rc=0
	(cd "$repo" && go run filippo.io/age/cmd/age-keygen "$@" </dev/null 2>"$work/age-keygen.err") || rc=$?
	[ "$rc" -eq 0 ] || fail "age-keygen $1 failed with exit status $rc. The stage does not print its stderr."
}

for name in pq main paper; do
	age_keygen -pq -o "$work/$name.txt" >"$work/age-keygen.out"
	[ ! -s "$work/age-keygen.out" ] || fail "age-keygen -pq -o wrote to stdout: $name"
done
pq_rec=$(age_keygen -y "$work/pq.txt") || fail "age-keygen -y failed: pq"
main_rec=$(age_keygen -y "$work/main.txt") || fail "age-keygen -y failed: main"
paper_rec=$(age_keygen -y "$work/paper.txt") || fail "age-keygen -y failed: paper"
case "$pq_rec$main_rec$paper_rec" in
age1pq1*age1pq1*age1pq1*) ;;
*) fail "age-keygen -y gave no hybrid recipient" ;;
esac
printf 'hybrid: three hybrid recipients of %s characters\n' "${#pq_rec}"

# 1. The demo of the phase. The Rust binary binds the hybrid identity to its
# recipient, splits to the bundle and restores. The Go binary restores the
# same set. The Rust binary restores the Go-written set of
# fixtures/v2-hybrid with the Go-written bundle.
"$rust" bind -identity pq.txt -recipient "$pq_rec" -out bundle.txt </dev/null >bind.out 2>bind.err ||
	fail "rust bind failed: $(cat bind.err)"
[ ! -s bind.out ] && [ ! -s bind.err ] || fail "rust bind printed"
[ "$(mode bundle.txt)" = 600 ] || fail "the mode of bundle.txt is $(mode bundle.txt), not 600"
head -c 3000 /dev/urandom >secret.bin
"$rust" split -identity bundle.txt -in secret.bin -out shards/ </dev/null >split.out 2>split.err ||
	fail "rust split failed: $(cat split.err)"
[ ! -s split.out ] || fail "rust split printed on stdout"
"$rust" restore -identity bundle.txt -in shards/ -out restored.bin </dev/null >/dev/null 2>restore.err ||
	fail "rust restore failed: $(cat restore.err)"
cmp secret.bin restored.bin || fail "the rust restore differs"
"$go_bin" restore -identity bundle.txt -in shards/ -out go.bin </dev/null >/dev/null 2>restore.err ||
	fail "go restore failed: $(cat restore.err)"
cmp secret.bin go.bin || fail "the go restore differs"
cp "$repo/fixtures/v2-hybrid/bundle.txt" go-pq-bundle.txt
mkdir go-shards
cp "$repo"/fixtures/v2-hybrid/shard-* "$repo/fixtures/v2-hybrid/manifest.age" go-shards/
"$rust" restore -identity go-pq-bundle.txt -in go-shards/ -out from-go.bin </dev/null >/dev/null 2>restore.err ||
	fail "rust restore of fixtures/v2-hybrid failed: $(cat restore.err)"
"$go_bin" restore -identity go-pq-bundle.txt -in go-shards/ -out go-from-go.bin </dev/null >/dev/null 2>restore.err ||
	fail "go restore of fixtures/v2-hybrid failed: $(cat restore.err)"
cmp from-go.bin go-from-go.bin || fail "the rust restore of fixtures/v2-hybrid differs"
[ "$(wc -c <from-go.bin | tr -d ' ')" = "$(cut -d ' ' -f 3 "$repo/fixtures/v2-hybrid/payload.sha256")" ] ||
	fail "the restore of fixtures/v2-hybrid has a wrong length"
printf 'demo: rust bind, rust split, rust restore, go restore, cmp: equal\n'
printf 'demo: rust restore and go restore of fixtures/v2-hybrid, cmp: equal\n'
printf 'demo stderr: %s\n' "$(tr '\n' '|' <split.err)"

# 2. The matrix of the stage v1 for a bundle of two hybrid recipients. For
# each geometry, one binary splits with the bundle, and the other binary
# verifies and restores the set, with no loss and with min(k, n - k) data
# shards removed. Both binaries give the same split stderr and the same
# verify report.
"$rust" bind -identity main.txt -recipient "$main_rec" -recipient "$paper_rec" -out two.txt \
	</dev/null >bind.out 2>bind.err || fail "rust bind of two hybrid recipients failed: $(cat bind.err)"
head -c 5000 /dev/urandom >payload.bin

# same_verify runs "verify" in the set directory $1 with each binary. The
# exit codes, the stdout bytes and the stderr bytes must be equal, and the
# exit code must be 0.
same_verify() {
	local dir=$1 rc_rust=0 rc_go=0
	(cd "$dir" && "$rust" verify -identity ../two.txt -in shards </dev/null >../rust.out 2>../rust.err) || rc_rust=$?
	(cd "$dir" && "$go_bin" verify -identity ../two.txt -in shards </dev/null >../go.out 2>../go.err) || rc_go=$?
	[ "$rc_rust" = 0 ] && [ "$rc_go" = 0 ] || fail "$dir: verify exit $rc_rust (rust) and $rc_go (go)"
	cmp -s rust.out go.out || fail "$dir: the verify reports differ"
	cmp -s rust.err go.err || fail "$dir: the verify stderr differs"
	tail -n 1 rust.out
}

# restore_with restores the set directory $2 with the binary $1 and the
# bundle $3, and compares the file.
restore_with() {
	rm -f "$2/out.bin"
	"$1" restore -identity "$3" -in "$2/shards" -out "$2/out.bin" </dev/null >/dev/null 2>restore.err ||
		fail "$2: restore with $3 failed: $(cat restore.err)"
	cmp -s payload.bin "$2/out.bin" || fail "$2: the restored file differs"
}

for geometry in 1-2 2-3 3-5 4-5 10-14 17-20 100-101 1-256 128-256 255-256; do
	k=${geometry%-*}
	n=${geometry#*-}
	lost=$((n - k < k ? n - k : k))
	for writer in go rust; do
		dir=hybrid-$writer-$geometry
		mkdir "$dir"
		if [ "$writer" = go ]; then
			split_bin=$go_bin reader=$rust
		else
			split_bin=$rust reader=$go_bin
		fi
		(cd "$dir" && "$split_bin" split -identity ../two.txt -in ../payload.bin -out shards \
			-k "$k" -n "$n" </dev/null >split.out 2>split.err) ||
			fail "$dir: split failed: $(cat "$dir/split.err")"
		[ ! -s "$dir/split.out" ] || fail "$dir: split printed on stdout"
		healthy=$(same_verify "$dir")
		restore_with "$reader" "$dir" two.txt
		for i in $(seq 0 $((lost - 1))); do
			rm "$dir/shards/$(shard "$i")"
		done
		degraded=$(same_verify "$dir")
		restore_with "$reader" "$dir" two.txt
		printf 'hybrid bundle: %s split -k %s -n %s, %s verify and restore: %s; %s data shards removed: %s\n' \
			"$writer" "$k" "$n" "$(basename "$reader")" "$healthy" "$lost" "$degraded"
	done
	cmp -s "hybrid-go-$geometry/split.err" "hybrid-rust-$geometry/split.err" ||
		fail "($k, $n): the split stderr differs"
done

# 3. The bundle directions for hybrid keys: each binary reads and updates a
# hybrid bundle that the other binary wrote. recipient prints the same
# recorded set, -add-recipient keeps the key id, and -replace-identity with
# the paper identity gives a bundle that restores a set of the other binary.

# check_bundle compares the recipient output of both binaries for the
# bundle $1, and prints the number of recipients.
check_bundle() {
	"$rust" recipient -identity "$1" </dev/null >rust.out 2>rust.err || fail "rust recipient failed: $1"
	"$go_bin" recipient -identity "$1" </dev/null >go.out 2>go.err || fail "go recipient failed: $1"
	[ ! -s rust.err ] && [ ! -s go.err ] || fail "recipient printed on stderr: $1"
	cmp -s rust.out go.out || fail "the recorded sets of $1 differ"
	printf 'recipient -identity %s: both binaries print %s hybrid recipients\n' "$1" "$(wc -l <rust.out | tr -d ' ')"
}

# direction runs the bundle round trip with $1 as the writer and $2 as the
# other binary. $3 is the name of the direction.
direction() {
	local writer=$1 other=$2 name=$3 id
	"$writer" bind -identity main.txt -recipient "$main_rec" -out "$name-bundle.txt" </dev/null ||
		fail "$name: bind create failed"
	check_bundle "$name-bundle.txt"
	id=$(key_id "$name-bundle.txt")
	"$other" bind -bundle "$name-bundle.txt" -add-recipient "$paper_rec" </dev/null >bind.out 2>bind.err ||
		fail "$name: bind -add-recipient failed: $(cat bind.err)"
	[ ! -s bind.out ] && [ ! -s bind.err ] || fail "$name: bind -add-recipient printed"
	[ "$(key_id "$name-bundle.txt")" = "$id" ] || fail "$name: -add-recipient changed the key id"
	check_bundle "$name-bundle.txt"
	(mkdir "$name-set" && cd "$name-set" && "$writer" split -identity "../$name-bundle.txt" \
		-in ../payload.bin -out shards </dev/null >/dev/null 2>split.err) ||
		fail "$name: split with the updated bundle failed"
	cp "$name-bundle.txt" "$name-paper.txt"
	"$other" bind -bundle "$name-paper.txt" -replace-identity paper.txt </dev/null ||
		fail "$name: bind -replace-identity failed"
	restore_with "$other" "$name-set" "$name-paper.txt"
	printf '%s: bind, recipient, -add-recipient (key id %s kept), split, -replace-identity, restore with the paper identity: equal\n' \
		"$name" "$id"
}

direction "$go_bin" "$rust" go-to-rust
direction "$rust" "$go_bin" rust-to-go

# 4. The refusals of hybrid keys: both binaries give the same exit code and
# the same stderr. A mixed set on bind -add-recipient and on split
# -recipient, a malformed age1pq string alone and with an X25519 recipient,
# and recipient of a bare hybrid identity. No run changes the bundle.
"$rust" keygen -out x.txt </dev/null || fail "rust keygen failed"
x_rec=$("$rust" recipient -identity x.txt </dev/null) || fail "rust recipient failed"
cp bundle.txt before.txt

# same runs both binaries with the arguments and compares the exit codes
# and the stderr bytes. stdout must be empty. Go makes the -out of a split
# before it refuses a mixed set, so each split row uses a new -out name.
same() {
	local rc_rust=0 rc_go=0
	"$rust" "$@" </dev/null >rust.out 2>rust.err || rc_rust=$?
	"$go_bin" "$@" </dev/null >go.out 2>go.err || rc_go=$?
	[ "$rc_rust" = "$rc_go" ] || fail "exit $rc_rust (rust) and $rc_go (go): $1 $2"
	[ "$rc_rust" != 0 ] || fail "exit 0: $1 $2"
	cmp -s rust.err go.err || fail "the stderr differs: $1 $2"
	[ ! -s rust.out ] && [ ! -s go.out ] || fail "stdout is not empty: $1 $2"
	printf '%s %s: exit %s, %s\n' "$1" "$2" "$rc_rust" "$(head -n 1 rust.err)"
}

same bind -bundle bundle.txt -add-recipient "$x_rec"
same recipient -identity pq.txt
same bind -identity x.txt -recipient age1pq1kvzza2 -out never.txt
same bind -identity x.txt -recipient "$x_rec" -recipient age1pq1kvzza2 -out never.txt
same split -identity bundle.txt -recipient "$x_rec" -recipient "$pq_rec" -in secret.bin -out mixed-a
same split -identity x.txt -recipient age1pq1kvzza2 -in secret.bin -out mixed-b
cmp -s bundle.txt before.txt || fail "a refusal changed the bundle"
[ ! -e never.txt ] || fail "a refusal wrote a bundle"
printf 'interop: hybrid stage passed\n'
