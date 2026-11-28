# The stage age of scripts/interop.sh. interop.sh sources this file in its
# private work directory, with $rust (the example age-write), $go_bin,
# $repo, $legacy and fail defined. Each program runs with stdin from /dev/null, so no
# run waits for input.
#
# The Go binary makes three identities and one identity of no recipient.
# age-keygen -pq of filippo.io/age makes two hybrid identities and one
# hybrid identity of no recipient. age-write encrypts a plaintext of each
# length at a chunk edge, to the first one and to all three X25519
# recipients, and to the first one and to both hybrid recipients. age-write
# checks that the file has the length of ciphertext_len, and this stage
# checks the length on disk again. age-write must refuse a mix of an X25519
# and a hybrid recipient with the Go label error, and make no file. Then
# TestRustWrittenAgeFilesDecrypt decrypts each file with filippo.io/age.
# The script prints the X25519 recipients and the lengths, never an
# identity line.

lengths="0 1 65535 65536 65537 131072 131073"

for name in id-1 id-2 id-3 other; do
	"$go_bin" keygen -out "$name.txt" </dev/null || fail "go keygen failed: $name"
done
r1=$("$go_bin" recipient -identity id-1.txt </dev/null) || fail "go recipient failed: id-1"
r2=$("$go_bin" recipient -identity id-2.txt </dev/null) || fail "go recipient failed: id-2"
r3=$("$go_bin" recipient -identity id-3.txt </dev/null) || fail "go recipient failed: id-3"
printf 'age: recipients %s %s %s\n' "$r1" "$r2" "$r3"

# age_keygen runs age-keygen of the filippo.io/age version of legacy/go.mod. The
# stderr of age-keygen can hold a key line: -y quotes the full input line
# when it refuses it. Thus the stderr stays in $work/age-keygen.err, and a
# failure prints only the arguments and the exit status.
age_keygen() {
	local rc=0
	(cd "$legacy" && go run filippo.io/age/cmd/age-keygen "$@" </dev/null 2>"$work/age-keygen.err") || rc=$?
	[ "$rc" -eq 0 ] || fail "age-keygen $1 failed with exit status $rc. The stage does not print its stderr."
}
# age-keygen -pq -o writes the identity to the file and nothing to stdout.
for name in pq-1 pq-2 pq-other; do
	age_keygen -pq -o "$work/$name.txt" >"$work/age-keygen.out"
	[ ! -s "$work/age-keygen.out" ] || fail "age-keygen -pq -o wrote to stdout: $name"
done
p1=$(age_keygen -y "$work/pq-1.txt") || fail "age-keygen -y failed: pq-1"
p2=$(age_keygen -y "$work/pq-2.txt") || fail "age-keygen -y failed: pq-2"
case "$p1$p2" in
age1pq1*age1pq1*) ;;
*) fail "age-keygen -y gave no hybrid recipient" ;;
esac
printf 'age: hybrid recipients of %s and %s characters\n' "${#p1}" "${#p2}"

# write_age runs age-write and compares the length that it prints with the
# length on disk. $1 is the prefix of the file name, $2 the length, $3 the
# count of recipients.
write_age() {
	local prefix=$1 len=$2 count=$3 out printed size
	shift 3
	out="$prefix$len-$count.age"
	"$rust" "plain-$len.bin" "$out" "$@" </dev/null >age-write.out 2>age-write.err ||
		fail "age-write failed: $out: $(cat age-write.err)"
	printed=$(sed -n 's/^age-write: .*: \([0-9][0-9]*\) bytes$/\1/p' age-write.out)
	size=$(wc -c <"$out" | tr -d ' ')
	[ -n "$printed" ] || fail "age-write printed no length: $out"
	[ "$printed" = "$size" ] || fail "ciphertext_len $printed, $size bytes on disk: $out"
	printf 'age-write: %s: plaintext of %s bytes, recipient count %s: file of %s bytes, equal to ciphertext_len\n' "$out" "$len" "$count" "$size"
}

for len in $lengths; do
	# head -c 0 is an error on macOS.
	: >"plain-$len.bin"
	[ "$len" -eq 0 ] || head -c "$len" /dev/urandom >"plain-$len.bin"
	write_age "" "$len" 1 "$r1"
	write_age "" "$len" 3 "$r1" "$r2" "$r3"
	write_age pq- "$len" 1 "$p1"
	write_age pq- "$len" 2 "$p1" "$p2"
done

# A mix of an X25519 and a hybrid recipient fails before age-write opens
# the output file. The text is the Go text of the label rule.
mixed_text="age-write: incompatible recipients: can't mix post-quantum and classic recipients, or the file would be vulnerable to quantum computers"
for order in x25519-first hybrid-first; do
	first=$r1 second=$p1
	[ "$order" = x25519-first ] || first=$p1 second=$r1
	rc=0
	"$rust" plain-1.bin "mixed-$order.age" "$first" "$second" </dev/null >age-write.out 2>age-write.err || rc=$?
	[ "$rc" -eq 1 ] || fail "age-write with a mixed set ($order): exit $rc, want 1"
	[ "$(cat age-write.err)" = "$mixed_text" ] ||
		fail "age-write with a mixed set ($order): stderr $(cat age-write.err)"
	[ ! -e "mixed-$order.age" ] || fail "age-write with a mixed set ($order) made a file"
	printf 'age-write: mixed set (%s) refused with the Go label error, no file\n' "$order"
done

(cd "$legacy" && ENVELOPE_AGE_INTEROP_DIR="$work" go test -count=1 -v \
	-run '^TestRustWrittenAgeFilesDecrypt$' ./test </dev/null) >go-test.out 2>&1 ||
	fail "filippo.io/age refused a file of age-write: $(cat go-test.out)"
grep -E '^ +age_interop_test.go:[0-9]+: ' go-test.out | sed 's/^ *age_interop_test.go:[0-9]*: /filippo.io\/age: /'
grep -q -- '--- PASS: TestRustWrittenAgeFilesDecrypt' go-test.out ||
	fail "the Go test did not run: $(cat go-test.out)"
printf 'interop: age stage passed\n'
