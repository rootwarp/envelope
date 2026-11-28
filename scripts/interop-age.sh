# The stage age of scripts/interop.sh. interop.sh sources this file in its
# private work directory, with $rust (the example age-write), $go_bin,
# $repo and fail defined. Each program runs with stdin from /dev/null, so no
# run waits for input.
#
# The Go binary makes three identities and one identity of no recipient.
# age-write encrypts a plaintext of each length at a chunk edge, to the
# first one and to all three recipients. age-write checks that the file has
# the length of ciphertext_len, and this stage checks the length on disk
# again. Then TestRustWrittenAgeFilesDecrypt decrypts each file with
# filippo.io/age. The script prints recipients and lengths, never an
# identity line.

lengths="0 1 65535 65536 65537 131072 131073"

for name in id-1 id-2 id-3 other; do
	"$go_bin" keygen -out "$name.txt" </dev/null || fail "go keygen failed: $name"
done
r1=$("$go_bin" recipient -identity id-1.txt </dev/null) || fail "go recipient failed: id-1"
r2=$("$go_bin" recipient -identity id-2.txt </dev/null) || fail "go recipient failed: id-2"
r3=$("$go_bin" recipient -identity id-3.txt </dev/null) || fail "go recipient failed: id-3"
printf 'age: recipients %s %s %s\n' "$r1" "$r2" "$r3"

# write_age runs age-write and compares the length that it prints with the
# length on disk. $1 is the length, $2 the count of recipients.
write_age() {
	local len=$1 count=$2 printed size
	shift 2
	"$rust" "plain-$len.bin" "$len-$count.age" "$@" </dev/null >age-write.out 2>age-write.err ||
		fail "age-write failed: $len bytes, $count recipients: $(cat age-write.err)"
	printed=$(sed -n 's/^age-write: .*: \([0-9][0-9]*\) bytes$/\1/p' age-write.out)
	size=$(wc -c <"$len-$count.age" | tr -d ' ')
	[ -n "$printed" ] || fail "age-write printed no length: $len-$count.age"
	[ "$printed" = "$size" ] || fail "ciphertext_len $printed, $size bytes on disk: $len-$count.age"
	printf 'age-write: plaintext of %s bytes, recipient count %s: file of %s bytes, equal to ciphertext_len\n' "$len" "$count" "$size"
}

for len in $lengths; do
	# head -c 0 is an error on macOS.
	: >"plain-$len.bin"
	[ "$len" -eq 0 ] || head -c "$len" /dev/urandom >"plain-$len.bin"
	write_age "$len" 1 "$r1"
	write_age "$len" 3 "$r1" "$r2" "$r3"
done

(cd "$repo" && ENVELOPE_AGE_INTEROP_DIR="$work" go test -count=1 -v \
	-run '^TestRustWrittenAgeFilesDecrypt$' ./test </dev/null) >go-test.out 2>&1 ||
	fail "filippo.io/age refused a file of age-write: $(cat go-test.out)"
grep -E '^ +age_interop_test.go:[0-9]+: ' go-test.out | sed 's/^ *age_interop_test.go:[0-9]*: /filippo.io\/age: /'
grep -q -- '--- PASS: TestRustWrittenAgeFilesDecrypt' go-test.out ||
	fail "the Go test did not run: $(cat go-test.out)"
printf 'interop: age stage passed\n'
