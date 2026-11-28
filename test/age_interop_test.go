package test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"
)

// ageInteropEnv names the work directory of the stage age of
// scripts/interop.sh. The test is skipped if it is not set.
const ageInteropEnv = "ENVELOPE_AGE_INTEROP_DIR"

// ageInteropLengths are the plaintext lengths at the chunk edges.
var ageInteropLengths = []int{0, 1, 65535, 65536, 65537, 131072, 131073}

// ageInteropCounts are the numbers of recipients of each file.
var ageInteropCounts = []int{1, 3}

const ageChunk = 64 * 1024

// TestRustWrittenAgeFilesDecrypt decrypts each file that the Rust example
// age-write made, with filippo.io/age. The directory holds:
//
//   - id-1.txt, id-2.txt, id-3.txt: the identities of the recipients, from
//     the Go binary. other.txt: an identity of no recipient.
//   - plain-<length>.bin: the plaintext.
//   - <length>-<count>.age: the file for the first <count> identities.
//
// The test also checks the length of the payload: the nonce, the plaintext
// and one tag for each chunk.
func TestRustWrittenAgeFilesDecrypt(t *testing.T) {
	dir := os.Getenv(ageInteropEnv)
	if dir == "" {
		t.Skip(ageInteropEnv + " is not set; scripts/interop.sh age sets it")
	}
	var ids []age.Identity
	for i := 1; i <= 3; i++ {
		ids = append(ids, interopIdentity(t, filepath.Join(dir, fmt.Sprintf("id-%d.txt", i))))
	}
	other := interopIdentity(t, filepath.Join(dir, "other.txt"))
	for _, length := range ageInteropLengths {
		plain := readFile(t, filepath.Join(dir, fmt.Sprintf("plain-%d.bin", length)))
		if len(plain) != length {
			t.Fatalf("plain-%d.bin has %d bytes", length, len(plain))
		}
		for _, count := range ageInteropCounts {
			name := fmt.Sprintf("%d-%d.age", length, count)
			t.Run(name, func(t *testing.T) {
				file := readFile(t, filepath.Join(dir, name))
				checkPayloadLength(t, file, length)
				for i, id := range ids[:count] {
					r, err := age.Decrypt(bytes.NewReader(file), id)
					if err != nil {
						t.Fatalf("identity %d: %v", i+1, err)
					}
					got, err := io.ReadAll(r)
					if err != nil {
						t.Fatalf("identity %d: %v", i+1, err)
					}
					if !bytes.Equal(got, plain) {
						gotSum, gotLen := digest(got)
						wantSum, wantLen := digest(plain)
						t.Fatalf("identity %d gives %s %d, want %s %d", i+1, gotSum, gotLen, wantSum, wantLen)
					}
				}
				var noMatch *age.NoIdentityMatchError
				if _, err := age.Decrypt(bytes.NewReader(file), other); !errors.As(err, &noMatch) {
					t.Fatalf("an identity of no recipient: %v, want no match", err)
				}
				t.Logf("%s: %d bytes, decrypted with each identity of its recipients (count %d)", name, len(file), count)
			})
		}
	}
}

func interopIdentity(t *testing.T, path string) age.Identity {
	t.Helper()
	ids, err := age.ParseIdentities(bytes.NewReader(readFile(t, path)))
	if err != nil || len(ids) != 1 {
		t.Fatalf("%s: want one identity", filepath.Base(path))
	}
	return ids[0]
}

// checkPayloadLength checks that the bytes after the MAC line are the
// 16-byte nonce, the plaintext and one 16-byte tag for each chunk. An empty
// plaintext has one chunk.
func checkPayloadLength(t *testing.T, file []byte, length int) {
	t.Helper()
	mac := bytes.Index(file, []byte("\n--- "))
	if mac < 0 {
		t.Fatal("no MAC line")
	}
	end := bytes.IndexByte(file[mac+1:], '\n')
	if end < 0 {
		t.Fatal("no end of the MAC line")
	}
	header := mac + 1 + end + 1
	chunks := max(1, (length+ageChunk-1)/ageChunk)
	if got, want := len(file)-header, 16+length+16*chunks; got != want {
		t.Fatalf("the payload has %d bytes, want %d", got, want)
	}
}
