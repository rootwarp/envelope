package test

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
)

// The known-answer helper. It ran one time to make fixtures/age/x25519-known.
// Do not run it to replace the committed directory: the fixtures are never
// regenerated (fixtures/README.md).
const (
	// knownAnswerOutEnv names a new absolute directory. The helper refuses
	// a directory that exists and each directory inside fixtures/.
	knownAnswerOutEnv = "ENVELOPE_KNOWN_ANSWER_OUT"

	knownAnswerDir     = "x25519-known"
	knownAnswerKey     = "a"
	knownAnswerPayload = 70000
)

// knownAnswerBytes gives n bytes with the values start, start+1, and so on,
// modulo 256.
func knownAnswerBytes(n int, start byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

// knownAnswerPlaintext gives byte i % 251 at index i.
func knownAnswerPlaintext(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

// withRandom replaces crypto/rand.Reader with the bytes of src while f runs.
// It fails if f does not read each byte, so the helper knows that the
// library used exactly these bytes.
func withRandom(t *testing.T, src []byte, f func()) {
	t.Helper()
	r := bytes.NewReader(src)
	saved := rand.Reader
	rand.Reader = r
	defer func() { rand.Reader = saved }()
	f()
	if r.Len() != 0 {
		t.Fatalf("the library read %d of %d random bytes", len(src)-r.Len(), len(src))
	}
}

// fixtureRecipient gives the recipient of the key name in fixtures/age/keys.
func fixtureRecipient(t *testing.T, name string) *age.X25519Recipient {
	t.Helper()
	for _, line := range readLines(t, filepath.Join(fixturesDir, "age", "keys", "recipients.txt")) {
		key, value, _ := strings.Cut(line, " ")
		if key != name {
			continue
		}
		r, err := age.ParseX25519Recipient(value)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	t.Fatalf("no recipient %s", name)
	return nil
}

// headerStanzas gives the stanza lines of an age file: the lines after the
// version line and before the MAC line.
func headerStanzas(t *testing.T, file []byte) []byte {
	t.Helper()
	_, rest, ok := bytes.Cut(file, []byte("\n"))
	if !ok {
		t.Fatal("no version line")
	}
	end := bytes.Index(rest, []byte("\n---"))
	if end < 0 {
		t.Fatal("no MAC line")
	}
	return rest[:end+1]
}

// TestGenerateAgeKnownAnswer writes the known answer of an X25519 wrap and
// of a full age file. The file key, the ephemeral scalar and the payload
// nonce are fixed, so each byte of the output is known.
func TestGenerateAgeKnownAnswer(t *testing.T) {
	out := os.Getenv(knownAnswerOutEnv)
	if out == "" {
		t.Skip("the known answer is committed; " + knownAnswerOutEnv + " is not set")
	}
	if err := makeFixtureOut(out); err != nil {
		t.Fatal(err)
	}
	r := fixtureRecipient(t, knownAnswerKey)
	fileKey := knownAnswerBytes(16, 0x10)
	ephemeral := knownAnswerBytes(32, 0x40)
	nonce := knownAnswerBytes(16, 0xa0)
	plain := knownAnswerPlaintext(knownAnswerPayload)

	var stanzas []*age.Stanza
	withRandom(t, ephemeral, func() {
		var err error
		if stanzas, err = r.Wrap(fileKey); err != nil {
			t.Fatal(err)
		}
	})
	if len(stanzas) != 1 {
		t.Fatalf("Wrap gave %d stanzas, want 1", len(stanzas))
	}

	// age.Encrypt reads the file key, then the ephemeral scalar of the
	// recipient, then the payload nonce.
	var file bytes.Buffer
	random := append(append(append([]byte{}, fileKey...), ephemeral...), nonce...)
	withRandom(t, random, func() {
		w, err := age.Encrypt(&file, r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(plain); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	})

	// The stanza of the header is the stanza of the wrap.
	stanza := headerStanzas(t, file.Bytes())
	s := stanzas[0]
	want := fmt.Sprintf("-> %s %s\n%s\n", s.Type, strings.Join(s.Args, " "), base64.RawStdEncoding.EncodeToString(s.Body))
	if string(stanza) != want {
		t.Fatalf("the header stanza differs from the wrap stanza")
	}

	// Each identity of the file opens it.
	id := ageIdentity(t, materialisedKeys(t), knownAnswerKey)
	dec, err := age.Decrypt(bytes.NewReader(file.Bytes()), id)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(dec)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("the file does not decrypt to the plaintext: %v", err)
	}

	write := func(name string, data []byte) {
		if err := os.WriteFile(filepath.Join(out, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("file.age", file.Bytes())
	write("stanza.txt", stanza)
	write("file-key.hex", []byte(hex.EncodeToString(fileKey)+"\n"))
	write("ephemeral.hex", []byte(hex.EncodeToString(ephemeral)+"\n"))
	write("nonce.hex", []byte(hex.EncodeToString(nonce)+"\n"))
	write("plaintext.sha256", []byte(digestLine(plain)))
	write("keys.txt", []byte(knownAnswerKey+"\n"))
	write("README.md", []byte(knownAnswerReadme()))
}

// materialisedKeys copies fixtures/age/keys to a temporary directory and
// writes the identity files there.
func materialisedKeys(t *testing.T) string {
	t.Helper()
	keys := copyDir(t, filepath.Join(fixturesDir, "age", "keys"))
	materialise(t, keys)
	return keys
}

func knownAnswerReadme() string {
	var b strings.Builder
	b.WriteString("# Age file: " + knownAnswerDir + "\n\n")
	b.WriteString("A known answer of `filippo.io/age` v1.3.1, the library of the Go binary at `develop` @ `" + goCommit + "`.\n")
	b.WriteString("The file key, the ephemeral scalar of the X25519 wrap and the payload nonce are fixed.\n")
	b.WriteString("Thus each byte of the stanza and of the file is known. The recipient is the key `" + knownAnswerKey + "` of `../keys`.\n\n")
	b.WriteString("## How it was produced\n\n")
	b.WriteString("The helper `TestGenerateAgeKnownAnswer` in `test/fixturegen_known_test.go` replaced\n")
	b.WriteString("`crypto/rand.Reader` with the fixed bytes, and checked that the library read each byte:\n\n```\n")
	fmt.Fprintf(&b, "file key: the 16 bytes 0x10, 0x11, ..., 0x1f (file-key.hex)\n")
	fmt.Fprintf(&b, "ephemeral scalar: the 32 bytes 0x40, 0x41, ..., 0x5f (ephemeral.hex)\n")
	fmt.Fprintf(&b, "payload nonce: the 16 bytes 0xa0, 0xa1, ..., 0xaf (nonce.hex)\n")
	fmt.Fprintf(&b, "plaintext: %d bytes, byte i is i %% 251\n", knownAnswerPayload)
	b.WriteString("stanzas := recipient.Wrap(file key), with the ephemeral scalar as the random source\n")
	b.WriteString("w, _ := age.Encrypt(file.age, recipient), with file key || ephemeral scalar || nonce as the random source\n")
	b.WriteString("w.Write(plaintext); w.Close()\n")
	b.WriteString(knownAnswerOutEnv + "=<new dir> go test -count=1 -run TestGenerateAgeKnownAnswer ./test\n")
	b.WriteString("```\n\n")
	b.WriteString("## Files\n\n")
	b.WriteString("- `file.age`: the age file, binary format\n")
	b.WriteString("- `stanza.txt`: the stanza of the wrap, as the header holds it\n")
	b.WriteString("- `file-key.hex`, `ephemeral.hex`, `nonce.hex`: the fixed random bytes, in lowercase hex\n")
	b.WriteString("- `plaintext.sha256`: `<sha256 hex>  <length>` of the plaintext\n")
	b.WriteString("- `keys.txt`: the names of the keys in `../keys` that open the file, one on each line\n\n")
	b.WriteString("## Never regenerate\n\n")
	b.WriteString("Do not regenerate this directory. If a later binary cannot read it, the\n")
	b.WriteString("binary is wrong. `fixtures/README.md` gives the rule.\n")
	return b.String()
}
