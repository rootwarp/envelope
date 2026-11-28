package test

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"filippo.io/age"
)

// Files in fixtures/vectors/age that are not vectors.
var vectorMeta = map[string]bool{"README.md": true, "LICENSE": true, "SHA256SUMS": true}

// vectorIdentityKey is the header key that replaces "identity" when the
// value is a native identity line. Its value is the bech32 data part.
const vectorIdentityKey = "identity-bech32data"

// TestFixtureVectorsUpstream undoes the identity transform of each age
// vector and compares the result with the upstream SHA-256 in SHA256SUMS.
func TestFixtureVectorsUpstream(t *testing.T) {
	dir := filepath.Join(fixturesDir, "vectors", "age")
	want := map[string]string{}
	for _, line := range readLines(t, filepath.Join(dir, "SHA256SUMS")) {
		sum, name, ok := strings.Cut(line, "  ")
		if !ok || len(sum) != 64 {
			t.Fatalf("SHA256SUMS: bad line %q", line)
		}
		want[name] = sum
	}
	names := vectorNames(t, dir)
	if len(names) != len(want) {
		t.Fatalf("%d vectors, SHA256SUMS lists %d", len(names), len(want))
	}
	for _, name := range names {
		got, _ := digest(upstreamVector(readFile(t, filepath.Join(dir, name))))
		if got != want[name] {
			t.Errorf("%s: upstream digest %s, want %s", name, got, want[name])
		}
	}
}

func vectorNames(t testing.TB, dir string) []string {
	t.Helper()
	var out []string
	for _, name := range fileNames(t, dir) {
		if !vectorMeta[name] {
			out = append(out, name)
		}
	}
	return out
}

// upstreamVector gives the upstream bytes of a committed vector.
func upstreamVector(b []byte) []byte {
	header, body, _ := bytes.Cut(b, []byte("\n\n"))
	lines := strings.Split(string(header), "\n")
	for i, line := range lines {
		if data, ok := strings.CutPrefix(line, vectorIdentityKey+": "); ok {
			lines[i] = "identity: " + identityHRP + "1" + data
		}
	}
	out := []byte(strings.Join(lines, "\n") + "\n\n")
	return append(out, body...)
}

// Classes of an age vector. A class is a set of identities of the reader.
const (
	// classX25519: the X25519 identities of the header.
	classX25519 = "x25519"
	// classHybrid: the hybrid identities of the header.
	classHybrid = "hybrid"
	// classBoth: the X25519 and the hybrid identities of the header.
	classBoth = "both"
)

var vectorClassNames = []string{classX25519, classHybrid, classBoth}

// ageVector is the parsed form of one committed age vector.
type ageVector struct {
	expect     string
	payload    string
	native     []age.Identity
	hybrid     []age.Identity
	passphrase bool
	armored    bool
	file       []byte
}

func parseAgeVector(b []byte) (*ageVector, error) {
	header, file, ok := bytes.Cut(b, []byte("\n\n"))
	if !ok {
		return nil, errors.New("vector has no empty line after the header")
	}
	v := &ageVector{file: file}
	compressed := false
	for _, line := range strings.Split(string(header), "\n") {
		key, value, _ := strings.Cut(line, ": ")
		switch key {
		case "expect":
			v.expect = value
		case "payload":
			v.payload = value
		case vectorIdentityKey:
			id, err := age.ParseX25519Identity(identityHRP + "1" + value)
			if err != nil {
				return nil, errors.New("X25519 identity of the vector does not parse")
			}
			v.native = append(v.native, id)
		case "identity":
			id, err := age.ParseHybridIdentity(value)
			if err != nil {
				return nil, errors.New("hybrid identity of the vector does not parse")
			}
			v.hybrid = append(v.hybrid, id)
		case "passphrase":
			v.passphrase = true
		case "armored":
			v.armored = value == "yes"
		case "compressed":
			if value != "zlib" {
				return nil, errors.New("vector has an unknown compression")
			}
			compressed = true
		}
	}
	if compressed {
		r, err := zlib.NewReader(bytes.NewReader(file))
		if err != nil {
			return nil, err
		}
		if v.file, err = io.ReadAll(r); err != nil {
			return nil, err
		}
	}
	return v, nil
}

// reader gives the identities of the reader of class, and false if the
// class does not apply to the vector:
//
//   - An armored vector applies to no class. Envelope reads no armor.
//   - A vector with X25519 and hybrid identities applies only to classBoth.
//   - A vector with identities of one kind applies to the class of that kind.
//   - A vector with no identity and no passphrase applies to classX25519
//     and classHybrid. The reader then has one new identity of the class.
//   - A vector with only a passphrase applies to no class.
func (v *ageVector) reader(class string) ([]age.Identity, bool) {
	if v.armored {
		return nil, false
	}
	switch {
	case len(v.native) > 0 && len(v.hybrid) > 0:
		return append(append([]age.Identity{}, v.native...), v.hybrid...), class == classBoth
	case len(v.native) > 0:
		return v.native, class == classX25519
	case len(v.hybrid) > 0:
		return v.hybrid, class == classHybrid
	case v.passphrase:
		return nil, false
	}
	var (
		id  age.Identity
		err error
	)
	switch class {
	case classX25519:
		id, err = age.GenerateX25519Identity()
	case classHybrid:
		id, err = age.GenerateHybridIdentity()
	default:
		return nil, false
	}
	if err != nil {
		return nil, false
	}
	return []age.Identity{id}, true
}

// scryptStanza matches a stanza line of type scrypt in an age header.
var scryptStanza = regexp.MustCompile(`(?m)^-> scrypt `)

// outcome gives the result of the Envelope reader for the vector, in the
// words of the "expect" key. The Go library gives the result, with one
// rule of Envelope on top: Envelope refuses each scrypt stanza as a header
// failure (architecture section 4). filippo.io/age v1.3.1 checks that
// scrypt stanzas are alone only when the reader has a passphrase.
func (v *ageVector) outcome(ids []age.Identity) string {
	header, _, _ := bytes.Cut(v.file, []byte("\n--- "))
	if scryptStanza.Match(header) {
		return "header failure"
	}
	r, err := age.Decrypt(bytes.NewReader(v.file), ids...)
	var noMatch *age.NoIdentityMatchError
	switch {
	case err != nil && strings.HasSuffix(err.Error(), "bad header MAC"):
		return "HMAC failure"
	case errors.As(err, &noMatch):
		return "no match"
	case err != nil:
		return "header failure"
	}
	plain, err := io.ReadAll(r)
	sum := sha256.Sum256(plain)
	switch {
	case hex.EncodeToString(sum[:]) != v.payload:
		return "wrong payload"
	case err != nil:
		return "payload failure"
	default:
		return "success"
	}
}

// vectorClasses gives the classes to which a vector applies: the class
// gives a reader, and that reader gets the result in "expect".
func vectorClasses(b []byte) (map[string]bool, error) {
	v, err := parseAgeVector(b)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, class := range vectorClassNames {
		if ids, ok := v.reader(class); ok && v.outcome(ids) == v.expect {
			out[class] = true
		}
	}
	return out, nil
}

var readmeVector = regexp.MustCompile("^- `([a-z0-9_]+)`")

// readmeSection maps a heading of fixtures/vectors/README.md to a class.
func readmeSection(heading string) string {
	switch {
	case strings.Contains(heading, "apply to X25519 keys"):
		return classX25519
	case strings.Contains(heading, "apply to hybrid keys"):
		return classHybrid
	case strings.Contains(heading, "apply to both key types"):
		return classBoth
	}
	return ""
}

// TestFixtureVectorsApplicability checks the lists of fixtures/vectors/README.md
// that close OQ-4. For each listed vector, the reader of the class must get
// the result in "expect", and no other vector may give that.
func TestFixtureVectorsApplicability(t *testing.T) {
	dir := filepath.Join(fixturesDir, "vectors", "age")
	want := map[string][]string{}
	for _, name := range vectorNames(t, dir) {
		classes, err := vectorClasses(readFile(t, filepath.Join(dir, name)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for class, ok := range classes {
			if ok {
				want[class] = append(want[class], name)
			}
		}
	}
	got := map[string][]string{}
	section := ""
	for _, line := range strings.Split(string(readFile(t, filepath.Join(fixturesDir, "vectors", "README.md"))), "\n") {
		switch {
		case strings.HasPrefix(line, "## "):
			section = readmeSection(line)
		case section != "":
			if m := readmeVector.FindStringSubmatch(line); m != nil {
				got[section] = append(got[section], m[1])
			}
		}
	}
	for _, class := range vectorClassNames {
		sort.Strings(want[class])
		sort.Strings(got[class])
		if len(want[class]) == 0 {
			t.Errorf("no vector applies to %s", class)
		}
		if strings.Join(got[class], " ") != strings.Join(want[class], " ") {
			t.Errorf("README list for %s:\n%v\nwant:\n%v", class, got[class], want[class])
		}
	}
}

func TestFixtureHPKEVectors(t *testing.T) {
	dir := filepath.Join(fixturesDir, "vectors", "hpke")
	for _, name := range []string{"hpke-pq.json", "rfc9180.json", "LICENSE"} {
		if len(readFile(t, filepath.Join(dir, name))) == 0 {
			t.Errorf("%s is empty", name)
		}
	}
	if len(readFile(t, filepath.Join(fixturesDir, "vectors", "age", "LICENSE"))) == 0 {
		t.Error("the licence of the age vectors is empty")
	}
}

// TestVectorClassesNeedExpect checks that a class applies only when its
// reader gets the result in "expect". Each case changes the expect key of
// a committed vector in memory.
func TestVectorClassesNeedExpect(t *testing.T) {
	dir := filepath.Join(fixturesDir, "vectors", "age")
	for _, tt := range []struct {
		name, expect, class string
		want                bool
	}{
		{"x25519", "success", classX25519, true},
		{"x25519", "header failure", classX25519, false},
		{"hybrid", "success", classHybrid, true},
		{"hybrid", "no match", classHybrid, false},
		{"hybrid_x25519_arg", "header failure", classBoth, true},
		{"hybrid_x25519_arg", "no match", classBoth, false},
		{"stream_bad_tag", "payload failure", classX25519, true},
		{"stream_bad_tag", "success", classX25519, false},
	} {
		t.Run(tt.name+"/"+tt.expect, func(t *testing.T) {
			b := readFile(t, filepath.Join(dir, tt.name))
			header, body, _ := bytes.Cut(b, []byte("\n\n"))
			var lines []string
			for _, line := range strings.Split(string(header), "\n") {
				if strings.HasPrefix(line, "expect: ") {
					line = "expect: " + tt.expect
				}
				lines = append(lines, line)
			}
			classes, err := vectorClasses(append([]byte(strings.Join(lines, "\n")+"\n\n"), body...))
			if err != nil {
				t.Fatal(err)
			}
			if classes[tt.class] != tt.want {
				t.Fatalf("class %s = %v, want %v", tt.class, classes[tt.class], tt.want)
			}
		})
	}
}
