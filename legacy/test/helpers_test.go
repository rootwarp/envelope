package test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const (
	// repoRoot is the root of the Go module, legacy/. topRoot is the root
	// of the repository, with fixtures/, scripts/ and the Makefile.
	repoRoot    = ".."
	topRoot     = "../.."
	fixturesDir = "../../fixtures"
	goldenDir   = "golden"

	// goCommit is the baseline commit of the Go tree that wrote the fixtures.
	goCommit = "a93f801"

	// identityHRP is the human-readable prefix of a native age identity.
	// The identity line is assembled only in t.TempDir(), never in a
	// tracked file, so this source holds the prefix without the separator.
	identityHRP = "AGE-SECRET-KEY-"

	// binEnv names a prebuilt Go binary. If it is empty, the tests build
	// ./cmd/envelope from this tree.
	binEnv = "ENVELOPE_GO_BIN"
)

// Suffixes of the split identity form and of the files made from it.
const (
	bech32Suffix   = "identity.bech32data"
	scalarSuffix   = "scalar.hex"
	identitySuffix = "identity.txt"
	bundleHead     = "bundle.head"
	bundleIDs      = "bundle.identities"
	bundleSum      = "bundle.sha256"
	bundleFile     = "bundle.txt"
)

var binary struct {
	once sync.Once
	dir  string
	path string
	err  error
}

// envelopeBinary returns the Go binary. It builds the binary one time for
// the package run.
func envelopeBinary(t testing.TB) string {
	t.Helper()
	binary.once.Do(func() {
		if p := os.Getenv(binEnv); p != "" {
			binary.path = p
			return
		}
		binary.dir, binary.err = os.MkdirTemp("", "envelope-fixtures-")
		if binary.err != nil {
			return
		}
		binary.path = filepath.Join(binary.dir, "envelope")
		cmd := exec.Command("go", "build", "-o", binary.path, "./cmd/envelope")
		cmd.Dir = repoRoot
		if out, err := cmd.CombinedOutput(); err != nil {
			binary.err = fmt.Errorf("go build: %w\n%s", err, out)
		}
	})
	if binary.err != nil {
		t.Fatal(binary.err)
	}
	return binary.path
}

func removeBinary() {
	if binary.dir != "" {
		_ = os.RemoveAll(binary.dir)
	}
}

type result struct {
	code   int
	stdout []byte
	stderr []byte
}

// runEnvelope runs the Go binary in dir with a minimal environment. PATH
// is path, so that no age plugin of the host can answer. Stdin is empty
// and is not a terminal.
func runEnvelope(t testing.TB, dir, path string, args ...string) result {
	t.Helper()
	cmd := exec.Command(envelopeBinary(t), args...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + path, "HOME=" + dir}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return result{0, stdout.Bytes(), stderr.Bytes()}
	case errors.As(err, &exit):
		return result{exit.ExitCode(), stdout.Bytes(), stderr.Bytes()}
	default:
		t.Fatalf("run envelope %v: %v", args, err)
		return result{}
	}
}

// noPluginPath returns an empty directory for PATH.
func noPluginPath(t testing.TB) string {
	t.Helper()
	return t.TempDir()
}

// copyDir copies the regular files of src, recursively, into a new
// directory and returns its path.
func copyDir(t testing.TB, src string) string {
	t.Helper()
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", p)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

// treeDigest is the SHA-256 of the path, the mode type and the bytes of
// each entry under root, in lexical order. A missing root gives "absent".
func treeDigest(root string) (string, error) {
	if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
		return "absent", nil
	}
	h := sha256.New()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fmt.Fprintf(h, "%s\x00%v\x00", filepath.ToSlash(p), d.Type())
		if !d.Type().IsRegular() {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(h, f)
		return err
	})
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// materialise writes the identity files and the bundle that the split
// form in dir describes:
//
//   - each <p>identity.bech32data gives <p>identity.txt, mode 0600, with
//     the line identityHRP + "1" + data.
//   - bundle.head and bundle.identities give bundle.txt: the head, then
//     the line of each named split identity, in the listed order. The
//     result must have the digest in bundle.sha256.
func materialise(t testing.TB, dir string) {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(dir, "*"+bech32Suffix))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range names {
		line := identityLine(t, p)
		out := strings.TrimSuffix(p, bech32Suffix) + identitySuffix
		if err := os.WriteFile(out, []byte(line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	head, err := os.ReadFile(filepath.Join(dir, bundleHead))
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	bundle := bytes.NewBuffer(head)
	for _, name := range readLines(t, filepath.Join(dir, bundleIDs)) {
		bundle.WriteString(identityLine(t, filepath.Join(dir, name)))
		bundle.WriteByte('\n')
	}
	wantSum, wantLen := readDigest(t, filepath.Join(dir, bundleSum))
	if gotSum, gotLen := digest(bundle.Bytes()); gotSum != wantSum || gotLen != wantLen {
		t.Fatalf("%s: materialised bundle is %s %d, want %s %d", dir, gotSum, gotLen, wantSum, wantLen)
	}
	if err := os.WriteFile(filepath.Join(dir, bundleFile), bundle.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// identityLine reads one bech32 data part and returns the identity line.
// The data part cannot start with the separator, because the bech32
// charset has no "1".
func identityLine(t testing.TB, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.TrimSpace(string(data))
	if s == "" || strings.ContainsAny(s, "1\n") {
		t.Fatalf("%s: want one bech32 data part", path)
	}
	return identityHRP + "1" + s
}

func readLines(t testing.TB, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func digest(b []byte) (string, int64) {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), int64(len(b))
}

// digestLine is the form of payload.sha256: "<hex>  <length>\n".
func digestLine(b []byte) string {
	sum, n := digest(b)
	return sum + "  " + strconv.FormatInt(n, 10) + "\n"
}

func readDigest(t testing.TB, path string) (string, int64) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum, length, ok := strings.Cut(strings.TrimSuffix(string(data), "\n"), "  ")
	if !ok || len(sum) != 64 {
		t.Fatalf("%s: want '<64 hex>  <length>'", path)
	}
	n, err := strconv.ParseInt(length, 10, 64)
	if err != nil || n < 0 {
		t.Fatalf("%s: bad length %q", path, length)
	}
	return sum, n
}

func readFile(t testing.TB, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// listDirs returns the names of the subdirectories of dir, sorted.
func listDirs(t testing.TB, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

// bech32Bytes decodes the data part of a bech32 string, without the
// six checksum characters, from 5-bit groups to bytes. The age parsers
// check the checksum. This function only gives the payload.
func bech32Bytes(s string) ([]byte, error) {
	s = strings.ToLower(s)
	if i := strings.LastIndexByte(s, '1'); i >= 0 {
		s = s[i+1:]
	}
	if len(s) < 6 {
		return nil, errors.New("bech32 data part is too short")
	}
	s = s[:len(s)-6]
	var (
		acc  uint32
		bits uint
		out  []byte
	)
	for i := 0; i < len(s); i++ {
		v := strings.IndexByte(bech32Charset, s[i])
		if v < 0 {
			return nil, fmt.Errorf("bech32 character %q is not valid", s[i])
		}
		acc = acc<<5 | uint32(v)
		bits += 5
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(acc>>bits))
		}
	}
	if bits >= 5 || acc&(1<<bits-1) != 0 {
		return nil, errors.New("bech32 padding is not valid")
	}
	return out, nil
}
