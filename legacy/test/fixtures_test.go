package test

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"filippo.io/age"
)

// shardSet is one committed shard set and the identities that restore it.
type shardSet struct {
	dir        string
	k, n       int
	identities []string
}

// shardSets lists each committed shard set: the v1 golden copy, the ten
// geometries, and the three v2 bundles.
var shardSets = []shardSet{
	{"v1-shardset", 3, 5, []string{identitySuffix}},
	{"geometry/1-2", 1, 2, []string{identitySuffix}},
	{"geometry/2-3", 2, 3, []string{identitySuffix}},
	{"geometry/3-5", 3, 5, []string{identitySuffix}},
	{"geometry/4-5", 4, 5, []string{identitySuffix}},
	{"geometry/10-14", 10, 14, []string{identitySuffix}},
	{"geometry/17-20", 17, 20, []string{identitySuffix}},
	{"geometry/100-101", 100, 101, []string{identitySuffix}},
	{"geometry/1-256", 1, 256, []string{identitySuffix}},
	{"geometry/128-256", 128, 256, []string{identitySuffix}},
	{"geometry/255-256", 255, 256, []string{identitySuffix}},
	{"v2-native", 3, 5, []string{bundleFile}},
	{"v2-hybrid", 3, 5, []string{bundleFile}},
	// The plugin is not on PATH. The paper identity opens the pin.
	{"v2-plugin-and-native", 3, 5, []string{bundleFile, "paper." + identitySuffix}},
}

func TestFixtureShardSetsRestore(t *testing.T) {
	if len(shardSets) != 14 {
		t.Fatalf("%d shard sets, want 14", len(shardSets))
	}
	for _, set := range shardSets {
		t.Run(set.dir, func(t *testing.T) {
			work := copyDir(t, filepath.Join(fixturesDir, set.dir))
			materialise(t, work)
			wantSum, wantLen := readDigest(t, filepath.Join(work, "payload.sha256"))
			var ids []string
			for _, id := range set.identities {
				ids = append(ids, "-identity", id)
			}
			path := noPluginPath(t)

			out := filepath.Join(t.TempDir(), "out.bin")
			res := runEnvelope(t, work, path, append(append([]string{"restore"}, ids...), "-in", ".", "-out", out)...)
			if res.code != 0 {
				t.Fatalf("restore exit %d, stderr:\n%s", res.code, res.stderr)
			}
			gotSum, gotLen := digest(readFile(t, out))
			if gotSum != wantSum || gotLen != wantLen {
				t.Fatalf("restore gives %s %d, want %s %d", gotSum, gotLen, wantSum, wantLen)
			}

			res = runEnvelope(t, work, path, append(append([]string{"verify"}, ids...), "-in", ".")...)
			if res.code != 0 {
				t.Fatalf("verify exit %d, stderr:\n%s", res.code, res.stderr)
			}
			report := string(res.stdout)
			head := fmt.Sprintf("manifest ok: k=%d n=%d\n", set.k, set.n)
			tail := fmt.Sprintf("payload ok: %d bytes\nresult: healthy\n", wantLen)
			if !strings.HasPrefix(report, head) || !strings.HasSuffix(report, tail) {
				t.Fatalf("verify report:\n%s\nwant first line %q and the healthy tail", report, head)
			}
		})
	}
}

func TestFixtureGeometryDirs(t *testing.T) {
	var want []string
	for _, set := range shardSets {
		if name, ok := strings.CutPrefix(set.dir, "geometry/"); ok {
			want = append(want, name)
			if name != fmt.Sprintf("%d-%d", set.k, set.n) {
				t.Errorf("%s: the name does not give k=%d n=%d", set.dir, set.k, set.n)
			}
		}
	}
	sort.Strings(want)
	got := listDirs(t, filepath.Join(fixturesDir, "geometry"))
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("geometry directories %v, want %v", got, want)
	}
}

// TestFixtureScalarsMatchIdentities binds the two split forms. For each
// identity.bech32data, the decoded data must equal the bytes of the
// scalar.hex next to it. X25519 clamps the scalar, so a public key check
// alone does not see a change of a clamped bit. The test also requires that
// the public key of scalar.hex is the recipient that the Go binary prints
// for the identity line. The malformed cases have no scalar.hex.
func TestFixtureScalarsMatchIdentities(t *testing.T) {
	ids := findFiles(t, fixturesDir, func(name string) bool {
		return strings.HasSuffix(name, bech32Suffix)
	})
	scalars := 0
	for _, src := range ids {
		p := strings.TrimSuffix(src, bech32Suffix) + scalarSuffix
		if _, err := os.Stat(p); err != nil {
			if !strings.HasPrefix(src, filepath.Join(fixturesDir, "malformed")+string(filepath.Separator)) {
				t.Errorf("%s has no %s", src, scalarSuffix)
			}
			continue
		}
		scalars++
		t.Run(p, func(t *testing.T) {
			raw, err := hex.DecodeString(strings.TrimSpace(string(readFile(t, p))))
			if err != nil || len(raw) != 32 {
				t.Fatalf("%s: want 32 bytes in hex", p)
			}
			defer clear(raw)
			data, err := bech32Bytes(strings.TrimSpace(string(readFile(t, src))))
			if err != nil {
				t.Fatal(err)
			}
			defer clear(data)
			if !bytes.Equal(data, raw) {
				t.Fatalf("%s is not the scalar of %s", p, src)
			}

			prefix := strings.TrimSuffix(filepath.Base(p), scalarSuffix)
			work := t.TempDir()
			if err := os.WriteFile(filepath.Join(work, filepath.Base(src)), readFile(t, src), 0o600); err != nil {
				t.Fatal(err)
			}
			materialise(t, work)
			res := runEnvelope(t, work, noPluginPath(t), "recipient", "-identity", prefix+identitySuffix)
			if res.code != 0 {
				t.Fatalf("recipient exit %d, stderr:\n%s", res.code, res.stderr)
			}
			pub, err := bech32Bytes(strings.TrimSpace(string(res.stdout)))
			if err != nil {
				t.Fatal(err)
			}
			key, err := ecdh.X25519().NewPrivateKey(raw)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(key.PublicKey().Bytes(), pub) {
				t.Fatalf("%s: the public key does not match the recipient of %s", p, filepath.Base(src))
			}
		})
	}
	if scalars < len(shardSets) {
		t.Fatalf("%d scalar.hex files, want at least %d", scalars, len(shardSets))
	}
}

// TestFixtureNoIdentityLine checks each file on disk, also untracked files,
// for the native identity line that scripts/check-discipline.sh refuses.
func TestFixtureNoIdentityLine(t *testing.T) {
	needle := []byte(identityHRP + "1")
	files := findFiles(t, fixturesDir, func(string) bool { return true })
	for _, p := range files {
		if bytes.Contains(readFile(t, p), needle) {
			t.Errorf("%s contains a native identity line", p)
		}
	}
}

func TestFixtureGoldenCopies(t *testing.T) {
	for _, name := range []string{"v1-shardset", "v1-multidir", "seal-plaintext"} {
		t.Run(name, func(t *testing.T) {
			golden := filepath.Join(goldenDir, name)
			fixture := filepath.Join(fixturesDir, name)
			want := fileNames(t, golden)
			got := fileNames(t, fixture)
			if strings.Join(got, " ") != strings.Join(want, " ") {
				t.Fatalf("files %v, want %v (README.md excluded)", got, want)
			}
			for _, f := range want {
				if !bytes.Equal(readFile(t, filepath.Join(fixture, f)), readFile(t, filepath.Join(golden, f))) {
					t.Errorf("%s is not a byte copy of %s", filepath.Join(fixture, f), filepath.Join(golden, f))
				}
			}
		})
	}
}

// fileNames lists the regular files of dir, without README.md, sorted.
func fileNames(t testing.TB, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if e.Type().IsRegular() && e.Name() != "README.md" {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

// Files of a malformed case that give the command and the Go result.
const (
	caseArgs     = "args"
	caseExitCode = "exit-code"
	caseStderr   = "stderr"
)

// malformedCases pins each malformed case. A case that is not on disk,
// or a case on disk that is not here, fails the test.
var malformedCases = []string{
	"age-armored", "age-header-mac-flipped", "age-header-truncated", "age-payload-truncated",
	"age-unknown-stanza", "age-version-v2",
	"bundle-mac-key-id-mismatch", "bundle-no-pin", "bundle-no-recipient", "bundle-pin-corrupt",
	"bundle-too-large", "bundle-unknown-field", "bundle-version-v2",
	"identity-comment-only", "identity-empty", "identity-garbage", "identity-hybrid-corrupt",
	"identity-hybrid-on-v1", "identity-missing", "identity-other-x25519", "identity-plugin-malformed",
	"manifest-digest-flipped", "manifest-json-garbage", "manifest-k-equals-n", "manifest-mac-flipped",
	"manifest-missing", "manifest-not-age", "manifest-other-recipient", "manifest-version-3",
}

func TestFixtureMalformedRefused(t *testing.T) {
	root := filepath.Join(fixturesDir, "malformed")
	if len(malformedCases) != 29 {
		t.Fatalf("%d malformed cases, want 29", len(malformedCases))
	}
	want := append([]string(nil), malformedCases...)
	sort.Strings(want)
	if got := listDirs(t, root); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("malformed directories %v, want %v", got, want)
	}
	for _, name := range malformedCases {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(root, name)
			if err := caseArgsError(readLines(t, filepath.Join(dir, caseArgs))); err != nil {
				t.Fatalf("args: %v", err)
			}
			wantCode, err := strconv.Atoi(strings.TrimSpace(string(readFile(t, filepath.Join(dir, caseExitCode)))))
			if err != nil {
				t.Fatal(err)
			}
			if wantCode == 0 {
				t.Fatal("a malformed case must record a refusal, not exit code 0")
			}
			wantStderr := readFile(t, filepath.Join(dir, caseStderr))
			res := runCase(t, dir)
			if res.code != wantCode {
				t.Errorf("exit code %d, want %d", res.code, wantCode)
			}
			if !bytes.Equal(res.stderr, wantStderr) {
				t.Errorf("stderr:\n%s\nwant:\n%s", res.stderr, wantStderr)
			}
			if len(res.stdout) != 0 {
				t.Errorf("stdout is not empty:\n%s", res.stdout)
			}
		})
	}
}

// caseArgsError refuses the arguments of a malformed case unless they are
// restore with one or more -identity, one -in and one -out, and each value
// is a local relative path. Thus a case cannot write outside its copy.
func caseArgsError(args []string) error {
	if len(args) == 0 || args[0] != "restore" {
		return fmt.Errorf("want the command restore, got %q", args)
	}
	count := map[string]int{}
	for i := 1; i < len(args); i += 2 {
		flag := args[i]
		switch flag {
		case "-identity", "-in", "-out":
		default:
			return fmt.Errorf("flag %q is not -identity, -in or -out", flag)
		}
		if i+1 >= len(args) {
			return fmt.Errorf("flag %s has no value", flag)
		}
		if v := args[i+1]; !filepath.IsLocal(v) {
			return fmt.Errorf("value %q of %s is not a local relative path", v, flag)
		}
		count[flag]++
	}
	if count["-identity"] == 0 || count["-in"] != 1 || count["-out"] != 1 {
		return fmt.Errorf("want one or more -identity, one -in and one -out, got %v", count)
	}
	return nil
}

// runCase copies a malformed case, makes its identity files, and runs the
// arguments in args from the copy, with no plugin on PATH.
func runCase(t testing.TB, dir string) result {
	t.Helper()
	work := copyDir(t, dir)
	materialise(t, work)
	args := readLines(t, filepath.Join(work, caseArgs))
	return runEnvelope(t, work, noPluginPath(t), args...)
}

// ageCases lists the Go-written age files and the payload length of each.
var ageCases = []struct {
	dir    string
	length int64
	keys   []string
}{
	{"x25519-1", 1000, []string{"a"}},
	{"x25519-3", 1000, []string{"a", "b", "c"}},
	{"hybrid-1", 1000, []string{"pq"}},
	{"empty", 0, []string{"a"}},
	{"65536", 65536, []string{"a"}},
	{"65537", 65537, []string{"a"}},
	{"x25519-known", 70000, []string{"a"}},
}

func TestFixtureAgeFilesDecrypt(t *testing.T) {
	root := filepath.Join(fixturesDir, "age")
	keys := copyDir(t, filepath.Join(root, "keys"))
	materialise(t, keys)
	var want []string
	for _, c := range ageCases {
		want = append(want, c.dir)
		t.Run(c.dir, func(t *testing.T) {
			dir := filepath.Join(root, c.dir)
			if got := readLines(t, filepath.Join(dir, "keys.txt")); strings.Join(got, " ") != strings.Join(c.keys, " ") {
				t.Fatalf("keys.txt %v, want %v", got, c.keys)
			}
			wantSum, wantLen := readDigest(t, filepath.Join(dir, "plaintext.sha256"))
			if wantLen != c.length {
				t.Fatalf("plaintext.sha256 length %d, want %d", wantLen, c.length)
			}
			blob := readFile(t, filepath.Join(dir, "file.age"))
			for _, name := range c.keys {
				id := ageIdentity(t, keys, name)
				r, err := age.Decrypt(bytes.NewReader(blob), id)
				if err != nil {
					t.Fatalf("key %s: %v", name, err)
				}
				plain, err := io.ReadAll(r)
				if err != nil {
					t.Fatalf("key %s: %v", name, err)
				}
				if gotSum, gotLen := digest(plain); gotSum != wantSum || gotLen != wantLen {
					t.Fatalf("key %s gives %s %d, want %s %d", name, gotSum, gotLen, wantSum, wantLen)
				}
			}
		})
	}
	sort.Strings(want)
	got := listDirs(t, root)
	got = removeName(got, "keys")
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("age directories %v, want %v", got, want)
	}
}

func ageIdentity(t testing.TB, keys, name string) age.Identity {
	t.Helper()
	ids, err := age.ParseIdentities(bytes.NewReader(readFile(t, filepath.Join(keys, name+"."+identitySuffix))))
	if err != nil || len(ids) != 1 {
		t.Fatalf("key %s: want one identity", name)
	}
	return ids[0]
}

func removeName(names []string, name string) []string {
	out := names[:0]
	for _, n := range names {
		if n != name {
			out = append(out, n)
		}
	}
	return out
}

// TestFixtureReadmes checks that each directory under fixtures/ has a
// README.md that names the Go commit and gives commands in a code block.
func TestFixtureReadmes(t *testing.T) {
	var dirs []string
	err := filepath.WalkDir(fixturesDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			dirs = append(dirs, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range dirs {
		data, err := os.ReadFile(filepath.Join(dir, "README.md"))
		if err != nil {
			t.Errorf("%s: %v", dir, err)
			continue
		}
		if !bytes.Contains(data, []byte("`"+goCommit+"`")) {
			t.Errorf("%s/README.md does not name the Go commit %s", dir, goCommit)
		}
		if !bytes.Contains(data, []byte("\n```\n")) {
			t.Errorf("%s/README.md has no code block with the commands", dir)
		}
	}
}

// findFiles returns the regular files under root whose base name keep
// accepts, sorted.
func findFiles(t testing.TB, root string, keep func(string) bool) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() && keep(d.Name()) {
			out = append(out, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}
