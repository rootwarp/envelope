//go:build envelope_tamper

package test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// tamperSource makes a source set for tamperPayload in a temporary
// directory: shards/ from fixtures/geometry/3-5 and id.txt. The identity
// line is assembled here, never in a tracked file.
func tamperSource(t *testing.T) string {
	t.Helper()
	fixture := filepath.Join(fixturesDir, "geometry", "3-5")
	in := t.TempDir()
	shards := filepath.Join(in, "shards")
	if err := os.Mkdir(shards, 0o700); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(fixture)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		if name == "manifest.age" || strings.HasPrefix(name, "shard-") {
			if err := os.WriteFile(filepath.Join(shards, name), readFile(t, filepath.Join(fixture, name)), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	data := strings.TrimSpace(string(readFile(t, filepath.Join(fixture, bech32Suffix))))
	if err := os.WriteFile(filepath.Join(in, "id.txt"), []byte(identityHRP+"1"+data+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return in
}

// fileSums gives the SHA-256 of each file under root, by relative path.
// The map holds no byte of a file, so a failure cannot print the identity.
func fileSums(t *testing.T, root string) map[string]string {
	t.Helper()
	sums := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(readFile(t, path))
		sums[rel] = hex.EncodeToString(sum[:])
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return sums
}

// The helper writes a new copy and never changes its source. In the copy,
// exactly one shard and the manifest differ, and the Go binary reports the
// payload failure. A second run onto the copy and a source with no manifest
// fail and change nothing.
func TestTamperPayloadWritesAFreshCopy(t *testing.T) {
	in := tamperSource(t)
	before := fileSums(t, in)
	out := filepath.Join(t.TempDir(), "tampered")
	if err := tamperPayload(in, out); err != nil {
		t.Fatal(err)
	}
	if after := fileSums(t, in); !equalSums(before, after) {
		t.Fatal("the helper changed its source")
	}
	copied := fileSums(t, out)
	if len(copied) != 6 {
		t.Fatalf("the copy has %d files, want the manifest and 5 shards", len(copied))
	}
	changed := 0
	for rel, sum := range copied {
		if before[rel] != sum {
			changed++
		}
	}
	if changed != 2 || copied["shards/manifest.age"] == before["shards/manifest.age"] {
		t.Fatalf("%d files changed, want the manifest and one shard", changed)
	}

	cmd := exec.Command(envelopeBinary(t), "verify", "-identity", filepath.Join(in, "id.txt"), "-in", filepath.Join(out, "shards"))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 {
		t.Fatalf("verify of the copy: %v, want exit 1", err)
	}
	for _, line := range []string{"usable 5 of 5, need 3\n", "payload failed\n", "result: unrestorable\n"} {
		if !strings.Contains(stdout.String(), line) {
			t.Fatalf("verify report has no %q", line)
		}
	}
	if !strings.HasPrefix(stderr.String(), "payload: ") {
		t.Fatalf("verify stderr %q, want a payload error", stderr.String())
	}

	// A second run onto the copy fails and does not change it.
	if err := tamperPayload(in, out); err == nil {
		t.Fatal("a second run onto an existing copy succeeded")
	}
	if again := fileSums(t, out); !equalSums(copied, again) {
		t.Fatal("a failed run changed the copy")
	}

	// A source with no manifest fails, makes no copy and leaves no
	// temporary directory.
	if err := os.Remove(filepath.Join(in, "shards", "manifest.age")); err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	missing := filepath.Join(parent, "tampered")
	if err := tamperPayload(in, missing); err == nil {
		t.Fatal("a source with no manifest succeeded")
	}
	if entries, err := os.ReadDir(parent); err != nil || len(entries) != 0 {
		t.Fatalf("a failed run left %d entries (%v)", len(entries), err)
	}
}

func equalSums(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}
