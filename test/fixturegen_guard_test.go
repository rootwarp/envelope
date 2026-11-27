package test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestMakeFixtureOut(t *testing.T) {
	fixtures, err := filepath.Abs(fixturesDir)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Dir(fixtures)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(fixtures, link); err != nil {
		t.Fatal(err)
	}
	linkToGeometry := filepath.Join(t.TempDir(), "geometry")
	if err := os.Symlink(filepath.Join(fixtures, "geometry"), linkToGeometry); err != nil {
		t.Fatal(err)
	}
	linkToRoot := filepath.Join(t.TempDir(), "root")
	if err := os.Symlink(root, linkToRoot); err != nil {
		t.Fatal(err)
	}
	exists := t.TempDir()
	for _, tt := range []struct {
		name string
		out  string
		ok   bool
	}{
		{"new absolute directory", filepath.Join(t.TempDir(), "out"), true},
		{"relative", "fixtures-out", false},
		{"exists", exists, false},
		{"parent missing", filepath.Join(t.TempDir(), "absent", "out"), false},
		{"fixtures itself", fixtures, false},
		{"inside fixtures", filepath.Join(fixtures, "new"), false},
		{"deep inside fixtures", filepath.Join(fixtures, "geometry", "new"), false},
		{"symlink to fixtures as parent", filepath.Join(link, "new"), false},
		{"symlink to fixtures/geometry as the parent", filepath.Join(linkToGeometry, "new"), false},
		{"symlink to the root, then fixtures", filepath.Join(linkToRoot, "fixtures", "new"), false},
		{"case alias of fixtures", filepath.Join(root, "FIXTURES", "new"), false},
		{"dot-dot back into fixtures", filepath.Join(fixtures, "geometry", "..", "new"), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := makeFixtureOut(tt.out)
			if (err == nil) != tt.ok {
				t.Fatalf("makeFixtureOut(%q) = %v, want ok=%v", tt.out, err, tt.ok)
			}
			if tt.ok {
				if fi, err := os.Stat(tt.out); err != nil || !fi.IsDir() {
					t.Fatalf("%s was not created: %v", tt.out, err)
				}
			}
		})
	}
	for _, p := range []string{filepath.Join(fixtures, "new"), filepath.Join(fixtures, "geometry", "new")} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s exists after a refusal", p)
		}
	}
}

func TestVersionError(t *testing.T) {
	for _, tt := range []struct {
		line string
		ok   bool
	}{
		{"envelope v0.1.1-0.20261111144636-a93f80172b13", true},
		{"envelope v0.1.1-0.20261111144636-a93f80172b13+dirty", false},
		{"envelope v0.1.1-0.20261112000000-0123456789ab", false},
		{"", false},
	} {
		if err := versionError(tt.line); (err == nil) != tt.ok {
			t.Errorf("versionError(%q) = %v, want ok=%v", tt.line, err, tt.ok)
		}
	}
}

func TestCaseArgsError(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
		ok   bool
	}{
		{"restore", []string{"restore", "-identity", "identity.txt", "-in", ".", "-out", "out.bin"}, true},
		{"two identities", []string{"restore", "-identity", "a.txt", "-identity", "b.txt", "-in", ".", "-out", "out.bin"}, true},
		{"verify", []string{"verify", "-identity", "identity.txt", "-in", "."}, false},
		{"split with valid local flags", []string{"split", "-identity", "i.txt", "-in", ".", "-out", "o"}, false},
		{"empty", nil, false},
		{"absolute out", []string{"restore", "-identity", "identity.txt", "-in", ".", "-out", "/tmp/out.bin"}, false},
		{"parent out", []string{"restore", "-identity", "identity.txt", "-in", ".", "-out", "../out.bin"}, false},
		{"absolute in", []string{"restore", "-identity", "identity.txt", "-in", "/", "-out", "out.bin"}, false},
		{"no identity", []string{"restore", "-in", ".", "-out", "out.bin"}, false},
		{"two out", []string{"restore", "-identity", "i.txt", "-in", ".", "-out", "a", "-out", "b"}, false},
		{"other flag", []string{"restore", "-identity", "i.txt", "-in", ".", "-out", "a", "-k", "3"}, false},
		{"no value", []string{"restore", "-identity", "i.txt", "-in", ".", "-out"}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := caseArgsError(tt.args); (err == nil) != tt.ok {
				t.Fatalf("caseArgsError(%q) = %v, want ok=%v", tt.args, err, tt.ok)
			}
		})
	}
}
