package test

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"

	"github.com/rootwarp/envelope/test/fakeplugin"
)

// The fixture helper. It ran one time, at the Go commit goCommit, to make
// fixtures/. Do not run it to replace a committed fixture: the fixtures
// are never regenerated (fixtures/README.md).
const (
	// fixtureOutEnv names a new absolute directory. The helper refuses a
	// directory that exists and each directory inside fixtures/.
	fixtureOutEnv = "ENVELOPE_FIXTURE_OUT"

	pluginName = "envfixture"

	cctvModule  = "c2sp.org/CCTV/age"
	cctvVersion = "v0.0.0-20251208015420-e9274a7bdbfd"
	cctvDir     = "c2sp.org/!c!c!t!v/age@" + cctvVersion
	hpkeDir     = "filippo.io/hpke@v0.4.0"
)

// geometries are the (k, n) pairs of the probe of 2026-11-27.
var geometries = [][2]int{
	{1, 2}, {2, 3}, {3, 5}, {4, 5}, {10, 14}, {17, 20}, {100, 101}, {1, 256}, {128, 256}, {255, 256},
}

const (
	geometryPayload = 1237
	v2Payload       = 3000
	malformedLoad   = 100
)

func TestGenerateFixtures(t *testing.T) {
	out := os.Getenv(fixtureOutEnv)
	if out == "" {
		t.Skip("the fixtures are committed; " + fixtureOutEnv + " is not set")
	}
	if err := makeFixtureOut(out); err != nil {
		t.Fatal(err)
	}
	g := &generator{t: t, out: out}
	g.version = g.binaryVersion()
	g.ageKeygen = g.buildAgeKeygen()
	// Read GOMODCACHE before the fake plugin replaces PATH.
	modcache := goEnv(t, "GOMODCACHE")

	g.goldenCopies()
	g.geometry()
	g.v2Native()
	g.v2Hybrid()
	g.v2PluginAndNative()
	g.ageFiles()
	g.malformed()
	g.ageVectors(modcache)
	g.hpkeVectors(modcache)
}

// makeFixtureOut creates the output directory of the helper. It refuses
// a relative path, a parent that does not exist, and a directory that
// exists. It resolves the symbolic links of the parent and refuses each
// parent that is fixtures/ or inside it. The check uses os.SameFile, so a
// case alias of fixtures/ on a case-insensitive file system is refused too.
// os.Mkdir creates only the last element, and it fails if it exists.
func makeFixtureOut(out string) error {
	if !filepath.IsAbs(out) {
		return fmt.Errorf("%s must be an absolute path", fixtureOutEnv)
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(out))
	if err != nil {
		return fmt.Errorf("the parent of %s must exist: %w", out, err)
	}
	fixtures, err := os.Stat(fixturesDir)
	if err != nil {
		return err
	}
	for p := parent; ; p = filepath.Dir(p) {
		fi, err := os.Stat(p)
		if err != nil {
			return err
		}
		if os.SameFile(fi, fixtures) {
			return fmt.Errorf("%s is inside fixtures/: the fixtures are never regenerated", out)
		}
		if filepath.Dir(p) == p {
			break
		}
	}
	if err := os.Mkdir(filepath.Join(parent, filepath.Base(out)), 0o755); err != nil {
		return fmt.Errorf("the helper writes only a new directory: %w", err)
	}
	return nil
}

// versionError refuses a binary that is not from a clean tree at goCommit.
func versionError(line string) error {
	if !strings.HasPrefix(line, "envelope ") || !strings.Contains(line, goCommit) || strings.Contains(line, "dirty") {
		return fmt.Errorf("binary version %q: build it from a clean tree at %s and set %s", line, goCommit, binEnv)
	}
	return nil
}

type generator struct {
	t         *testing.T
	out       string
	version   string
	ageKeygen string
}

// binaryVersion returns the first line of -version. The binary must come
// from a clean tree at goCommit.
func (g *generator) binaryVersion() string {
	res := runEnvelope(g.t, g.t.TempDir(), noPluginPath(g.t), "-version")
	line, _, _ := strings.Cut(string(res.stdout), "\n")
	if res.code != 0 {
		g.t.Fatalf("-version: exit %d", res.code)
	}
	if err := versionError(line); err != nil {
		g.t.Fatal(err)
	}
	return line
}

func (g *generator) buildAgeKeygen() string {
	path := filepath.Join(g.t.TempDir(), "age-keygen")
	cmd := exec.Command("go", "build", "-o", path, "filippo.io/age/cmd/age-keygen")
	cmd.Dir = repoRoot
	if out, err := cmd.CombinedOutput(); err != nil {
		g.t.Fatalf("build age-keygen: %v\n%s", err, out)
	}
	return path
}

// dir makes a directory of the new fixture tree and returns its path.
func (g *generator) dir(rel string) string {
	p := filepath.Join(g.out, rel)
	if err := os.MkdirAll(p, 0o755); err != nil {
		g.t.Fatal(err)
	}
	return p
}

func (g *generator) write(path string, data []byte) {
	if err := os.WriteFile(path, data, 0o644); err != nil {
		g.t.Fatal(err)
	}
}

// session is one scratch directory in which the helper runs commands. The
// log keeps each command for the README.
type session struct {
	g    *generator
	dir  string
	path string
	log  []string
}

func (g *generator) session(path string) *session {
	if path == "" {
		path = noPluginPath(g.t)
	}
	return &session{g: g, dir: g.t.TempDir(), path: path}
}

func (s *session) note(format string, args ...any) {
	s.log = append(s.log, "# "+fmt.Sprintf(format, args...))
}

// run runs the Go binary and returns stdout. It fails on a non-zero exit.
func (s *session) run(args ...string) []byte {
	return s.runShown("envelope "+strings.Join(args, " "), args...)
}

func (s *session) runShown(shown string, args ...string) []byte {
	s.g.t.Helper()
	res := runEnvelope(s.g.t, s.dir, s.path, args...)
	if res.code != 0 {
		s.g.t.Fatalf("%s: exit %d\n%s", shown, res.code, res.stderr)
	}
	s.log = append(s.log, shown)
	return res.stdout
}

func (s *session) file(name string) string { return filepath.Join(s.dir, name) }

func (s *session) read(name string) []byte { return readFile(s.g.t, s.file(name)) }

func (s *session) write(name string, data []byte) {
	if err := os.WriteFile(s.file(name), data, 0o600); err != nil {
		s.g.t.Fatal(err)
	}
}

// payload writes n bytes from crypto/rand to payload.bin.
func (s *session) payload(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		s.g.t.Fatal(err)
	}
	s.write("payload.bin", b)
	s.note("payload.bin: %d bytes from crypto/rand", n)
	return b
}

// keygen makes a native identity with the Go binary and returns its
// recipient, as the Go binary prints it.
func (s *session) keygen(name string) string {
	s.run("keygen", "-out", name)
	return strings.TrimSpace(string(s.run("recipient", "-identity", name)))
}

// hybridKeygen makes a hybrid identity with age-keygen of filippo.io/age
// v1.3.1, because the Go binary makes only X25519 identities. It returns
// the recipient.
func (s *session) hybridKeygen(name string) string {
	s.g.t.Helper()
	cmd := exec.Command(s.g.ageKeygen, "-pq", "-o", name)
	cmd.Dir = s.dir
	if out, err := cmd.CombinedOutput(); err != nil {
		s.g.t.Fatalf("age-keygen -pq: %v\n%s", err, out)
	}
	s.log = append(s.log, "age-keygen -pq -o "+name)
	cmd = exec.Command(s.g.ageKeygen, "-y", name)
	cmd.Dir = s.dir
	out, err := cmd.Output()
	if err != nil {
		s.g.t.Fatalf("age-keygen -y: %v", err)
	}
	return strings.TrimSpace(string(out))
}

// identityLine returns the native identity line of a file that keygen made.
func (s *session) identityLine(name string) string {
	line := strings.TrimSpace(string(s.read(name)))
	if !strings.HasPrefix(line, identityHRP+"1") || strings.Contains(line, "\n") {
		s.g.t.Fatalf("%s: want one native identity line", name)
	}
	return line
}

// exportIdentity writes the split form of a native identity to dst: the
// bech32 data part and the scalar in hex.
func (s *session) exportIdentity(name, dst, prefix string) {
	line := s.identityLine(name)
	scalar, err := bech32Bytes(line)
	if err != nil || len(scalar) != 32 {
		s.g.t.Fatalf("%s: the scalar does not decode", name)
	}
	s.g.write(filepath.Join(dst, prefix+bech32Suffix), []byte(strings.TrimPrefix(line, identityHRP+"1")+"\n"))
	s.g.write(filepath.Join(dst, prefix+scalarSuffix), []byte(hex.EncodeToString(scalar)+"\n"))
	clear(scalar)
}

// exportShards copies the files of the split output directory to dst.
func (s *session) exportShards(set, dst string) {
	entries, err := os.ReadDir(s.file(set))
	if err != nil {
		s.g.t.Fatal(err)
	}
	for _, e := range entries {
		s.g.write(filepath.Join(dst, e.Name()), s.read(filepath.Join(set, e.Name())))
	}
}

// readme is the content of one generated README.md.
type readme struct {
	title string
	about []string
	// produced replaces the default text before the commands. The
	// default says that the Go binary made the directory.
	produced string
	commands []string
	files    [][2]string
}

func (g *generator) writeReadme(dir string, r readme) {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", r.title)
	for _, p := range r.about {
		fmt.Fprintf(&b, "%s\n\n", p)
	}
	b.WriteString("## How it was produced\n\n")
	if r.produced != "" {
		fmt.Fprintf(&b, "%s\n", r.produced)
	} else {
		fmt.Fprintf(&b, "The Go binary built from `develop` @ `%s` made this directory one time.\n", goCommit)
		fmt.Fprintf(&b, "That binary reports `%s`.\n", g.version)
	}
	b.WriteString("The helper `TestGenerateFixtures` in `test/fixturegen_test.go` ran these\n")
	b.WriteString("commands in a scratch directory:\n\n```\n")
	for _, c := range r.commands {
		b.WriteString(c + "\n")
	}
	b.WriteString("```\n\n")
	if len(r.files) > 0 {
		b.WriteString("## Files\n\n")
		for _, f := range r.files {
			fmt.Fprintf(&b, "- `%s`: %s\n", f[0], f[1])
		}
		b.WriteString("\n")
	}
	b.WriteString("## Never regenerate\n\n")
	b.WriteString("Do not regenerate this directory. If a later binary cannot read it, the\n")
	b.WriteString("binary is wrong. `fixtures/README.md` gives the rule.\n")
	g.write(filepath.Join(dir, "README.md"), []byte(b.String()))
}

var splitIdentityFiles = [][2]string{
	{bech32Suffix, "the bech32 data part of the identity line. Tests write `AGE-SECRET-KEY-` + `1` + this data to `identity.txt` in a temporary directory"},
	{scalarSuffix, "the 32-byte X25519 scalar of the same identity, in lowercase hex"},
}

var shardFiles = [][2]string{
	{"manifest.age", "the encrypted manifest"},
	{"shard-NN", "the shards, one file for each index"},
	{"payload.sha256", "`<sha256 hex>  <length>` of the payload. The payload is not committed"},
}

// goldenCopies copies the Go goldens of test/golden byte for byte.
func (g *generator) goldenCopies() {
	origins := map[string]string{
		"v1-shardset": "The v1 regression gate of the Go tree, a `(3, 5)` set with a file identity. " +
			"The Go binary at `58ed8bd` made it. `test/golden/v1-shardset/README.md` gives the commands of that binary.",
		"v1-multidir": "The stdout and the stderr of `verify` at `58ed8bd` over the v1 shard set in three directories " +
			"`a`, `b` and `c`, where `b/manifest.age` is a directory. `TestGoldenV1MultiDirCapture` in " +
			"`internal/pipeline/golden_v1_test.go` gives the layout.",
		"seal-plaintext": "The JSON bodies that `manifest.Seal` encrypts, for v1 and v2, and the body and digests of one split. " +
			"`internal/manifest/seal_plaintext_test.go` and `internal/pipeline/split_capture_test.go` read them.",
	}
	for _, name := range []string{"v1-shardset", "v1-multidir", "seal-plaintext"} {
		src := filepath.Join(goldenDir, name)
		dst := g.dir(name)
		var commands []string
		for _, f := range fileNames(g.t, src) {
			g.write(filepath.Join(dst, f), readFile(g.t, filepath.Join(src, f)))
			commands = append(commands, fmt.Sprintf("cp test/golden/%s/%s fixtures/%s/%s", name, f, name, f))
		}
		g.writeReadme(dst, readme{
			title: "Copy of test/golden/" + name,
			about: []string{
				"This directory is a byte copy of `test/golden/" + name + "`, without its README. " + origins[name],
				"The copy lets the Rust tests read the Go goldens from `fixtures/` only.",
			},
			produced: "The helper copied the files at `develop` @ `" + goCommit + "`. The files are not changed.",
			commands: commands,
		})
	}
}

func (g *generator) geometry() {
	parent := g.dir("geometry")
	var list []string
	for _, kn := range geometries {
		k, n := kn[0], kn[1]
		name := fmt.Sprintf("%d-%d", k, n)
		list = append(list, "- `"+name+"`")
		s := g.session("")
		s.run("keygen", "-out", identitySuffix)
		s.payload(geometryPayload)
		s.run("split", "-identity", identitySuffix, "-in", "payload.bin", "-out", "shards",
			"-k", strconv.Itoa(k), "-n", strconv.Itoa(n))
		dst := g.dir(filepath.Join("geometry", name))
		s.exportIdentity(identitySuffix, dst, "")
		s.exportShards("shards", dst)
		g.write(filepath.Join(dst, "payload.sha256"), []byte(digestLine(s.read("payload.bin"))))
		g.writeReadme(dst, readme{
			title:    fmt.Sprintf("Shard set for (k, n) = (%d, %d)", k, n),
			about:    []string{fmt.Sprintf("A v1 shard set with %d data shards and %d shards in total, made with a file identity.", k, n)},
			commands: s.log,
			files:    append(append([][2]string{}, splitIdentityFiles...), shardFiles...),
		})
	}
	g.writeReadme(parent, readme{
		title: "Shard sets for ten geometries",
		about: []string{
			"Each directory is a v1 shard set for one `(k, n)`, with the name `<k>-<n>`. " +
				"The geometries are the ten of the probe of 2026-11-27. They include the limits `(1, 2)`, `(1, 256)` and `(255, 256)`.",
			strings.Join(list, "\n"),
			fmt.Sprintf("Each payload is %d bytes from crypto/rand. Each directory has a README with its commands.", geometryPayload),
		},
		commands: []string{
			"envelope keygen -out identity.txt",
			"envelope split -identity identity.txt -in payload.bin -out shards -k <k> -n <n>",
		},
	})
}

// exportBundleSplit writes the split form of a bundle whose identity lines
// are the native lines of names, in that order.
func (s *session) exportBundleSplit(bundle, dst string, names, prefixes []string) {
	data := s.read(bundle)
	i := bytes.Index(data, []byte("\n"+identityHRP+"1"))
	if i < 0 {
		s.g.t.Fatalf("%s has no native identity line", bundle)
	}
	head, rest := data[:i+1], data[i+1:]
	var want strings.Builder
	var ids strings.Builder
	for j, name := range names {
		want.WriteString(s.identityLine(name) + "\n")
		ids.WriteString(prefixes[j] + bech32Suffix + "\n")
	}
	if string(rest) != want.String() {
		s.g.t.Fatalf("%s: the identity lines are not the lines of %v", bundle, names)
	}
	s.g.write(filepath.Join(dst, bundleHead), head)
	s.g.write(filepath.Join(dst, bundleIDs), []byte(ids.String()))
	s.g.write(filepath.Join(dst, bundleSum), []byte(digestLine(data)))
}

func (g *generator) v2Native() {
	s := g.session("")
	ra := s.keygen("a." + identitySuffix)
	rb := s.keygen("b." + identitySuffix)
	s.run("bind", "-identity", "a."+identitySuffix, "-identity", "b."+identitySuffix,
		"-recipient", ra, "-recipient", rb, "-out", bundleFile)
	s.payload(v2Payload)
	s.run("split", "-identity", bundleFile, "-in", "payload.bin", "-out", "shards", "-k", "3", "-n", "5")
	dst := g.dir("v2-native")
	s.exportIdentity("a."+identitySuffix, dst, "a.")
	s.exportIdentity("b."+identitySuffix, dst, "b.")
	s.exportBundleSplit(bundleFile, dst, []string{"a." + identitySuffix, "b." + identitySuffix}, []string{"a.", "b."})
	s.exportShards("shards", dst)
	g.write(filepath.Join(dst, "payload.sha256"), []byte(digestLine(s.read("payload.bin"))))
	g.writeReadme(dst, readme{
		title: "v2 shard set of a bundle with two X25519 recipients",
		about: []string{
			"A `(3, 5)` shard set with manifest v2. The bundle records two X25519 recipients, `a` and `b`, and holds the identity lines of both.",
			"The bundle holds native identity lines, so it is in split form. To make `bundle.txt`, write `bundle.head`, " +
				"then one identity line for each file in `bundle.identities`, in that order. The result has the digest in `bundle.sha256`.",
			"Restore: `envelope restore -identity bundle.txt -in . -out out.bin`.",
			"Each identity alone also restores the set. Copy `bundle.txt`, run `envelope bind -bundle <copy> -replace-identity a.identity.txt` " +
				"(or `b.identity.txt`), and restore with the copy. `TestFixtureV2NativeEachRecipient` does this.",
		},
		commands: s.log,
		files: [][2]string{
			{"a.identity.bech32data, a.scalar.hex", "identity `a` in split form"},
			{"b.identity.bech32data, b.scalar.hex", "identity `b` in split form"},
			{bundleHead, "the bundle before its identity lines: the header, the MAC key id, the two recipients and the pin"},
			{bundleIDs, "the split identities of the bundle, in bundle order"},
			{bundleSum, "`<sha256 hex>  <length>` of the bundle file that bind wrote"},
			shardFiles[0], shardFiles[1], shardFiles[2],
		},
	})
}

func (g *generator) v2Hybrid() {
	s := g.session("")
	rpq := s.hybridKeygen("pq." + identitySuffix)
	s.write("pq.recipient.txt", []byte(rpq+"\n"))
	s.note("pq.recipient.txt: the output of age-keygen -y pq.identity.txt")
	s.runShown("envelope bind -identity pq.identity.txt -recipient $(cat pq.recipient.txt) -out bundle.txt",
		"bind", "-identity", "pq."+identitySuffix, "-recipient", rpq, "-out", bundleFile)
	s.payload(v2Payload)
	s.run("split", "-identity", bundleFile, "-in", "payload.bin", "-out", "shards", "-k", "3", "-n", "5")
	dst := g.dir("v2-hybrid")
	for _, f := range []string{"pq." + identitySuffix, "pq.recipient.txt", bundleFile} {
		g.write(filepath.Join(dst, f), s.read(f))
	}
	s.exportShards("shards", dst)
	g.write(filepath.Join(dst, "payload.sha256"), []byte(digestLine(s.read("payload.bin"))))
	g.writeReadme(dst, readme{
		title: "v2 shard set of a bundle with one hybrid recipient",
		about: []string{
			"A `(3, 5)` shard set with manifest v2. The bundle records one hybrid recipient (`age1pq1...`) and holds its hybrid identity line.",
			"A hybrid identity line starts with `AGE-SECRET-KEY-PQ-1`. The identity-line gate of `scripts/check-discipline.sh` " +
				"refuses only the native prefix, so `pq.identity.txt` and `bundle.txt` are committed as written.",
			"The Go binary has no hybrid keygen and `envelope recipient` refuses a hybrid identity. " +
				"`age-keygen` of `filippo.io/age` v1.3.1 made the identity and printed its recipient.",
			"Restore: `envelope restore -identity bundle.txt -in . -out out.bin`.",
		},
		commands: s.log,
		files: [][2]string{
			{"pq.identity.txt", "the hybrid identity file that age-keygen wrote"},
			{"pq.recipient.txt", "the hybrid recipient of that identity"},
			{bundleFile, "the bundle that bind wrote"},
			shardFiles[0], shardFiles[1], shardFiles[2],
		},
	})
}

func (g *generator) v2PluginAndNative() {
	pluginDir := fakeplugin.Install(g.t, pluginName)
	s := g.session(pluginDir)
	stub := fakeplugin.Identity(pluginName, fakeplugin.ModeOK)
	precipient := fakeplugin.Recipient(pluginName, fakeplugin.ModeOK)
	s.note("PATH holds only age-plugin-%s, the fake plugin of test/fakeplugin in mode ModeOK", pluginName)
	s.write("stub.txt", []byte(stub+"\n"))
	s.note("stub.txt: fakeplugin.Identity(%q, fakeplugin.ModeOK)", pluginName)
	rpaper := s.keygen("paper." + identitySuffix)
	s.run("bind", "-identity", "stub.txt", "-recipient", precipient, "-recipient", rpaper, "-out", bundleFile)
	s.write("paper-bundle.txt", s.read(bundleFile))
	s.note("cp bundle.txt paper-bundle.txt")
	s.run("bind", "-bundle", "paper-bundle.txt", "-replace-identity", "paper."+identitySuffix)
	s.payload(v2Payload)
	s.run("split", "-identity", "paper-bundle.txt", "-in", "payload.bin", "-out", "shards", "-k", "3", "-n", "5")
	if fields(s.read(bundleFile)) != fields(s.read("paper-bundle.txt")) {
		g.t.Fatal("replace-identity changed the fields of the bundle")
	}
	dst := g.dir("v2-plugin-and-native")
	g.write(filepath.Join(dst, bundleFile), s.read(bundleFile))
	s.exportIdentity("paper."+identitySuffix, dst, "paper.")
	s.exportShards("shards", dst)
	g.write(filepath.Join(dst, "payload.sha256"), []byte(digestLine(s.read("payload.bin"))))
	g.writeReadme(dst, readme{
		title: "v2 shard set of a bundle with a plugin recipient and an X25519 recipient",
		about: []string{
			"A `(3, 5)` shard set with manifest v2. The bundle holds one identity line, the stub of the fake plugin `" + pluginName +
				"`. It records two recipients: the plugin recipient and the X25519 recipient of the paper identity.",
			"Split refuses a plugin identity when there is no terminal. Thus the helper split with a copy of the bundle in which " +
				"`bind -replace-identity` put the paper identity. That command copies the MAC key id, the recipients and the pin verbatim. " +
				"The shard set is therefore the shard set of `bundle.txt`.",
			"Restore with no plugin on PATH: `envelope restore -identity bundle.txt -identity paper.identity.txt -in . -out out.bin`. " +
				"The plugin identity fails and the paper identity opens the pin.",
			"Restore through the plugin: put `age-plugin-" + pluginName + "` of `test/fakeplugin` on PATH and run " +
				"`envelope restore -identity bundle.txt -in . -out out.bin` on a terminal. Envelope refuses a plugin identity without a terminal. " +
				"`TestFixturePluginSetThroughPlugin` runs the command under script(1), which gives a pseudo-terminal.",
			"The fake plugin wraps the file key with a fixed XOR. This fixture is test material only.",
		},
		commands: s.log,
		files: [][2]string{
			{bundleFile, "the bundle that bind wrote, with the plugin stub"},
			{"paper.identity.bech32data, paper.scalar.hex", "the paper identity in split form"},
			shardFiles[0], shardFiles[1], shardFiles[2],
		},
	})
}

// fields returns the "# envelope-" lines of a bundle.
func fields(bundle []byte) string {
	var out []string
	for _, line := range strings.Split(string(bundle), "\n") {
		if strings.HasPrefix(line, "# envelope-") {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// ageCase is one Go-written age file.
type ageCase struct {
	dir   string
	size  int
	keys  []string
	about string
}

func (g *generator) ageFiles() {
	s := g.session("")
	recipients := map[string]age.Recipient{}
	var recipientLines []string
	keys := g.dir(filepath.Join("age", "keys"))
	for _, name := range []string{"a", "b", "c"} {
		r := s.keygen(name + "." + identitySuffix)
		parsed, err := age.ParseX25519Recipient(r)
		if err != nil {
			g.t.Fatal(err)
		}
		recipients[name] = parsed
		recipientLines = append(recipientLines, name+" "+r)
		s.exportIdentity(name+"."+identitySuffix, keys, name+".")
	}
	rpq := s.hybridKeygen("pq." + identitySuffix)
	parsed, err := age.ParseHybridRecipient(rpq)
	if err != nil {
		g.t.Fatal(err)
	}
	recipients["pq"] = parsed
	recipientLines = append(recipientLines, "pq "+rpq)
	g.write(filepath.Join(keys, "pq."+identitySuffix), s.read("pq."+identitySuffix))
	g.write(filepath.Join(keys, "recipients.txt"), []byte(strings.Join(recipientLines, "\n")+"\n"))
	g.writeReadme(keys, readme{
		title: "Keys of the age files",
		about: []string{
			"The identities to which the files of `fixtures/age` are encrypted. " +
				"`a`, `b` and `c` are X25519 identities from `envelope keygen`, in split form. `pq` is a hybrid identity from `age-keygen -pq`.",
		},
		commands: s.log,
		files: [][2]string{
			{"<name>.identity.bech32data, <name>.scalar.hex", "the X25519 identity `<name>` in split form"},
			{"pq.identity.txt", "the hybrid identity file that age-keygen wrote"},
			{"recipients.txt", "`<name> <recipient>`, one line for each key"},
		},
	})

	cases := []ageCase{
		{"x25519-1", 1000, []string{"a"}, "One X25519 recipient."},
		{"x25519-3", 1000, []string{"a", "b", "c"}, "Three X25519 recipients. Each of the three identities opens the file."},
		{"hybrid-1", 1000, []string{"pq"}, "One hybrid recipient, stanza type `mlkem768x25519`."},
		{"empty", 0, []string{"a"}, "An empty payload: one empty final chunk."},
		{"65536", 65536, []string{"a"}, "A payload of 65,536 bytes: exactly one full final chunk."},
		{"65537", 65537, []string{"a"}, "A payload of 65,537 bytes: one full chunk and a final chunk of one byte."},
	}
	var list []string
	for _, c := range cases {
		list = append(list, "- `"+c.dir+"`: "+c.about)
		plain := make([]byte, c.size)
		if _, err := rand.Read(plain); err != nil {
			g.t.Fatal(err)
		}
		var rs []age.Recipient
		for _, k := range c.keys {
			rs = append(rs, recipients[k])
		}
		var buf bytes.Buffer
		w, err := age.Encrypt(&buf, rs...)
		if err != nil {
			g.t.Fatal(err)
		}
		if _, err := w.Write(plain); err != nil {
			g.t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			g.t.Fatal(err)
		}
		dst := g.dir(filepath.Join("age", c.dir))
		g.write(filepath.Join(dst, "file.age"), buf.Bytes())
		g.write(filepath.Join(dst, "plaintext.sha256"), []byte(digestLine(plain)))
		g.write(filepath.Join(dst, "keys.txt"), []byte(strings.Join(c.keys, "\n")+"\n"))
		g.writeReadme(dst, readme{
			title:    "Age file: " + c.dir,
			about:    []string{c.about + " `filippo.io/age` v1.3.1 wrote the file. The plaintext is not committed."},
			produced: "`age.Encrypt` of `filippo.io/age` v1.3.1 wrote the file in the helper, at `develop` @ `" + goCommit + "`. The Go binary uses the same library.",
			commands: ageCommands(c),
			files: [][2]string{
				{"file.age", "the age file, binary format"},
				{"plaintext.sha256", "`<sha256 hex>  <length>` of the plaintext"},
				{"keys.txt", "the names of the keys in `../keys` that open the file, one on each line"},
			},
		})
	}
	g.writeReadme(g.dir("age"), readme{
		title: "Go-written age files",
		about: []string{
			"Each directory holds one age file that `age.Encrypt` of `filippo.io/age` v1.3.1 wrote, " +
				"the version that the Go binary uses. `keys/` holds the identities.",
			strings.Join(list, "\n"),
		},
		produced: "The helper made each file at `develop` @ `" + goCommit + "`. The Go binary made the X25519 keys.",
		commands: []string{
			"ENVELOPE_GO_BIN=<clean binary> ENVELOPE_FIXTURE_OUT=<new dir> go test -count=1 -run TestGenerateFixtures ./test",
		},
	})
}

func ageCommands(c ageCase) []string {
	return []string{
		fmt.Sprintf("plaintext: %d bytes from crypto/rand", c.size),
		fmt.Sprintf("w, _ := age.Encrypt(file.age, recipients of %s from ../keys/recipients.txt)", strings.Join(c.keys, ", ")),
		"w.Write(plaintext); w.Close()",
	}
}

// malformedBase is the material from which the malformed cases are made.
type malformedBase struct {
	s           *session
	identity    string // the native identity line of the v1 set
	stranger    string // a native identity line that opens nothing
	pqIdentity  []byte // the hybrid identity file
	v1Manifest  []byte
	v1JSON      []byte
	recipient   *age.X25519Recipient
	otherRecip  *age.X25519Recipient
	pqBundle    []byte
	baseCommand []string
}

func (g *generator) malformedBase() *malformedBase {
	s := g.session("")
	rx := s.keygen(identitySuffix)
	rs := s.keygen("stranger." + identitySuffix)
	s.payload(malformedLoad)
	s.run("split", "-identity", identitySuffix, "-in", "payload.bin", "-out", "v1set", "-k", "2", "-n", "3")
	rpq := s.hybridKeygen("pq." + identitySuffix)
	s.write("pq.recipient.txt", []byte(rpq+"\n"))
	s.runShown("envelope bind -identity pq.identity.txt -recipient $(cat pq.recipient.txt) -out pq-bundle.txt",
		"bind", "-identity", "pq."+identitySuffix, "-recipient", rpq, "-out", "pq-bundle.txt")
	s.run("split", "-identity", "pq-bundle.txt", "-in", "payload.bin", "-out", "v2set", "-k", "2", "-n", "3")

	b := &malformedBase{s: s, identity: s.identityLine(identitySuffix), stranger: s.identityLine("stranger." + identitySuffix)}
	b.pqIdentity = s.read("pq." + identitySuffix)
	b.pqBundle = s.read("pq-bundle.txt")
	b.v1Manifest = s.read(filepath.Join("v1set", "manifest.age"))
	id, err := age.ParseX25519Identity(b.identity)
	if err != nil {
		g.t.Fatal(err)
	}
	r, err := age.Decrypt(bytes.NewReader(b.v1Manifest), id)
	if err != nil {
		g.t.Fatal(err)
	}
	if b.v1JSON, err = io.ReadAll(r); err != nil {
		g.t.Fatal(err)
	}
	if b.recipient, err = age.ParseX25519Recipient(rx); err != nil {
		g.t.Fatal(err)
	}
	if b.otherRecip, err = age.ParseX25519Recipient(rs); err != nil {
		g.t.Fatal(err)
	}
	b.baseCommand = s.log
	return b
}

// badCase is one malformed fixture. build writes the inputs to dir.
type badCase struct {
	name  string
	about string
	args  []string
	build func(c *caseWriter)
}

// caseWriter writes the inputs of one malformed case.
type caseWriter struct {
	g    *generator
	b    *malformedBase
	dir  string
	desc []string
}

func (c *caseWriter) file(name string, data []byte) {
	p := filepath.Join(c.dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		c.g.t.Fatal(err)
	}
	c.g.write(p, data)
}

func (c *caseWriter) say(format string, args ...any) {
	c.desc = append(c.desc, fmt.Sprintf(format, args...))
}

// identity writes the split form of the identity line to identity.bech32data.
func (c *caseWriter) identity(line string) {
	c.file(bech32Suffix, []byte(strings.TrimPrefix(line, identityHRP+"1")+"\n"))
}

// set copies a base shard set into the case directory. With a nil
// manifest, the set has no manifest.age.
func (c *caseWriter) set(base string, manifest []byte) {
	for i := 0; i < 3; i++ {
		name := fmt.Sprintf("shard-%02d", i)
		c.file(name, c.b.s.read(filepath.Join(base, name)))
	}
	if manifest != nil {
		c.file("manifest.age", manifest)
	}
}

func (c *caseWriter) encrypt(plain []byte, r age.Recipient) []byte {
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, r)
	if err != nil {
		c.g.t.Fatal(err)
	}
	if _, err := w.Write(plain); err != nil {
		c.g.t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		c.g.t.Fatal(err)
	}
	return buf.Bytes()
}

// v1Manifest writes the v1 set with a changed manifest body, encrypted
// to the identity of the set.
func (c *caseWriter) v1Manifest(old, repl string) {
	if !bytes.Contains(c.b.v1JSON, []byte(old)) {
		c.g.t.Fatalf("manifest body has no %q", old)
	}
	body := bytes.Replace(c.b.v1JSON, []byte(old), []byte(repl), 1)
	c.identity(c.b.identity)
	c.set("v1set", c.encrypt(body, c.b.recipient))
	c.say("manifest body: %s became %s, then age.Encrypt to the recipient of identity.txt", old, repl)
}

// v1Header writes the v1 set with a changed manifest.age.
func (c *caseWriter) v1Header(blob []byte) {
	c.identity(c.b.identity)
	c.set("v1set", blob)
}

// bundle writes the hybrid v2 set and a changed bundle.txt.
func (c *caseWriter) bundle(data []byte) {
	c.file(bundleFile, data)
	c.set("v2set", c.b.s.read(filepath.Join("v2set", "manifest.age")))
}

func (c *caseWriter) bundleLine(prefix, repl string) []byte {
	var out []string
	found := false
	for _, line := range strings.Split(string(c.b.pqBundle), "\n") {
		if strings.HasPrefix(line, prefix) && !found {
			found = true
			if repl == "" {
				continue
			}
			line = repl
		}
		out = append(out, line)
	}
	if !found {
		c.g.t.Fatalf("bundle has no line %q", prefix)
	}
	c.say("bundle.txt: the line that starts with %q became %q", prefix, repl)
	return []byte(strings.Join(out, "\n"))
}

var (
	restoreV1     = []string{"restore", "-identity", identitySuffix, "-in", ".", "-out", "out.bin"}
	restoreBundle = []string{"restore", "-identity", bundleFile, "-in", ".", "-out", "out.bin"}
)

func restoreWith(identity string) []string {
	return []string{"restore", "-identity", identity, "-in", ".", "-out", "out.bin"}
}

// flip changes one base64 or hex character to another character of the
// same alphabet.
func flip(c byte) byte {
	if c == 'A' || c == '0' {
		return c + 1
	}
	if c >= 'a' && c <= 'f' || c >= '1' && c <= '9' {
		return '0'
	}
	return 'A'
}

func flipAfter(b []byte, marker string) []byte {
	i := bytes.Index(b, []byte(marker))
	if i < 0 {
		panic("flipAfter: no marker " + marker)
	}
	out := bytes.Clone(b)
	out[i+len(marker)] = flip(out[i+len(marker)])
	return out
}

// flipBech32After changes the first character after marker to a
// different character of the bech32 charset, so that only the checksum
// fails.
func flipBech32After(b []byte, marker string) []byte {
	i := bytes.Index(b, []byte(marker))
	if i < 0 {
		panic("flipBech32After: no marker " + marker)
	}
	out := bytes.Clone(b)
	j := i + len(marker)
	if out[j] == 'Q' {
		out[j] = 'P'
	} else {
		out[j] = 'Q'
	}
	return out
}

func (g *generator) malformedCases(b *malformedBase) []badCase {
	m := b.v1Manifest
	return []badCase{
		{"manifest-missing", "The shard directory has no manifest.age.", restoreV1, func(c *caseWriter) {
			c.identity(b.identity)
			c.set("v1set", nil)
			c.say("the shards of the v1 set, without manifest.age")
		}},
		{"manifest-not-age", "manifest.age is not an age file.", restoreV1, func(c *caseWriter) {
			c.v1Header([]byte("this is not an age file\n"))
			c.say("manifest.age: the text \"this is not an age file\"")
		}},
		{"manifest-other-recipient", "manifest.age is encrypted to a recipient of a different identity.", restoreV1, func(c *caseWriter) {
			c.v1Header(c.encrypt(b.v1JSON, b.otherRecip))
			c.say("manifest.age: the manifest body, age.Encrypt to the recipient of a different identity")
		}},
		{"manifest-json-garbage", "The manifest body is not JSON.", restoreV1, func(c *caseWriter) {
			c.v1Header(c.encrypt([]byte("this is not json\n"), b.recipient))
			c.say("manifest.age: the text \"this is not json\", age.Encrypt to the recipient of identity.txt")
		}},
		{"manifest-mac-flipped", "One character of the manifest MAC is changed.", restoreV1, func(c *caseWriter) {
			i := bytes.Index(b.v1JSON, []byte(`"mac":"`)) + len(`"mac":"`)
			old := string(b.v1JSON[i : i+1])
			c.v1Manifest(`"mac":"`+old, `"mac":"`+string(flip(old[0])))
		}},
		{"manifest-digest-flipped", "One character of the first shard digest is changed. The MAC no longer matches.", restoreV1, func(c *caseWriter) {
			i := bytes.Index(b.v1JSON, []byte(`"digests":["`)) + len(`"digests":["`)
			old := string(b.v1JSON[i : i+1])
			c.v1Manifest(`"digests":["`+old, `"digests":["`+string(flip(old[0])))
		}},
		{"manifest-version-3", "The manifest version is 3.", restoreV1, func(c *caseWriter) {
			c.v1Manifest(`"version":1,`, `"version":3,`)
		}},
		{"manifest-k-equals-n", "The manifest has k equal to n.", restoreV1, func(c *caseWriter) {
			c.v1Manifest(`"k":2,"n":3,`, `"k":3,"n":3,`)
		}},
		{"age-version-v2", "The version line of the age header is age-encryption.org/v2.", restoreV1, func(c *caseWriter) {
			c.v1Header(bytes.Replace(m, []byte("age-encryption.org/v1"), []byte("age-encryption.org/v2"), 1))
			c.say("manifest.age: age-encryption.org/v1 became age-encryption.org/v2")
		}},
		{"age-header-mac-flipped", "One character of the age header MAC is changed.", restoreV1, func(c *caseWriter) {
			c.v1Header(flipAfter(m, "\n--- "))
			c.say("manifest.age: the first character after \"--- \" changed")
		}},
		{"age-unknown-stanza", "The only stanza has an unknown type.", restoreV1, func(c *caseWriter) {
			c.v1Header(bytes.Replace(m, []byte("-> X25519 "), []byte("-> X25518 "), 1))
			c.say("manifest.age: the stanza type X25519 became X25518")
		}},
		{"age-header-truncated", "manifest.age stops inside the age header.", restoreV1, func(c *caseWriter) {
			c.v1Header(bytes.Clone(m[:40]))
			c.say("manifest.age: the first 40 bytes only")
		}},
		{"age-payload-truncated", "manifest.age stops inside the last payload chunk.", restoreV1, func(c *caseWriter) {
			c.v1Header(bytes.Clone(m[:len(m)-17]))
			c.say("manifest.age: the last 17 bytes removed")
		}},
		{"age-armored", "manifest.age is in the ASCII armor of age.", restoreV1, func(c *caseWriter) {
			var buf bytes.Buffer
			w := armor.NewWriter(&buf)
			if _, err := w.Write(m); err != nil {
				g.t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				g.t.Fatal(err)
			}
			c.v1Header(buf.Bytes())
			c.say("manifest.age: armor.NewWriter of filippo.io/age v1.3.1 over the manifest.age of the set")
		}},
		{"bundle-version-v2", "The bundle header names version v2.", restoreBundle, func(c *caseWriter) {
			c.bundle(c.bundleLine("# envelope-bundle:", "# envelope-bundle: v2"))
		}},
		{"bundle-unknown-field", "The bundle has an unknown envelope field.", restoreBundle, func(c *caseWriter) {
			c.bundle(bytes.Replace(b.pqBundle, []byte("# envelope-pin:"), []byte("# envelope-color: blue\n# envelope-pin:"), 1))
			c.say("bundle.txt: the line \"# envelope-color: blue\" before the pin")
		}},
		{"bundle-no-recipient", "The bundle records no recipient.", restoreBundle, func(c *caseWriter) {
			c.bundle(c.bundleLine("# envelope-recipient:", ""))
		}},
		{"bundle-no-pin", "The bundle has no pin.", restoreBundle, func(c *caseWriter) {
			c.bundle(c.bundleLine("# envelope-pin:", ""))
		}},
		{"bundle-pin-corrupt", "The pin is valid base64 but is not an age file.", restoreBundle, func(c *caseWriter) {
			c.bundle(c.bundleLine("# envelope-pin:", "# envelope-pin: "+base64.StdEncoding.EncodeToString(make([]byte, 64))))
		}},
		{"bundle-mac-key-id-mismatch", "The MAC key id is not the id of the seed in the pin.", restoreBundle, func(c *caseWriter) {
			c.bundle(c.bundleLine("# envelope-mac-key-id:", "# envelope-mac-key-id: "+strings.Repeat("00", 16)))
		}},
		{"bundle-too-large", "The bundle is 65,537 bytes, one byte more than the limit.", restoreBundle, func(c *caseWriter) {
			pad := 65537 - len(b.pqBundle)
			data := append(bytes.Clone(b.pqBundle), bytes.Repeat([]byte("#"), pad-1)...)
			c.bundle(append(data, '\n'))
			c.say("bundle.txt: the valid bundle and one comment line of %d \"#\" characters", pad-1)
		}},
		{"identity-missing", "The identity file does not exist.", restoreWith("absent.txt"), func(c *caseWriter) {
			c.set("v1set", m)
			c.say("no file absent.txt")
		}},
		{"identity-empty", "The identity file is empty.", restoreWith("id.txt"), func(c *caseWriter) {
			c.file("id.txt", nil)
			c.set("v1set", m)
			c.say("id.txt: empty")
		}},
		{"identity-comment-only", "The identity file has only a comment.", restoreWith("id.txt"), func(c *caseWriter) {
			c.file("id.txt", []byte("# created: 2026-11-27T00:00:00Z\n"))
			c.set("v1set", m)
			c.say("id.txt: one comment line")
		}},
		{"identity-garbage", "The identity file has a line that is not an identity.", restoreWith("id.txt"), func(c *caseWriter) {
			c.file("id.txt", []byte("this is not an identity\n"))
			c.set("v1set", m)
			c.say("id.txt: the text \"this is not an identity\"")
		}},
		{"identity-hybrid-corrupt", "One character of a hybrid identity line is changed. The checksum fails.", restoreWith("pq.identity.txt"), func(c *caseWriter) {
			c.file("pq.identity.txt", flipBech32After(b.pqIdentity, identityHRP+"PQ-1"))
			c.set("v1set", m)
			c.say("pq.identity.txt: the first data character of the hybrid identity line changed")
		}},
		{"identity-hybrid-on-v1", "A valid hybrid identity cannot open a v1 set.", restoreWith("pq.identity.txt"), func(c *caseWriter) {
			c.file("pq.identity.txt", b.pqIdentity)
			c.set("v1set", m)
			c.say("pq.identity.txt: the hybrid identity of the v2 base set")
		}},
		{"identity-plugin-malformed", "A plugin identity line has a bad checksum.", restoreWith("id.txt"), func(c *caseWriter) {
			c.file("id.txt", []byte("AGE-PLUGIN-ENVFIXTURE-1QQQQQQQQ\n"))
			c.set("v1set", m)
			c.say("id.txt: AGE-PLUGIN-ENVFIXTURE-1QQQQQQQQ")
		}},
		{"identity-other-x25519", "A valid X25519 identity that is not a recipient of the set.", restoreV1, func(c *caseWriter) {
			c.identity(b.stranger)
			c.set("v1set", m)
			c.say("identity.bech32data: a different X25519 identity from envelope keygen")
		}},
	}
}

func (g *generator) malformed() {
	b := g.malformedBase()
	root := g.dir("malformed")
	var list []string
	for _, bc := range g.malformedCases(b) {
		dir := g.dir(filepath.Join("malformed", bc.name))
		c := &caseWriter{g: g, b: b, dir: dir}
		bc.build(c)
		if err := caseArgsError(bc.args); err != nil {
			g.t.Fatalf("%s: %v", bc.name, err)
		}
		g.write(filepath.Join(dir, caseArgs), []byte(strings.Join(bc.args, "\n")+"\n"))
		res := runCase(g.t, dir)
		if res.code == 0 || len(res.stdout) != 0 {
			g.t.Fatalf("%s: exit %d, stdout %q: want a refusal", bc.name, res.code, res.stdout)
		}
		if bytes.Contains(res.stderr, []byte(identityHRP)) {
			g.t.Fatalf("%s: stderr quotes an identity line", bc.name)
		}
		g.write(filepath.Join(dir, caseExitCode), []byte(strconv.Itoa(res.code)+"\n"))
		g.write(filepath.Join(dir, caseStderr), res.stderr)
		list = append(list, fmt.Sprintf("- `%s`: %s Exit code %d.", bc.name, bc.about, res.code))
		commands := append([]string{"# inputs:"}, prefixed("#   ", c.desc)...)
		commands = append(commands, "envelope "+strings.Join(bc.args, " "))
		g.writeReadme(dir, readme{
			title:    "Malformed: " + bc.name,
			about:    []string{bc.about + " The Go binary refuses it."},
			commands: commands,
			files: [][2]string{
				{caseArgs, "the arguments of the Go binary, one on each line. Run them from a copy of this directory"},
				{caseExitCode, "the exit code of the Go binary"},
				{caseStderr, "the stderr of the Go binary, byte for byte. Stdout was empty"},
			},
		})
	}
	g.writeReadme(root, readme{
		title: "Malformed inputs that the Go binary refuses",
		about: []string{
			"Each directory is one input that the Go binary refuses: a manifest, an age header, a bundle or an identity file. " +
				"The name starts with the kind.",
			"To run a case, copy its directory to a temporary directory. If `identity.bech32data` is present, write " +
				"`identity.txt` from it, as for the shard sets. Then run the Go binary from the copy with the arguments in `args`, " +
				"no plugin on PATH and an empty stdin. The exit code must equal `exit-code` and stderr must equal `stderr`, byte for byte.",
			"The base material is a v1 `(2, 3)` set of a file identity and a v2 `(2, 3)` set of a bundle with one hybrid recipient, " +
				"each of a payload of 100 bytes. The commands below made it. The README of each case gives its change.",
			strings.Join(list, "\n"),
		},
		commands: b.baseCommand,
	})
}

func prefixed(prefix string, lines []string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = prefix + l
	}
	return out
}

func goEnv(t *testing.T, name string) string {
	out, err := exec.Command("go", "env", name).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

func (g *generator) ageVectors(modcache string) {
	src := filepath.Join(modcache, filepath.FromSlash(cctvDir))
	if _, err := os.Stat(src); err != nil {
		cmd := exec.Command("go", "mod", "download", cctvModule+"@"+cctvVersion)
		cmd.Dir = g.t.TempDir()
		if out, err := cmd.CombinedOutput(); err != nil {
			g.t.Fatalf("go mod download: %v\n%s", err, out)
		}
	}
	dst := g.dir(filepath.Join("vectors", "age"))
	names := fileNames(g.t, filepath.Join(src, "testdata"))
	var sums []string
	x25519, hybrid, both := []string{}, []string{}, []string{}
	for _, name := range names {
		up := readFile(g.t, filepath.Join(src, "testdata", name))
		sum, _ := digest(up)
		sums = append(sums, sum+"  "+name)
		committed := committedVector(up)
		if !bytes.Equal(upstreamVector(committed), up) {
			g.t.Fatalf("%s: the identity transform does not reverse", name)
		}
		if bytes.Contains(committed, []byte(identityHRP+"1")) {
			g.t.Fatalf("%s: a native identity line is left", name)
		}
		g.write(filepath.Join(dst, name), committed)
		classes, err := vectorClasses(committed)
		if err != nil {
			g.t.Fatalf("%s: %v", name, err)
		}
		if classes[classBoth] {
			both = append(both, "- `"+name+"`")
		}
		if classes[classX25519] {
			x25519 = append(x25519, "- `"+name+"`")
		}
		if classes[classHybrid] {
			hybrid = append(hybrid, "- `"+name+"`")
		}
	}
	g.write(filepath.Join(dst, "SHA256SUMS"), []byte(strings.Join(sums, "\n")+"\n"))
	upReadme := string(readFile(g.t, filepath.Join(src, "README.md")))
	_, licence, ok := strings.Cut(upReadme, "## License\n\n")
	if !ok {
		g.t.Fatal("the upstream README has no licence section")
	}
	g.write(filepath.Join(dst, "LICENSE"), []byte(licence))
	g.writeReadme(dst, readme{
		title: "Public age test vectors (C2SP CCTV)",
		about: []string{
			"The test vectors of the age format from `" + cctvModule + "` " + cctvVersion +
				" (https://github.com/C2SP/CCTV, commit e9274a7, directory `age/testdata`). " +
				"`filippo.io/age` v1.3.1 tests against this version in `testkit_test.go`.",
			"`LICENSE` is the licence section of the upstream README: 0BSD, CC0 1.0 or the Unlicense. " +
				"The tree takes the vectors under 0BSD.",
			"**One change from upstream.** A native identity line cannot be in a tracked file. Thus, in the header of each " +
				"vector, the native identity line `identity: AGE-SECRET-KEY-` + `1<data>` is `" + vectorIdentityKey + ": <data>`. " +
				"No other byte changes. To get the upstream file, change that line back. `SHA256SUMS` has the SHA-256 of each upstream file. " +
				"Hybrid identity lines (`AGE-SECRET-KEY-PQ-1`) are not changed.",
			"`README.md`, `LICENSE` and `SHA256SUMS` are not vectors. `fixtures/vectors/README.md` lists the vectors that apply to X25519 and to hybrid keys.",
		},
		produced: "The helper copied the files at `develop` @ `" + goCommit + "`.",
		commands: []string{
			"go mod download " + cctvModule + "@" + cctvVersion,
			"cp $(go env GOMODCACHE)/" + cctvDir + "/testdata/* fixtures/vectors/age/",
			"# then the identity transform above, in committedVector of test/fixturegen_test.go",
		},
	})
	g.vectorsReadme(len(names), x25519, hybrid, both)
}

// committedVector moves each native identity of the header to the key
// vectorIdentityKey, with only the bech32 data part as the value.
func committedVector(up []byte) []byte {
	header, body, _ := bytes.Cut(up, []byte("\n\n"))
	lines := strings.Split(string(header), "\n")
	for i, line := range lines {
		if data, ok := strings.CutPrefix(line, "identity: "+identityHRP+"1"); ok {
			lines[i] = vectorIdentityKey + ": " + data
		}
	}
	out := []byte(strings.Join(lines, "\n") + "\n\n")
	return append(out, body...)
}

func (g *generator) hpkeVectors(modcache string) {
	src := filepath.Join(modcache, filepath.FromSlash(hpkeDir))
	dst := g.dir(filepath.Join("vectors", "hpke"))
	for _, f := range []string{"testdata/hpke-pq.json", "testdata/rfc9180.json", "LICENSE"} {
		g.write(filepath.Join(dst, filepath.Base(f)), readFile(g.t, filepath.Join(src, filepath.FromSlash(f))))
	}
	g.writeReadme(dst, readme{
		title: "HPKE test vectors",
		about: []string{
			"`hpke-pq.json` and `rfc9180.json` from the module `filippo.io/hpke` v0.4.0, directory `testdata`. " +
				"`filippo.io/age` v1.3.1 uses that module for its hybrid recipient. " +
				"`rfc9180.json` is a subset of the test vectors of RFC 9180. `hpke-pq.json` has the vectors of the hybrid KEMs of draft-ietf-hpke-pq.",
			"`LICENSE` is the licence file of `filippo.io/hpke` v0.4.0 (BSD-3-Clause).",
			"`fixtures/vectors/README.md` gives the vectors that apply to Envelope.",
		},
		produced: "The helper copied the files at `develop` @ `" + goCommit + "`.",
		commands: []string{
			"cp $(go env GOMODCACHE)/" + hpkeDir + "/testdata/hpke-pq.json fixtures/vectors/hpke/",
			"cp $(go env GOMODCACHE)/" + hpkeDir + "/testdata/rfc9180.json fixtures/vectors/hpke/",
			"cp $(go env GOMODCACHE)/" + hpkeDir + "/LICENSE fixtures/vectors/hpke/",
		},
	})
}

func (g *generator) vectorsReadme(total int, x25519, hybrid, both []string) {
	sort.Strings(x25519)
	sort.Strings(hybrid)
	sort.Strings(both)
	var b strings.Builder
	b.WriteString("# Public test vectors\n\n")
	b.WriteString("This directory holds public test vectors, each with its licence file. It closes the open question\n")
	b.WriteString("OQ-4 of the PRD of the Rust port: which public age vectors apply to X25519 and to hybrid keys, and\n")
	b.WriteString("under which licence the tree can hold them.\n\n")
	b.WriteString("- `age/`: the C2SP CCTV age vectors, 0BSD. `age/README.md` gives the one change from upstream.\n")
	b.WriteString("- `hpke/`: `hpke-pq.json` and `rfc9180.json` of `filippo.io/hpke` v0.4.0, BSD-3-Clause.\n\n")
	b.WriteString("## How the lists were made\n\n")
	fmt.Fprintf(&b, "The tree holds %d age vectors at `develop` @ `%s`. Envelope reads the binary age format with\n", total, goCommit)
	b.WriteString("X25519 and hybrid identities. It reads no ASCII armor and no passphrase, and it refuses each scrypt\n")
	b.WriteString("stanza as a header failure (architecture section 4).\n\n")
	b.WriteString("Each list names the identities that the reader uses. The reader uses only those identities:\n\n")
	b.WriteString("1. X25519 list: each `" + vectorIdentityKey + "` identity of the header, and no hybrid identity.\n")
	b.WriteString("2. Hybrid list: each hybrid identity (`AGE-SECRET-KEY-PQ-1`) of the header, and no X25519 identity.\n")
	b.WriteString("3. Both-types list: each X25519 and each hybrid identity of the header.\n")
	b.WriteString("4. A vector with no identity and no passphrase is in the X25519 list and in the hybrid list. The\n")
	b.WriteString("   reader then has one new identity of that type.\n")
	b.WriteString("5. A vector with `armored: yes`, or with only `passphrase` keys, is in no list.\n\n")
	b.WriteString("With that reader, each listed vector must give the result in its `expect` key. A vector is in a list\n")
	b.WriteString("only if `filippo.io/age` v1.3.1 with that reader gives `expect`, with the scrypt rule of Envelope on top.\n")
	b.WriteString("`TestFixtureVectorsApplicability` in `test/vectors_test.go` computes the lists in this way and compares\n")
	b.WriteString("them with this file.\n\n")
	b.WriteString("```\n")
	b.WriteString("go test -run 'TestFixtureVectors' ./test\n")
	b.WriteString("```\n\n")
	b.WriteString("Two vectors need a note:\n\n")
	b.WriteString("- `hybrid_x25519_arg` has an X25519 identity and a hybrid identity. With the hybrid identity only, the\n")
	b.WriteString("  result is `no match`, not `header failure`. With the X25519 identity only, or with both, the result\n")
	b.WriteString("  is `header failure`. The vector is only in the both-types list.\n")
	b.WriteString("- `scrypt_and_x25519` has an X25519 identity and a passphrase. `filippo.io/age` v1.3.1 checks that an\n")
	b.WriteString("  scrypt stanza is alone only when the reader has a passphrase. With the X25519 identity only, the Go\n")
	b.WriteString("  library gives `no match`. The Envelope reader refuses the scrypt stanza before it tries an identity,\n")
	b.WriteString("  and gets `header failure`, the result in `expect`. Thus the vector is in the X25519 list.\n\n")
	lists := []struct {
		heading, reader string
		names           []string
	}{
		{"Age vectors that apply to X25519 keys", "Reader: the X25519 identities of the header.", x25519},
		{"Age vectors that apply to hybrid keys", "Reader: the hybrid identities of the header.", hybrid},
		{"Age vectors that apply to both key types", "Reader: the X25519 and the hybrid identities of the header.", both},
	}
	for _, l := range lists {
		fmt.Fprintf(&b, "## %s (%d)\n\n%s\n\n", l.heading, len(l.names), l.reader)
		b.WriteString(strings.Join(l.names, "\n") + "\n\n")
	}
	b.WriteString("## Age vectors that do not apply\n\n")
	b.WriteString("The `armor_*` vectors and the `scrypt*` vectors that have only a passphrase.\n\n")
	b.WriteString("## HPKE vectors that apply\n\n")
	b.WriteString("X25519 recipients use no HPKE, so no HPKE vector applies to them. The hybrid recipient uses HPKE base mode\n")
	b.WriteString("with KEM `0x647a` (MLKEM768-X25519), KDF `0x0001` (HKDF-SHA256) and AEAD `0x0003` (ChaCha20-Poly1305).\n\n")
	b.WriteString("- `hpke/hpke-pq.json`: the entry with `mode` 0, `kem_id` 25722 (`0x647a`), `kdf_id` 1 and `aead_id` 3.\n")
	b.WriteString("  It is the full suite of the age hybrid recipient. The other entries use other KEMs or KDFs.\n")
	b.WriteString("- `hpke/rfc9180.json`: the entry with `mode` 0, `kem_id` 32 (DHKEM X25519), `kdf_id` 1 and `aead_id` 3.\n")
	b.WriteString("  Its KEM is not the age KEM, but its key schedule, nonces and AEAD are the ones of the age suite.\n")
	g.write(filepath.Join(g.dir("vectors"), "README.md"), []byte(b.String()))
}
