package test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rootwarp/envelope/test/fakeplugin"
)

// The plugin encode helper. It ran one time to make fixtures/plugin-encode.
// Do not run it to replace the committed directory: the fixtures are never
// regenerated (fixtures/README.md). TestPluginEncodeVectors makes the same
// vectors on each run and compares them with the committed file.
const (
	// pluginEncodeOutEnv names a new absolute directory. The helper refuses
	// a directory that exists and each directory inside fixtures/.
	pluginEncodeOutEnv = "ENVELOPE_PLUGIN_ENCODE_OUT"

	pluginEncodeDir  = "plugin-encode"
	pluginEncodeFile = "vectors.json"
)

// pluginEncodeVectors is the content of vectors.json.
type pluginEncodeVectors struct {
	// Names gives the result of validPluginName for each name.
	Names []pluginNameVector `json:"names"`
	// Encode gives the output of EncodeIdentity and EncodeRecipient.
	Encode []pluginEncodeVector `json:"encode"`
	// Parse gives the result of ParseIdentity and ParseRecipient.
	Parse []pluginParseVector `json:"parse"`
}

type pluginNameVector struct {
	Name  string `json:"name"`
	Valid bool   `json:"valid"`
}

type pluginEncodeVector struct {
	// Kind is "identity" or "recipient".
	Kind string `json:"kind"`
	Name string `json:"name"`
	// Data is the data in lowercase hex.
	Data string `json:"data"`
	// Encoding is the output. It is empty for a name that is not valid.
	Encoding string `json:"encoding"`
}

type pluginParseVector struct {
	// Kind is "identity" or "recipient".
	Kind  string `json:"kind"`
	Input string `json:"input"`
	// Name and Data are the result if Error is empty.
	Name string `json:"name"`
	Data string `json:"data"`
	// Error is the class of the error: "", "encoding", "not-plugin" or
	// "name".
	Error string `json:"error"`
}

// The names of the vectors. The valid names include the names of 71 and 72
// characters, and of 79 and 80 characters. The human-readable part of the
// identity or of the recipient has 83 or 84 characters for them.
var (
	pluginValidNames = []string{
		"a", "Z", "0", "1", "123", "1a1", "envtest", "EnvTest", "pq",
		"a+b", "a-b", "a.b", "a_b", "-", ".", "env-test", "Mixed.Case_Name-1+2",
		"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-._",
		strings.Repeat("a", 71), strings.Repeat("a", 72),
		strings.Repeat("b", 79), strings.Repeat("b", 80),
	}
	pluginInvalidNames = []string{
		"", " ", "a b", " a", "a ", "a/b", `a\b`, "a:b", "a@b", "a,b", "a~b",
		"a=b", "a*b", "a#b", "~", "!", "a\tb", "a\nb", "a\x00b", "a\x7fb",
		"é", "aKb", "ａ",
	}
)

// pluginEncodeData is the data of the encode vectors of the name envtest.
func pluginEncodeData() [][]byte {
	count := func(n int, mul, add byte) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(i)*mul + add
		}
		return b
	}
	return [][]byte{{}, {0x00}, {0x01}, {0xff}, count(32, 1, 0), count(48, 3, 1), count(100, 7, 3)}
}

// bech32WithHRP gives the bech32 string of data with the checksum of BIP 173
// for each human-readable part. An uppercase part gives an uppercase string.
// The plugin encoders refuse a name that is not valid, so this helper makes
// the strings with other parts. The helper checks it against the encoder of
// the library.
func bech32WithHRP(hrp string, data []byte) string {
	const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	lower := strings.ToLower(hrp)
	var values []byte
	acc, bits := 0, 0
	for _, b := range data {
		acc = (acc<<8 | int(b)) & 0xffff
		bits += 8
		for bits >= 5 {
			bits -= 5
			values = append(values, byte(acc>>bits)&31)
		}
	}
	if bits > 0 {
		values = append(values, byte(acc<<(5-bits))&31)
	}
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	step := func(v byte) {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>i)&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	for i := 0; i < len(lower); i++ {
		step(lower[i] >> 5)
	}
	step(0)
	for i := 0; i < len(lower); i++ {
		step(lower[i] & 31)
	}
	for _, v := range values {
		step(v)
	}
	for i := 0; i < 6; i++ {
		step(0)
	}
	chk ^= 1
	var b strings.Builder
	b.WriteString(lower)
	b.WriteByte('1')
	for _, v := range values {
		b.WriteByte(charset[v])
	}
	for i := 0; i < 6; i++ {
		b.WriteByte(charset[(chk>>(5*(5-i)))&31])
	}
	if lower != hrp {
		return strings.ToUpper(b.String())
	}
	return b.String()
}

// pluginParseClass gives the class of an error of ParseIdentity or
// ParseRecipient.
func pluginParseClass(t *testing.T, err error) string {
	t.Helper()
	if err == nil {
		return ""
	}
	msg := err.Error()
	switch {
	case strings.HasPrefix(msg, "invalid identity encoding: "),
		strings.HasPrefix(msg, "invalid recipient encoding: "):
		return "encoding"
	case strings.HasPrefix(msg, "not a plugin identity: "),
		strings.HasPrefix(msg, "not a plugin recipient: "):
		return "not-plugin"
	case strings.HasPrefix(msg, "invalid plugin name: "):
		return "name"
	}
	t.Fatalf("an error of an unknown class")
	return ""
}

// pluginParse gives the parse vector of input.
func pluginParse(t *testing.T, kind, input string) pluginParseVector {
	t.Helper()
	parse := fakeplugin.ParseIdentity
	if kind == "recipient" {
		parse = fakeplugin.ParseRecipient
	}
	name, data, err := parse(input)
	v := pluginParseVector{Kind: kind, Input: input, Error: pluginParseClass(t, err)}
	if err == nil {
		v.Name = name
		v.Data = hex.EncodeToString(data)
	}
	return v
}

// pluginEncodeVectorSet makes the vectors with filippo.io/age/plugin. The
// result is the same on each run.
func pluginEncodeVectorSet(t *testing.T) pluginEncodeVectors {
	t.Helper()
	var set pluginEncodeVectors
	kinds := []string{"identity", "recipient"}
	encode := func(kind, name string, data []byte) string {
		if kind == "identity" {
			return fakeplugin.EncodeIdentity(name, data)
		}
		return fakeplugin.EncodeRecipient(name, data)
	}

	names := append(append([]string{}, pluginValidNames...), pluginInvalidNames...)
	for _, name := range names {
		valid := fakeplugin.EncodeRecipient(name, nil) != ""
		if valid != (fakeplugin.EncodeIdentity(name, nil) != "") {
			t.Fatalf("the two encoders disagree about the name %q", name)
		}
		set.Names = append(set.Names, pluginNameVector{Name: name, Valid: valid})
	}

	addEncode := func(kind, name string, data []byte) string {
		s := encode(kind, name, data)
		set.Encode = append(set.Encode, pluginEncodeVector{
			Kind: kind, Name: name, Data: hex.EncodeToString(data), Encoding: s,
		})
		return s
	}
	var encodings []pluginEncodeVector
	for _, kind := range kinds {
		for _, name := range names {
			addEncode(kind, name, []byte{0x01})
		}
		for _, data := range pluginEncodeData() {
			addEncode(kind, "envtest", data)
		}
	}
	for _, v := range set.Encode {
		if v.Encoding != "" {
			encodings = append(encodings, v)
		}
	}

	// Each encoding, parsed as its own kind and as the other kind.
	for _, v := range encodings {
		set.Parse = append(set.Parse, pluginParse(t, v.Kind, v.Encoding))
		other := "recipient"
		if v.Kind == "recipient" {
			other = "identity"
		}
		set.Parse = append(set.Parse, pluginParse(t, other, v.Encoding))
	}

	// Changes of one valid identity and one valid recipient.
	data := pluginEncodeData()[4]
	id := fakeplugin.EncodeIdentity("envtest", data)
	rcpt := fakeplugin.EncodeRecipient("envtest", data)
	flip := func(s string) string {
		last := s[len(s)-1]
		repl := "q"
		if last == 'q' || last == 'Q' {
			repl = "p"
		}
		if strings.ToUpper(s) == s {
			repl = strings.ToUpper(repl)
		}
		return s[:len(s)-1] + repl
	}
	sep := strings.LastIndex(id, "1")
	mixedID := id[:sep+1] + strings.ToLower(id[sep+1:sep+2]) + id[sep+2:]
	rsep := strings.LastIndex(rcpt, "1")
	mixedRcpt := rcpt[:rsep+1] + strings.ToUpper(rcpt[rsep+1:rsep+2]) + rcpt[rsep+2:]
	for _, c := range []struct{ kind, input string }{
		{"identity", strings.ToLower(id)},
		{"identity", mixedID},
		{"identity", flip(id)},
		{"identity", id[:len(id)-1]},
		{"identity", id[:sep+1]},
		{"identity", ""},
		{"identity", "AGE-PLUGIN-ENVTEST-"},
		{"recipient", strings.ToUpper(rcpt)},
		{"recipient", mixedRcpt},
		{"recipient", flip(rcpt)},
		{"recipient", rcpt[:len(rcpt)-1]},
		{"recipient", rcpt[:rsep+1]},
		{"recipient", ""},
		{"recipient", "age1envtest"},
	} {
		set.Parse = append(set.Parse, pluginParse(t, c.kind, c.input))
	}

	// The Go decoder reads a Kelvin sign in the data part as the letter k.
	// The data 0x00..0xff gives the first identity with a K in its data
	// part.
	kelvin := ""
	for b := 0; b < 256 && kelvin == ""; b++ {
		s := fakeplugin.EncodeIdentity("envtest", []byte{byte(b), byte(b)})
		at := strings.LastIndex(s, "1")
		if strings.Contains(s[at+1:], "K") {
			kelvin = s[:at+1] + strings.ReplaceAll(s[at+1:], "K", "K")
		}
	}
	if kelvin == "" {
		t.Fatal("no identity with a K in its data part")
	}
	set.Parse = append(set.Parse, pluginParse(t, "identity", kelvin))

	// Other human-readable parts. Check the helper against the library
	// first.
	for _, d := range pluginEncodeData() {
		if bech32WithHRP("age1envtest", d) != fakeplugin.EncodeRecipient("envtest", d) ||
			bech32WithHRP("AGE-PLUGIN-ENVTEST-", d) != fakeplugin.EncodeIdentity("envtest", d) {
			t.Fatal("bech32WithHRP differs from the library encoder")
		}
	}
	custom := []byte{0x01, 0x02, 0x03}
	for _, c := range []struct{ kind, hrp string }{
		{"identity", "AGE-PLUGIN-"},
		{"identity", "AGE-PLUGIN--"},
		{"identity", "AGE-PLUGIN-A/B-"},
		{"identity", "AGE-PLUGIN-A~B-"},
		{"identity", "AGE-PLUGIN-ENVTEST"},
		{"identity", "AGE-PLUGINENVTEST-"},
		{"identity", "AGE-PLUGIN-ENV-TEST-"},
		{"identity", "AGE-OTHER-ENVTEST-"},
		{"identity", "age-plugin-envtest-"},
		{"recipient", "age1"},
		{"recipient", "age1a/b"},
		{"recipient", "age1a~b"},
		{"recipient", "age2envtest"},
		{"recipient", "age"},
		{"recipient", "age1env.test_1+2"},
		{"recipient", "age1-"},
		{"recipient", "AGE1ENVTEST"},
	} {
		v := pluginParse(t, c.kind, bech32WithHRP(c.hrp, custom))
		if v.Error == "encoding" {
			t.Fatalf("the string of the part %q has an encoding error", c.hrp)
		}
		set.Parse = append(set.Parse, v)
	}

	// A native X25519 recipient is not a plugin recipient.
	native := fixtureRecipient(t, "a").String()
	set.Parse = append(set.Parse, pluginParse(t, "recipient", native), pluginParse(t, "identity", native))
	return set
}

// marshalPluginEncodeVectors gives the bytes of vectors.json.
func marshalPluginEncodeVectors(t *testing.T, set pluginEncodeVectors) []byte {
	t.Helper()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(set); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// TestPluginEncodeVectors makes the vectors with the library and compares
// them with fixtures/plugin-encode/vectors.json. A difference means that the
// library changed, or that a person changed the inputs of the helper.
func TestPluginEncodeVectors(t *testing.T) {
	want := marshalPluginEncodeVectors(t, pluginEncodeVectorSet(t))
	got := readFile(t, filepath.Join(fixturesDir, pluginEncodeDir, pluginEncodeFile))
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from the output of filippo.io/age/plugin", pluginEncodeFile)
	}
}

// TestGeneratePluginEncodeVectors writes the encode vectors of
// filippo.io/age/plugin v1.3.1 and their README.
func TestGeneratePluginEncodeVectors(t *testing.T) {
	out := os.Getenv(pluginEncodeOutEnv)
	if out == "" {
		t.Skip("the vectors are committed; " + pluginEncodeOutEnv + " is not set")
	}
	if err := makeFixtureOut(out); err != nil {
		t.Fatal(err)
	}
	vectors := marshalPluginEncodeVectors(t, pluginEncodeVectorSet(t))
	if err := os.WriteFile(filepath.Join(out, pluginEncodeFile), vectors, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "README.md"), []byte(pluginEncodeReadme()), 0o644); err != nil {
		t.Fatal(err)
	}
}

func pluginEncodeReadme() string {
	var b strings.Builder
	b.WriteString("# Plugin encode vectors\n\n")
	b.WriteString("The plugin key strings of `filippo.io/age/plugin` v1.3.1, the library of the Go binary at\n")
	b.WriteString("`develop` @ `" + goCommit + "`. The Rust encoders and parsers of `envelope-age` must give the same\n")
	b.WriteString("bytes and the same results.\n\n")
	b.WriteString("## How it was produced\n\n")
	b.WriteString("The helper `TestGeneratePluginEncodeVectors` in `test/fixturegen_plugin_test.go` called the\n")
	b.WriteString("encoders and the parsers of the library through `test/fakeplugin`:\n\n```\n")
	b.WriteString("names: validPluginName(name), as EncodeRecipient(name, nil) != \"\"\n")
	b.WriteString("encode: EncodeIdentity(name, data) and EncodeRecipient(name, data)\n")
	b.WriteString("parse: ParseIdentity(input) and ParseRecipient(input)\n")
	b.WriteString(pluginEncodeOutEnv + "=<new dir> go test -count=1 -run TestGeneratePluginEncodeVectors ./test\n")
	b.WriteString("```\n\n")
	b.WriteString("`TestPluginEncodeVectors` makes the same vectors on each run and compares them with\n")
	b.WriteString("`" + pluginEncodeFile + "`.\n\n")
	b.WriteString("## Files\n\n")
	b.WriteString("- `" + pluginEncodeFile + "`: three lists.\n")
	b.WriteString("  - `names`: each name, and `valid` for the result of `validPluginName`.\n")
	b.WriteString("  - `encode`: `kind` (`identity` or `recipient`), `name`, `data` in lowercase hex, and the\n")
	b.WriteString("    `encoding`. The encoding is empty for a name that is not valid.\n")
	b.WriteString("  - `parse`: `kind`, `input`, and the result: `name` and `data`, or the `error` class. The\n")
	b.WriteString("    classes are `encoding` (bech32), `not-plugin` (the human-readable part) and `name`.\n\n")
	b.WriteString("The library has no length limit for the human-readable part. The Rust code refuses a part of\n")
	b.WriteString("more than 83 characters. The vectors of the names of 72 and 80 characters show the difference.\n\n")
	b.WriteString("## Never regenerate\n\n")
	b.WriteString("Do not regenerate this directory. If a later binary cannot read it, the\n")
	b.WriteString("binary is wrong. `fixtures/README.md` gives the rule.\n")
	return b.String()
}
