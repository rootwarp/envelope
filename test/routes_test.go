package test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/rootwarp/envelope/test/fakeplugin"
)

// TestFixtureV2NativeEachRecipient restores v2-native with identity a
// alone and with identity b alone. The bundle holds both identities, so a
// restore with bundle.txt does not show if one recipient cannot open the
// set. The Go binary makes each one-identity bundle with
// bind -replace-identity, which keeps the pin and the recipients.
func TestFixtureV2NativeEachRecipient(t *testing.T) {
	for _, name := range []string{"a", "b"} {
		t.Run(name, func(t *testing.T) {
			work := copyDir(t, filepath.Join(fixturesDir, "v2-native"))
			materialise(t, work)
			path := noPluginPath(t)
			bundle := "bundle-" + name + ".txt"
			if err := os.WriteFile(filepath.Join(work, bundle), readFile(t, filepath.Join(work, bundleFile)), 0o600); err != nil {
				t.Fatal(err)
			}
			res := runEnvelope(t, work, path, "bind", "-bundle", bundle, "-replace-identity", name+"."+identitySuffix)
			if res.code != 0 {
				t.Fatalf("bind exit %d, stderr:\n%s", res.code, res.stderr)
			}
			want := append(readFile(t, filepath.Join(work, bundleHead)),
				identityLine(t, filepath.Join(work, name+"."+bech32Suffix))+"\n"...)
			if !bytes.Equal(readFile(t, filepath.Join(work, bundle)), want) {
				t.Fatalf("%s is not bundle.head and the identity line of %s", bundle, name)
			}
			assertRestore(t, work, path, "-identity", bundle)
		})
	}
}

// TestFixturePluginSetThroughPlugin restores v2-plugin-and-native with
// bundle.txt alone, so that only the plugin stub can open the pin and the
// payload. The fake plugin of test/fakeplugin answers. Envelope refuses a
// plugin identity without a terminal, so the Go binary runs under
// script(1), which gives it a pseudo-terminal.
func TestFixturePluginSetThroughPlugin(t *testing.T) {
	script, err := exec.LookPath("script")
	if err != nil {
		t.Fatalf("script(1) is not on PATH: %v", err)
	}
	// Build the binary before Install replaces PATH.
	bin := envelopeBinary(t)
	pluginDir := fakeplugin.Install(t, pluginName)
	work := copyDir(t, filepath.Join(fixturesDir, "v2-plugin-and-native"))
	out := filepath.Join(t.TempDir(), "out.bin")
	args := []string{bin, "restore", "-identity", bundleFile, "-in", ".", "-out", out}
	env := []string{"PATH=" + pluginDir, "HOME=" + work, "SHELL=/bin/sh", "TERM=dumb"}
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "ENVELOPE_FAKEPLUGIN_") {
			env = append(env, kv)
		}
	}
	output, err := runUnderTerminal(t, terminalTimeout, script, work, env, args)
	if err != nil {
		t.Fatalf("restore under script(1): %v\n%s", err, output)
	}
	assertPayload(t, work, out)
	unwraps := 0
	for _, line := range fakeplugin.ProtocolLog(t) {
		if strings.HasPrefix(line, "identity-v1 ") {
			unwraps++
		}
	}
	if unwraps == 0 {
		t.Fatalf("the fake plugin did not unwrap; protocol log %v", fakeplugin.ProtocolLog(t))
	}
}

const (
	// terminalTimeout is the deadline of one command under script(1).
	terminalTimeout = 60 * time.Second
	// terminalWaitDelay is the longest wait for the output pipe after the
	// kill at the deadline.
	terminalWaitDelay = 5 * time.Second
)

// runUnderTerminal runs args under script(1) in dir with env, and gives
// the output of the pseudo-terminal. runWithDeadline gives the deadline.
func runUnderTerminal(t *testing.T, timeout time.Duration, script, dir string, env, args []string) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "linux":
		quoted := make([]string, len(args))
		for i, a := range args {
			quoted[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		cmd = exec.CommandContext(ctx, script, "-q", "-e", "-c", strings.Join(quoted, " "), "/dev/null")
	case "darwin", "freebsd":
		cmd = exec.CommandContext(ctx, script, append([]string{"-q", "/dev/null"}, args...)...)
	default:
		t.Skipf("no script(1) form for %s", runtime.GOOS)
	}
	cmd.Dir = dir
	cmd.Env = env
	return runWithDeadline(ctx, cmd, timeout, terminalWaitDelay)
}

// runWithDeadline runs cmd, which exec.CommandContext made with ctx, and
// gives its stdout and stderr. Stdin stays open, so that script(1) sees no
// early end of file. At the deadline, the context kills the process and
// the error wraps context.DeadlineExceeded. If a child still holds the
// output pipe, the wait stops after waitDelay.
func runWithDeadline(ctx context.Context, cmd *exec.Cmd, timeout, waitDelay time.Duration) ([]byte, error) {
	cmd.WaitDelay = waitDelay
	if _, err := cmd.StdinPipe(); err != nil {
		return nil, err
	}
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	err := cmd.Run()
	if ctx.Err() != nil {
		return output.Bytes(), fmt.Errorf("no exit after %v: %w", timeout, ctx.Err())
	}
	return output.Bytes(), err
}

// assertRestore restores the set in work with the Go binary and compares
// the result with payload.sha256.
func assertRestore(t *testing.T, work, path string, ids ...string) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "out.bin")
	res := runEnvelope(t, work, path, append(append([]string{"restore"}, ids...), "-in", ".", "-out", out)...)
	if res.code != 0 {
		t.Fatalf("restore exit %d, stderr:\n%s", res.code, res.stderr)
	}
	assertPayload(t, work, out)
}

func assertPayload(t *testing.T, work, out string) {
	t.Helper()
	data, err := os.ReadFile(out)
	if errors.Is(err, os.ErrNotExist) {
		t.Fatal("restore wrote no output")
	}
	if err != nil {
		t.Fatal(err)
	}
	wantSum, wantLen := readDigest(t, filepath.Join(work, "payload.sha256"))
	if gotSum, gotLen := digest(data); gotSum != wantSum || gotLen != wantLen {
		t.Fatalf("restore gives %s %d, want %s %d", gotSum, gotLen, wantSum, wantLen)
	}
}

// TestRunUnderTerminalDeadline checks that a command that does not end
// under script(1) stops at the deadline with an error, and that the
// output of the pseudo-terminal before the deadline comes back. A prompt
// on the pseudo-terminal must not wait for the timeout of go test.
func TestRunUnderTerminalDeadline(t *testing.T) {
	script, err := exec.LookPath("script")
	if err != nil {
		t.Fatalf("script(1) is not on PATH: %v", err)
	}
	start := time.Now()
	output, err := runUnderTerminal(t, time.Second, script, t.TempDir(), []string{"PATH=/usr/bin:/bin", "SHELL=/bin/sh"},
		[]string{"/bin/sh", "-c", "echo deadline-marker; exec sleep 30"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("runUnderTerminal = %v, want the deadline error", err)
	}
	if elapsed := time.Since(start); elapsed > 15*time.Second {
		t.Fatalf("runUnderTerminal returned after %v, want about 1s", elapsed)
	}
	if !bytes.Contains(output, []byte("deadline-marker")) {
		t.Fatalf("output %q does not hold the marker that the child printed", output)
	}
}

// TestRunWithDeadlineWaitDelay checks the case where a grandchild keeps
// the output pipe open after the kill at the deadline. The wait for the
// pipe must stop after waitDelay, not when the grandchild ends.
func TestRunWithDeadlineWaitDelay(t *testing.T) {
	const (
		timeout   = 500 * time.Millisecond
		waitDelay = 500 * time.Millisecond
	)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	// The background sleep holds stdout for 5 s after the kill of sh.
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "echo pipe-marker; sleep 5 & exec sleep 30")
	start := time.Now()
	output, err := runWithDeadline(ctx, cmd, timeout, waitDelay)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("runWithDeadline = %v, want the deadline error", err)
	}
	if limit := timeout + waitDelay + 1500*time.Millisecond; elapsed > limit {
		t.Fatalf("runWithDeadline returned after %v, want less than %v", elapsed, limit)
	}
	if !bytes.Contains(output, []byte("pipe-marker")) {
		t.Fatalf("output %q does not hold the marker that the child printed", output)
	}
}
