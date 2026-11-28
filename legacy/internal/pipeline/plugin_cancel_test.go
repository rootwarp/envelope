package pipeline

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/rootwarp/envelope/internal/key"
	"github.com/rootwarp/envelope/test/fakeplugin"
)

type cancelReadTerm struct {
	cancel context.CancelFunc
	reads  int
}

func (t *cancelReadTerm) Notify(string) {}

func (t *cancelReadTerm) ReadLine(string, bool) (string, error) {
	t.reads++
	if t.reads == 1 {
		t.cancel()
		return "", context.Canceled
	}
	return fakeplugin.PIN, nil
}

func (t *cancelReadTerm) Close() error { panic("borrowed terminal Close called") }

func TestRestoreCancelledPromptStopsPluginWalk(t *testing.T) {
	skipWindows(t)
	name := "envtest"
	fakeplugin.Install(t, name)
	restore, _ := splitFixture(t)
	bundle := filepath.Join(t.TempDir(), "bundle.txt")
	if _, err := Bind(context.Background(), BindOptions{
		Mode: BindCreate,
		IdentityPaths: []string{
			writePluginStub(t, name, fakeplugin.ModePIN),
			writePluginStub(t, name, fakeplugin.ModePIN),
		},
		Recipients: []string{fakeplugin.Recipient(name, fakeplugin.ModeOK)},
		OutPath:    bundle,
		Terminal:   stubTerm{},
	}, io.Discard); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	term := &cancelReadTerm{cancel: cancel}
	restore.IdentityPaths = []string{bundle}
	restore.OutPath = filepath.Join(t.TempDir(), "out.bin")
	restore.Terminal = term

	n := observeRun(t, &restore.deps)
	_, err := Restore(ctx, restore, io.Discard)
	if err == nil {
		t.Fatal("err = nil, want cancel")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("errors.Is(., context.Canceled) = false: %v", err)
	}
	if *n != 1 {
		t.Fatalf("interactions = %d, want 1", *n)
	}
	if term.reads != 1 {
		t.Fatalf("prompts = %d, want 1", term.reads)
	}
	assertNoOutOrPartial(t, restore.OutPath)
}

func TestSplitCancelledPromptStopsPluginWalk(t *testing.T) {
	skipWindows(t)
	name := "envtest"
	fakeplugin.Install(t, name)
	bundle := filepath.Join(t.TempDir(), "bundle.txt")
	if _, err := Bind(context.Background(), BindOptions{
		Mode: BindCreate,
		IdentityPaths: []string{
			writePluginStub(t, name, fakeplugin.ModePIN),
			writePluginStub(t, name, fakeplugin.ModePIN),
		},
		Recipients: []string{fakeplugin.Recipient(name, fakeplugin.ModeOK)},
		OutPath:    bundle,
		Terminal:   stubTerm{},
	}, io.Discard); err != nil {
		t.Fatal(err)
	}
	in := filepath.Join(t.TempDir(), "in.bin")
	if err := os.WriteFile(in, []byte("cancel-walk"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	term := &cancelReadTerm{cancel: cancel}
	out := t.TempDir()
	opts := SplitOptions{
		IdentityPath: bundle,
		InPath:       in,
		OutDir:       out,
		K:            3,
		N:            5,
		Terminal:     term,
	}
	n := observeSplitSet(t, &opts)
	_, err := Split(ctx, opts, io.Discard)
	if err == nil {
		t.Fatal("err = nil, want cancel")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("errors.Is(., context.Canceled) = false: %v", err)
	}
	if *n != 1 {
		t.Fatalf("interactions = %d, want 1", *n)
	}
	if term.reads != 1 {
		t.Fatalf("prompts = %d, want 1", term.reads)
	}
}

func TestBindCancelledPromptStopsPluginWalk(t *testing.T) {
	skipWindows(t)
	name := "envtest"
	fakeplugin.Install(t, name)
	bundle := filepath.Join(t.TempDir(), "bundle.txt")
	if _, err := Bind(context.Background(), BindOptions{
		Mode: BindCreate,
		IdentityPaths: []string{
			writePluginStub(t, name, fakeplugin.ModePIN),
			writePluginStub(t, name, fakeplugin.ModePIN),
		},
		Recipients: []string{fakeplugin.Recipient(name, fakeplugin.ModeOK)},
		OutPath:    bundle,
		Terminal:   stubTerm{},
	}, io.Discard); err != nil {
		t.Fatal(err)
	}
	_, rec := mustNativeID(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	term := &cancelReadTerm{cancel: cancel}
	before := len(fakeplugin.Invocations(t))
	_, err := Bind(ctx, BindOptions{
		Mode:       BindAddRecipient,
		BundlePath: bundle,
		Recipients: []string{rec},
		Terminal:   term,
	}, io.Discard)
	if err == nil {
		t.Fatal("err = nil, want cancel")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("errors.Is(., context.Canceled) = false: %v", err)
	}
	if got := len(fakeplugin.Invocations(t)) - before; got != 1 {
		t.Fatalf("plugin invocations = %d, want 1", got)
	}
	if term.reads != 1 {
		t.Fatalf("prompts = %d, want 1", term.reads)
	}
}

func TestProgrammaticCancelRefusedBeforePlugin(t *testing.T) {
	skipWindows(t)
	// Unwrap polls no context: a deadline cannot interrupt a blocked plugin
	// read. The run is refused before any identity-side plugin starts rather
	// than starting one and hoping a cancel unblocks it.
	name := "envtest"
	fakeplugin.Install(t, name)

	noTerm := deps{openTerminal: func() (Terminal, error) {
		return nil, key.ErrNoTerminal
	}}

	t.Run("restore", func(t *testing.T) {
		restore, _ := splitFixture(t)
		restore.IdentityPaths = []string{writePluginIdentity(t, name, fakeplugin.ModePIN)}
		restore.OutPath = filepath.Join(t.TempDir(), "out.bin")
		restore.Terminal = nil
		restore.deps = noTerm

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		errc := make(chan error, 1)
		go func() {
			_, err := Restore(ctx, restore, io.Discard)
			errc <- err
		}()
		select {
		case err := <-errc:
			if !errors.Is(err, ErrNoPinTerminal) {
				t.Fatalf("errors.Is(., ErrNoPinTerminal) = false: %v", err)
			}
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				t.Fatalf("cancelled instead of refusing up front: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Restore did not refuse before a plugin could block; programmatic cancel cannot unblock Unwrap")
		}
		assertNoOutOrPartial(t, restore.OutPath)
		if n := len(fakeplugin.Invocations(t)); n != 0 {
			t.Fatalf("plugin invocations = %d, want 0", n)
		}
	})

	t.Run("split", func(t *testing.T) {
		stub := writePluginStub(t, name, fakeplugin.ModePIN)
		rec := fakeplugin.Recipient(name, fakeplugin.ModeOK)
		bundle := filepath.Join(t.TempDir(), "bundle.txt")
		if _, err := Bind(context.Background(), BindOptions{
			Mode:          BindCreate,
			IdentityPaths: []string{stub},
			Recipients:    []string{rec},
			OutPath:       bundle,
			Terminal:      stubTerm{},
		}, io.Discard); err != nil {
			t.Fatal(err)
		}
		in := filepath.Join(t.TempDir(), "in.bin")
		if err := os.WriteFile(in, []byte("cancel-limit"), 0o600); err != nil {
			t.Fatal(err)
		}
		out := t.TempDir()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		errc := make(chan error, 1)
		go func() {
			_, err := Split(ctx, SplitOptions{
				IdentityPath: bundle,
				InPath:       in,
				OutDir:       out,
				K:            3,
				N:            5,
				deps:         noTerm,
			}, io.Discard)
			errc <- err
		}()
		select {
		case err := <-errc:
			if !errors.Is(err, ErrNoPinTerminal) {
				t.Fatalf("errors.Is(., ErrNoPinTerminal) = false: %v", err)
			}
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				t.Fatalf("cancelled instead of refusing up front: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Split did not refuse the pin unwrap; programmatic cancel cannot unblock Unwrap")
		}
		assertNoShardOrManifest(t, out)
		assertNoPartialIn(t, out)
	})
}

func TestSplitPinFailureRemovesOnlyItsOwnFiles(t *testing.T) {
	skipWindows(t)
	name := "envtest"
	fakeplugin.Install(t, name)
	stub := writePluginStub(t, name, fakeplugin.ModeFatal)
	rec := fakeplugin.Recipient(name, fakeplugin.ModeOK)
	bundle := filepath.Join(t.TempDir(), "bundle.txt")
	if _, err := Bind(context.Background(), BindOptions{
		Mode:          BindCreate,
		IdentityPaths: []string{stub},
		Recipients:    []string{rec},
		OutPath:       bundle,
		Terminal:      stubTerm{},
	}, io.Discard); err != nil {
		t.Fatal(err)
	}

	in := filepath.Join(t.TempDir(), "in.bin")
	if err := os.WriteFile(in, []byte("pin-cleanup"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	// Pin unwrap runs before any shard is written, so these files are not
	// this run's. Abort must leave them and remove anything the run created.
	foreign := []string{shardFileName(0), "manifest.age", "manifest.age.tmp"}

	_, err := Split(context.Background(), SplitOptions{
		IdentityPath: bundle,
		InPath:       in,
		OutDir:       out,
		K:            3,
		N:            5,
		Terminal:     stubTerm{},
		deps: deps{atCiphertext: func([]byte) {
			for _, name := range foreign {
				if err := os.WriteFile(filepath.Join(out, name), []byte("x"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
		}},
	}, io.Discard)
	if err == nil {
		t.Fatal("err = nil, want pin-unwrap failure")
	}
	entries, err := os.ReadDir(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(foreign) {
		t.Fatalf("out has %d entries, want %d", len(entries), len(foreign))
	}
	for _, name := range foreign {
		got, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if string(got) != "x" {
			t.Fatalf("%s = %q, want injected contents", name, got)
		}
	}
}

func TestNoDetachedPluginProcessGroup(t *testing.T) {
	// Behavioural sibling of D12: the literals must not appear as contiguous
	// text anywhere in the tree. Concatenated here so the grep gate stays green.
	needles := []string{"Sys" + "ProcAttr", "Set" + "pgid"}
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			switch info.Name() {
			case ".git", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, n := range needles {
			if bytes.Contains(b, []byte(n)) {
				t.Errorf("%s contains %s", path, n)
			}
		}
		if strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if bytes.Contains(b, []byte("Process.Kill")) {
			rel, _ := filepath.Rel(root, path)
			if !strings.HasPrefix(rel, "internal/") && !strings.HasPrefix(rel, "cmd/") {
				return nil
			}
			t.Errorf("%s kills a process Envelope does not own", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestDocsCancellation(t *testing.T) {
	usage, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "usage.md"))
	if err != nil {
		t.Fatal(err)
	}
	body := string(usage)
	for _, needle := range []string{
		"Ctrl-C",
		"process group",
		"programmatic",
		"SIGTERM",
		"refused up front",
	} {
		if !strings.Contains(body, needle) {
			t.Errorf("docs/usage.md missing %q", needle)
		}
	}
	check, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "hardware-checklist.md"))
	if err != nil {
		t.Fatal(err)
	}
	got := string(check)
	for _, needle := range []string{
		"pgrep age-plugin",
		"no `.partial`",
	} {
		if !strings.Contains(got, needle) {
			t.Errorf("docs/hardware-checklist.md missing %q", needle)
		}
	}
}
