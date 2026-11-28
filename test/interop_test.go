package test

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const interopScript = "../scripts/interop.sh"

// runInterop runs scripts/interop.sh with the build directory in a
// temporary directory.
func runInterop(t *testing.T, args ...string) (string, result) {
	t.Helper()
	dir := t.TempDir()
	return dir, runInteropIn(t, "", dir, args...)
}

// runInteropIn runs scripts/interop.sh from cwd. An empty cwd is the
// directory of the test. buildDir is the value of ENVELOPE_INTEROP_DIR.
func runInteropIn(t *testing.T, cwd, buildDir string, args ...string) result {
	t.Helper()
	script, err := filepath.Abs(interopScript)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", append([]string{script}, args...)...)
	cmd.Dir = cwd
	cmd.Env = append(os.Environ(), "ENVELOPE_INTEROP_DIR="+buildDir)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	res := result{stdout: stdout.Bytes(), stderr: stderr.Bytes()}
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		res.code = exit.ExitCode()
	default:
		t.Fatal(err)
	}
	return res
}

// TestInteropRelativePaths runs the script from a directory that is not
// the repository root, with a relative Rust path and a relative build
// directory. Both resolve from the directory of the caller.
func TestInteropRelativePaths(t *testing.T) {
	cwd, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cwd, "rs"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	res := runInteropIn(t, cwd, "out", "./rs")
	if res.code != 0 {
		t.Fatalf("interop.sh exit %d, stderr:\n%s", res.code, res.stderr)
	}
	if _, err := os.Stat(filepath.Join(cwd, "out", "envelope-go")); err != nil {
		t.Fatalf("the Go binary is not in the build directory of the caller: %v", err)
	}
	if !bytes.Contains(res.stdout, []byte("rust binary: "+filepath.Join(cwd, "rs")+"\n")) {
		t.Fatalf("stdout does not name the absolute Rust path:\n%s", res.stdout)
	}
}

func TestInteropBuildsGoBinaryAndPrintsVersion(t *testing.T) {
	dir, res := runInterop(t)
	if res.code != 0 {
		t.Fatalf("interop.sh exit %d, stderr:\n%s", res.code, res.stderr)
	}
	bin := filepath.Join(dir, "envelope-go")
	version, err := exec.Command(bin, "-version").Output()
	if err != nil {
		t.Fatalf("%s -version: %v", bin, err)
	}
	if !strings.HasPrefix(string(version), "envelope ") {
		t.Fatalf("version output %q does not start with the binary name", version)
	}
	if !bytes.Contains(res.stdout, version) {
		t.Fatalf("interop.sh stdout:\n%s\ndoes not hold the version output:\n%s", res.stdout, version)
	}
}

func TestInteropTakesRustBinary(t *testing.T) {
	rust := filepath.Join(t.TempDir(), "envelope-rs")
	if err := os.WriteFile(rust, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, res := runInterop(t, rust)
	if res.code != 0 {
		t.Fatalf("interop.sh exit %d, stderr:\n%s", res.code, res.stderr)
	}
	if !bytes.Contains(res.stdout, []byte("rust binary: "+rust)) {
		t.Fatalf("stdout does not name the Rust binary:\n%s", res.stdout)
	}
}

func TestInteropRefusesBadRustBinary(t *testing.T) {
	notExec := filepath.Join(t.TempDir(), "envelope-rs")
	if err := os.WriteFile(notExec, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	rust := filepath.Join(t.TempDir(), "envelope-rs")
	if err := os.WriteFile(rust, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"missing":        {filepath.Join(t.TempDir(), "absent")},
		"not executable": {notExec},
		"directory":      {t.TempDir()},
		"two arguments":  {rust, rust},
	} {
		t.Run(name, func(t *testing.T) {
			dir, res := runInterop(t, args...)
			if res.code != 2 {
				t.Fatalf("interop.sh exit %d, want 2, stderr:\n%s", res.code, res.stderr)
			}
			if len(res.stderr) == 0 {
				t.Fatal("stderr is empty")
			}
			if _, err := os.Stat(filepath.Join(dir, "envelope-go")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("interop.sh built the Go binary before it checked its arguments")
			}
		})
	}
}

// TestCIRunsEachInteropStage checks that the hosted CI runs each stage of
// scripts/interop.sh that make rust-interop runs. A stage that only the
// Makefile runs is not checked on each target of the CI matrix. Only the
// commands of the run: keys of ci.yml count, so a comment or a step with no
// run: key does not pass.
func TestCIRunsEachInteropStage(t *testing.T) {
	makefile := string(readFile(t, filepath.Join(repoRoot, "Makefile")))
	workflow := string(readFile(t, filepath.Join(repoRoot, ".github", "workflows", "ci.yml")))
	var stages []string
	for _, line := range strings.Split(makefile, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "scripts/interop.sh" {
			stages = append(stages, fields[1])
		}
	}
	if len(stages) < 3 {
		t.Fatalf("the Makefile runs %d interop stages, want 3 or more: %v", len(stages), stages)
	}
	ran := map[string]bool{}
	for _, command := range runCommands(workflow) {
		fields := strings.Fields(command)
		if len(fields) >= 2 && fields[0] == "scripts/interop.sh" {
			ran[fields[1]] = true
		}
	}
	for _, stage := range stages {
		if !ran[stage] {
			t.Errorf("no run: key of ci.yml runs scripts/interop.sh %s", stage)
		}
	}
}

// runCommands gives each command line of the run: keys of a workflow: the
// value of a one-line run: key, and each line of a block (run: |) that is
// indented more than the key. A line that starts with # after its indent
// is a comment and is not a command.
func runCommands(workflow string) []string {
	var commands []string
	block := -1 // the indent of the run: key of the current block
	for _, line := range strings.Split(workflow, "\n") {
		trimmed := strings.TrimLeft(line, " ")
		indent := len(line) - len(trimmed)
		if block >= 0 {
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if indent > block {
				commands = append(commands, trimmed)
				continue
			}
			block = -1
		}
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		key := strings.TrimPrefix(trimmed, "- ")
		value, ok := strings.CutPrefix(key, "run:")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch value {
		case "|", ">", "|-", ">-":
			block = indent + len(trimmed) - len(key)
		case "":
		default:
			commands = append(commands, value)
		}
	}
	return commands
}
