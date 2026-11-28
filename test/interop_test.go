package test

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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

// TestInteropBuildStagesTakeNoArgument checks that the stages matrix and
// differential refuse an argument before a build. The two stages build both
// binaries.
func TestInteropBuildStagesTakeNoArgument(t *testing.T) {
	for _, args := range [][]string{
		{"matrix", "target/release/envelope"},
		{"differential", "target/release/envelope"},
		{"matrix", "a", "b"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			dir, res := runInterop(t, args...)
			if res.code != 2 {
				t.Fatalf("interop.sh exit %d, want 2, stderr:\n%s", res.code, res.stderr)
			}
			if !bytes.Contains(res.stderr, []byte("interop: the stage "+args[0]+" builds both binaries and takes no argument")) {
				t.Fatalf("stderr does not name the stage:\n%s", res.stderr)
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
	// The stage matrix replaces the stages v1, v2 and hybrid. The stage
	// differential compares both binaries on malformed input.
	for _, stage := range []string{"matrix", "differential"} {
		if !slices.Contains(stages, stage) {
			t.Errorf("the Makefile does not run scripts/interop.sh %s: %v", stage, stages)
		}
	}
	for _, stage := range []string{"v1", "v2", "hybrid"} {
		if slices.Contains(stages, stage) {
			t.Errorf("the Makefile runs scripts/interop.sh %s, which the stage matrix replaces", stage)
		}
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

const gateScript = "../scripts/differential-gate.sh"

// runGate runs scripts/differential-gate.sh with the arguments.
func runGate(t *testing.T, args ...string) result {
	t.Helper()
	cmd := exec.Command("bash", append([]string{gateScript}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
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

// writeKnown writes a known-differences file with the table rows.
func writeKnown(t *testing.T, rows ...string) string {
	t.Helper()
	text := "# Known differences\n\n## Help layout\n\n| `help/other` | stdout | 0, 0 | x |\n\n" +
		"## The differential run\n\n| Key | Results | Exit codes (Rust, Go) | Section |\n|---|---|---|---|\n" +
		strings.Join(rows, "\n") + "\n\n## Later\n\n| `later/row` | stdout | 0, 0 | x |\n"
	path := filepath.Join(t.TempDir(), "known-differences.md")
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestDifferentialGateRows checks the table rules of the gate of the stage
// differential. A row that names exit must be a plugin case or a
// completion case, so an exit code difference of another case fails.
func TestDifferentialGateRows(t *testing.T) {
	for _, tc := range []struct {
		name   string
		rows   []string
		code   int
		stdout string
		stderr string
	}{
		{"cli row names exit", []string{"| `cli/split` | exit, stderr | 2, 1 | x |"}, 1, "",
			"cli/split names exit, and the key is not a plugin case or a completion case"},
		{"plugin row names exit", []string{"| `plugin/add` | stderr, exit | 2, 1 | x |"}, 0,
			"plugin/add exit,stderr 2 1\n", ""},
		{"completion row names exit", []string{"| `completion/pwsh` | exit, stdout | 2, 0 | x |"}, 0,
			"completion/pwsh exit,stdout 2 0\n", ""},
		{"exit named with equal codes", []string{"| `plugin/add` | exit | 1, 1 | x |"}, 1, "",
			"plugin/add names exit, but its exit codes are equal"},
		{"exit not named with codes that differ", []string{"| `help/x` | stdout | 0, 2 | x |"}, 1, "",
			"help/x does not name exit, but its exit codes differ"},
		{"no exit pair", []string{"| `help/x` | stdout | x |"}, 1, "", "does not have the form"},
		{"unknown result", []string{"| `help/x` | stdin | 0, 0 | x |"}, 1, "", "unknown result stdin of help/x"},
		{"key two times", []string{"| `help/x` | stdout | 0, 0 | x |", "| `help/x` | stderr | 0, 0 | x |"}, 1, "",
			"the key help/x is in two rows"},
		{"no row", nil, 1, "", "the section The differential run has no row"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := runGate(t, "rows", writeKnown(t, tc.rows...))
			if res.code != tc.code {
				t.Fatalf("exit %d, want %d, stderr:\n%s", res.code, tc.code, res.stderr)
			}
			if tc.code == 0 && string(res.stdout) != tc.stdout {
				t.Fatalf("stdout %q, want %q", res.stdout, tc.stdout)
			}
			if !strings.Contains(string(res.stderr), tc.stderr) {
				t.Fatalf("stderr does not hold %q:\n%s", tc.stderr, res.stderr)
			}
		})
	}
}

// TestDifferentialGateRowsOfTheRepository checks that the table of
// known-differences.md passes the rules, and that each row that names exit
// is a plugin case or a completion case.
func TestDifferentialGateRowsOfTheRepository(t *testing.T) {
	res := runGate(t, "rows", filepath.Join(repoRoot, "known-differences.md"))
	if res.code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", res.code, res.stderr)
	}
	lines := strings.Split(strings.TrimSpace(string(res.stdout)), "\n")
	if len(lines) < 10 {
		t.Fatalf("%d rows, want 10 or more:\n%s", len(lines), res.stdout)
	}
	for _, line := range lines {
		fields := strings.Fields(line)
		if strings.Contains(","+fields[1]+",", ",exit,") &&
			!strings.HasPrefix(fields[0], "plugin/") && !strings.HasPrefix(fields[0], "completion/") {
			t.Errorf("the row %s names exit", fields[0])
		}
	}
}

// TestDifferentialGateCheck checks the compare of one case with the rows:
// the results that differ, the exit codes of the row, and the exit codes
// that no case may give (a panic, a timeout or a signal).
func TestDifferentialGateCheck(t *testing.T) {
	rows := filepath.Join(t.TempDir(), "rows")
	if err := os.WriteFile(rows, []byte("plugin/add exit,stderr 2 1\nhelp/x stdout 0 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		args   []string
		code   int
		stderr string
	}{
		{"accepted row", []string{"plugin/add", "exit,stderr", "2", "1"}, 0, ""},
		{"accepted row of stdout", []string{"help/x", "stdout", "0", "0"}, 0, ""},
		{"no row and no difference", []string{"cli/y", "", "1", "1"}, 0, ""},
		{"no row and a difference", []string{"cli/y", "stderr", "1", "1"}, 1,
			`cli/y: the results that differ are "stderr", and known-differences.md accepts "none"`},
		{"other results", []string{"plugin/add", "stderr", "1", "1"}, 1,
			`plugin/add: the results that differ are "stderr", and known-differences.md accepts "exit,stderr"`},
		{"row with no difference", []string{"help/x", "", "0", "0"}, 1, `accepts "stdout"`},
		{"other exit codes", []string{"plugin/add", "exit,stderr", "1", "2"}, 1,
			"plugin/add: the exit codes are 1 (rust) and 2 (go), and known-differences.md gives 2 (rust) and 1 (go)"},
		{"rust panic", []string{"plugin/add", "exit,stderr", "101", "1"}, 1, "exit code 101 (rust 101, go 1) is not 0, 1 or 2"},
		{"timeout of both", []string{"cli/y", "", "124", "124"}, 1, "exit code 124"},
		{"signal", []string{"help/x", "stdout", "0", "134"}, 1, "exit code 134"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := runGate(t, append([]string{"check", rows}, tc.args...)...)
			if res.code != tc.code {
				t.Fatalf("exit %d, want %d, stderr:\n%s", res.code, tc.code, res.stderr)
			}
			if !strings.Contains(string(res.stderr), tc.stderr) {
				t.Fatalf("stderr does not hold %q:\n%s", tc.stderr, res.stderr)
			}
		})
	}
}
