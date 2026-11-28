// Package test holds the tests of the committed fixtures in fixtures/.
//
// The tests read fixtures/ and never write there. Each test copies a fixture
// into t.TempDir() before the Go binary reads it. TestMain compares a digest
// of the full fixtures/ tree before and after the run.
package test

import (
	"fmt"
	"os"
	"testing"

	"github.com/rootwarp/envelope/test/fakeplugin"
)

func TestMain(m *testing.M) {
	// The fixture helper installs this test binary as a fake age plugin.
	if fakeplugin.Dispatch() {
		return
	}
	os.Exit(runTests(m))
}

func runTests(m *testing.M) int {
	before, err := treeDigest(fixturesDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "digest of fixtures/:", err)
		return 1
	}
	code := m.Run()
	removeBinary()
	after, err := treeDigest(fixturesDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "digest of fixtures/:", err)
		return 1
	}
	if after != before {
		fmt.Fprintln(os.Stderr, "a test changed fixtures/: tests must not write there")
		return 1
	}
	return code
}
