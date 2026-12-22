package detectors

import (
	"os"
	"path/filepath"
	"testing"

	"cfm/internal/detectors/takeover"
)

// TestMain keeps the suite off CFM's live paths (CLAUDE.md §5): a manager
// test runs the built-in account_takeover section, whose store goes to a
// temp dir.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "cfm-detectors-test")
	if err != nil {
		panic(err)
	}
	takeover.HistoryPath = filepath.Join(dir, "account_takeover.json")
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}
