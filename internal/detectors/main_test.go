package detectors

import (
	"os"
	"path/filepath"
	"testing"

	"cfm/internal/detectors/paneltakeover"
)

// TestMain keeps the suite off CFM's live paths (CLAUDE.md §5): the panel
// takeover store goes to a temp dir, and no test host counts as a cPanel
// node (a manager test there would otherwise add the built-in section and
// read the live access_log).
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "cfm-detectors-test")
	if err != nil {
		panic(err)
	}
	paneltakeover.HistoryPath = filepath.Join(dir, "panel_takeover.json")
	cpanelAccessLogPresent = func() bool { return false }
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}
