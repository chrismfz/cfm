package dnat

import (
	"cfm/internal/edgeengine"
	"os"
	"path/filepath"
	"testing"
)

// TestMain points the panel DNAT's saved mode and priority at a temp dir for
// every test: a bare `cpanel on` / `status` reads them (CLAUDE.md §5, tests
// never touch the live /var/lib/cfm). Tests that need values set their own.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "cfm-dnat-test-")
	if err != nil {
		panic(err)
	}
	panelDNATModePath = filepath.Join(dir, "dnat_panel_mode")
	panelDNATPriorityPath = filepath.Join(dir, "dnat_panel_priority")
	servedCertsWrongPath = filepath.Join(dir, "served_certs_wrong")
	// No edge LuaJIT unless a test sets one: on a box with cfm-edge
	// installed the panel Lua probe would otherwise run the real one.
	edgeLuaJITRuntimes = func() []edgeengine.LuaJITRuntime { return nil }
	// nor does an `on` ask a live edge on this box about its certificates
	edgeStoreUnfit = func(int) string { return "" }
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
