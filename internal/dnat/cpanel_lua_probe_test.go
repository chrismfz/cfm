package dnat

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"cfm/internal/edgeengine"
)

// writeExe writes an executable shell script and returns its path.
func writeExe(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func panelLuaFile(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "cfm_panel.lua")
	if err := os.WriteFile(p, []byte("-- fake panel lua\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// The edge's own LuaJIT (not in PATH) is tried first, with the module paths
// its workers compile in. Before it, every fleet node fell through to the
// system lua 5.4 and read "load check: false" (2026-12-16).
func TestPanelLuaProbe_EdgeLuaJITFirstWithItsModulePaths(t *testing.T) {
	tmp := t.TempDir()
	luaPath := panelLuaFile(t, tmp)
	// Succeeds only with both paths and the selftest switches set.
	edgeLJ := writeExe(t, tmp, "edge-luajit", `[ "$CFM_PANEL_SELFTEST_ONLY" = 1 ] || exit 7
case "$LUA_PATH" in /edge/lualib/?.lua\;\;) ;; *) echo "bad LUA_PATH=$LUA_PATH"; exit 8;; esac
case "$LUA_CPATH" in /edge/clualib/?.so\;\;) ;; *) echo "bad LUA_CPATH=$LUA_CPATH"; exit 9;; esac
exit 0
`)
	// A system lua in PATH that would fail: it must not be reached.
	writeExe(t, tmp, "lua", "echo \"module 'bit' not found\"; exit 1\n")

	oldRT, oldLook, oldPath := edgeLuaJITRuntimes, lookPath, os.Getenv("PATH")
	t.Cleanup(func() { edgeLuaJITRuntimes, lookPath = oldRT, oldLook; _ = os.Setenv("PATH", oldPath) })
	edgeLuaJITRuntimes = func() []edgeengine.LuaJITRuntime {
		return []edgeengine.LuaJITRuntime{{Bin: edgeLJ, Path: "/edge/lualib/?.lua", CPath: "/edge/clualib/?.so"}}
	}
	_ = os.Setenv("PATH", tmp)
	lookPath = exec.LookPath

	st := checkPanelLuaGuard(luaPath)
	if st.LoadState != "true" || st.LoadError != "" {
		t.Fatalf("LoadState=%q LoadError=%q, want true from the edge LuaJIT", st.LoadState, st.LoadError)
	}
}

// A plain lua 5.x cannot load CFM's Lua (no bit/ffi): its failure for that
// reason is no verdict on the file, so the state is unknown, not false.
func TestPanelLuaProbe_PlainLuaWithoutBitIsUnknown(t *testing.T) {
	tmp := t.TempDir()
	luaPath := panelLuaFile(t, tmp)
	writeExe(t, tmp, "lua", "echo \"lua: (command line):1: require cfm_clearance failed: /var/lib/cfm/lua/cfm_clearance.lua:3: module 'bit' not found:\" >&2; exit 1\n")

	oldLook, oldPath := lookPath, os.Getenv("PATH")
	t.Cleanup(func() { lookPath = oldLook; _ = os.Setenv("PATH", oldPath) })
	_ = os.Setenv("PATH", tmp)
	lookPath = exec.LookPath

	st := checkPanelLuaGuard(luaPath)
	if st.LoadState != "unknown" {
		t.Fatalf("LoadState=%q LoadError=%q, want unknown", st.LoadState, st.LoadError)
	}
	if !strings.Contains(st.LoadError, "not LuaJIT") {
		t.Fatalf("LoadError=%q should say the interpreter is not LuaJIT", st.LoadError)
	}
}

// A plain lua failing for any OTHER reason is still a failure.
func TestPanelLuaProbe_PlainLuaOtherErrorIsFalse(t *testing.T) {
	tmp := t.TempDir()
	luaPath := panelLuaFile(t, tmp)
	writeExe(t, tmp, "lua", "echo 'cfm_panel.lua:12: unexpected symbol near end' >&2; exit 1\n")

	oldLook, oldPath := lookPath, os.Getenv("PATH")
	t.Cleanup(func() { lookPath = oldLook; _ = os.Setenv("PATH", oldPath) })
	_ = os.Setenv("PATH", tmp)
	lookPath = exec.LookPath

	st := checkPanelLuaGuard(luaPath)
	if st.LoadState != "false" || !strings.Contains(st.LoadError, "unexpected symbol") {
		t.Fatalf("LoadState=%q LoadError=%q, want false with the error", st.LoadState, st.LoadError)
	}
}
