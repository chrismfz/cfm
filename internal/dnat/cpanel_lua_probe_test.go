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
	if !strings.Contains(st.LoadError, "has no bit") || !strings.Contains(st.LoadError, "not the edge's LuaJIT") {
		t.Fatalf("LoadError=%q should name the missing module and say it is not the edge's LuaJIT", st.LoadError)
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

// The real panel Lua under real system interpreters that are not the edge's
// runtime (CI's luajit has no cjson; lua5.1 has no bit). cfm_panel.lua
// pcall-requires cfm_clearance at load and the selftest requires it again;
// under 5.1 / LuaJIT the second require only says "loop or previous error",
// which hid the missing module and read false (review of cfm#2118). Each such
// interpreter must give no verdict (unknown), never false.
func TestPanelLuaProbe_RealSystemInterpretersGiveNoVerdict(t *testing.T) {
	luaDir, err := filepath.Abs("../../configs/lua")
	if err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, interp := range []string{"luajit", "lua5.1", "lua"} {
		bin, err := exec.LookPath(interp)
		if err != nil {
			continue
		}
		t.Run(interp, func(t *testing.T) {
			oldLook := lookPath
			t.Cleanup(func() { lookPath = oldLook })
			lookPath = func(name string) (string, error) {
				if name == interp {
					return bin, nil
				}
				return "", exec.ErrNotFound
			}
			// The selftest resolves modules from /var/lib/cfm/lua first
			// (CI seeds it from configs/lua; a node has its own), then
			// package.path: point the latter at the repo's Lua.
			t.Setenv("LUA_PATH", luaDir+"/?.lua;;")
			// Deterministic on any box: no init chunk, and C modules only
			// from an empty dir, so cjson is missing even where the system
			// has lua-cjson (with it, the load would go on to the bridge
			// token and fail for a reason this test is not about).
			t.Setenv("LUA_INIT", "")
			t.Setenv("LUA_INIT_5_1", "")
			t.Setenv("LUA_CPATH", t.TempDir()+"/?.so")
			st := checkPanelLuaGuard(filepath.Join(luaDir, "cfm_panel.lua"))
			if st.LoadState == "false" {
				t.Fatalf("%s: LoadState=false (%q); a runtime without bit/cjson must give no verdict", interp, st.LoadError)
			}
			t.Logf("%s: LoadState=%q LoadError=%q", interp, st.LoadState, st.LoadError)
		})
		ran++
	}
	if ran == 0 {
		t.Skip("no luajit / lua5.1 / lua installed; CI installs luajit")
	}
}
