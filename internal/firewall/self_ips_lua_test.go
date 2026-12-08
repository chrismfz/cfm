package firewall

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteSelfIPsLua(t *testing.T) {
	orig := SelfIPsLuaPath
	t.Cleanup(func() { SelfIPsLuaPath = orig })
	SelfIPsLuaPath = filepath.Join(t.TempDir(), "lua", "cfm_self_ips.lua")

	if err := WriteSelfIPsLua([]string{"192.0.2.200", "2001:db8::1", "192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(SelfIPsLuaPath)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	// The shape cfm_selfip.lua reads: return { ips = { ["<ip>"] = true } }.
	for _, want := range []string{"return {\n", "  ips = {\n", `    ["192.0.2.1"] = true,`, `    ["192.0.2.200"] = true,`, `    ["2001:db8::1"] = true,`} {
		if !strings.Contains(s, want) {
			t.Errorf("file lacks %q:\n%s", want, s)
		}
	}
	if strings.Index(s, `"192.0.2.1"`) > strings.Index(s, `"192.0.2.200"`) {
		t.Errorf("addresses not sorted:\n%s", s)
	}
	fi, err := os.Stat(SelfIPsLuaPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o640 {
		t.Errorf("mode %v, want 0640", fi.Mode().Perm())
	}
	if _, err := os.Stat(SelfIPsLuaPath + ".tmp"); !os.IsNotExist(err) {
		t.Errorf("temp file left behind: %v", err)
	}

	// A rewrite replaces the list (an address that went away leaves it).
	if err := WriteSelfIPsLua([]string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(SelfIPsLuaPath)
	if strings.Contains(string(b), "192.0.2.200") {
		t.Errorf("rewrite kept a removed address:\n%s", b)
	}
}
