package edgeengine

import (
	"reflect"
	"sort"
	"strings"
	"testing"
)

// The lists below are the literals the callers carried before Profiles
// existed, less Angie (removed 2026-12-13) and OpenResty (removed
// 2026-12-13): cfm-edge is the only engine left. Each derived value must
// equal its expectation EXACTLY. A change to Profiles that alters one of
// these is a behaviour change: update the expectation knowingly.

func TestProfilesDerivedListsMatchTheOldLiterals(t *testing.T) {
	cases := []struct {
		name string
		got  any
		want any
	}{
		{"ServiceCandidates (Detect order)", ServiceCandidates, []string{"cfm-edge"}},
		{"BinaryPaths", BinaryPaths, map[string][]string{
			"cfm-edge": {"/usr/sbin/cfm-edge"},
		}},
		{"Units", Units(), []string{"cfm-edge.service"}},
		{"LuaTokenCandidates", LuaTokenCandidates(), []string{
			"/var/lib/cfm/lua/cfm_token.lua",
			// none for cfm-edge: it never had a legacy Lua dir
		}},
		{"ConfFileCandidates(trusted_proxies.conf)", ConfFileCandidates("trusted_proxies.conf"), []string{
			"/etc/cfm-edge/trusted_proxies.conf",
		}},
		{"LogFileCandidates(access.log)", LogFileCandidates("access.log"), []string{
			"/var/log/cfm-edge/access.log",
		}},
		{"LogFileCandidates(error.log)", LogFileCandidates("error.log"), []string{
			"/var/log/cfm-edge/error.log",
		}},
	}
	for _, tc := range cases {
		if !reflect.DeepEqual(tc.got, tc.want) {
			t.Errorf("%s:\n got  %#v\n want %#v", tc.name, tc.got, tc.want)
		}
	}
}

// fileOrder must name exactly the engines in Profiles: adding an engine to one
// and not the other would silently drop it from every file-precedence list.
func TestFileOrderIsAPermutationOfProfiles(t *testing.T) {
	a := append([]string(nil), fileOrder...)
	b := Names()
	sort.Strings(a)
	sort.Strings(b)
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("fileOrder %v and Profiles %v name different engines", fileOrder, Names())
	}
	if len(InFileOrder()) != len(Profiles) {
		t.Fatalf("InFileOrder() lost a profile: %d of %d", len(InFileOrder()), len(Profiles))
	}
}

func TestProfilesAreComplete(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range Profiles {
		if p.Name == "" || seen[p.Name] {
			t.Fatalf("empty or duplicate profile name %q", p.Name)
		}
		seen[p.Name] = true
		// LegacyLuaDir may be empty (an engine that never had one, cfm-edge):
		// LuaTokenCandidates skips it.
		for field, v := range map[string]string{"ConfDir": p.ConfDir, "PathMarker": p.PathMarker, "MainConf": p.MainConf, "LogDir": p.LogDir} {
			if v == "" {
				t.Errorf("%s: %s is empty", p.Name, field)
			}
		}
		if len(p.Binaries) == 0 || len(p.Commands) == 0 || len(p.ProcessAliases) == 0 || len(p.ConfigHookPaths) == 0 {
			t.Errorf("%s: a list field is empty: %+v", p.Name, p)
		}
	}
}

// Exact, like the equality checks it replaced: a caller uses the string as
// given afterwards (unit names, reload commands).
func TestLookupIsExact(t *testing.T) {
	for _, in := range []string{"cfm-edge"} {
		if !IsEdge(in) {
			t.Errorf("IsEdge(%q) = false", in)
		}
	}
	for _, in := range []string{"", "nginx", "httpd", "angie", "angie2", "open", "Angie", "cfm", "CFM-EDGE", "cfm-edge.service", "openresty", " openresty ", "openresty.service"} {
		if IsEdge(in) {
			t.Errorf("IsEdge(%q) = true", in)
		}
	}
}

// The selftest runs the engine's LuaJIT by absolute path (cfm-edge's is not
// in PATH) with its module paths, so each must be absolute and present.
func TestLuaJITRuntimesAreAbsolute(t *testing.T) {
	rts := LuaJITRuntimes()
	if len(rts) == 0 {
		t.Fatal("no engine ships a LuaJIT CLI: the panel Lua selftest falls back to a plain lua that cannot load CFM's Lua")
	}
	for _, rt := range rts {
		if !strings.HasPrefix(rt.Bin, "/") || !strings.HasPrefix(rt.Path, "/") || !strings.HasPrefix(rt.CPath, "/") {
			t.Errorf("not absolute: %+v", rt)
		}
	}
}
