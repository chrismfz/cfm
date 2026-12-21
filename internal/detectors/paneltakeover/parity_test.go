package paneltakeover

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// TestScriptExtLuaParity pins scriptExt to cfm_waf_detectors.lua's
// BF_SCRIPT_EXT: one answer to "would a web server run this upload?".
func TestScriptExtLuaParity(t *testing.T) {
	raw, err := os.ReadFile("../../../configs/lua/cfm_waf_detectors.lua")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)local BF_SCRIPT_EXT = \{(.*?)\n\}`).FindSubmatch(raw)
	if m == nil {
		t.Fatal("BF_SCRIPT_EXT not found in cfm_waf_detectors.lua")
	}
	var lua []string
	for _, x := range regexp.MustCompile(`([a-z0-9]+)\s*=\s*true`).FindAllSubmatch(m[1], -1) {
		lua = append(lua, string(x[1]))
	}
	var gol []string
	for k := range scriptExt {
		gol = append(gol, k)
	}
	sort.Strings(lua)
	sort.Strings(gol)
	if strings.Join(lua, ",") != strings.Join(gol, ",") {
		t.Fatalf("scriptExt drifted from BF_SCRIPT_EXT:\n lua: %v\n  go: %v", lua, gol)
	}
}
