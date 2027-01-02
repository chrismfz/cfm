package webdetector

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
)

// The cases are cfm-edge's modules/cfm_flow/tests/waf_settings.txt too: what this package hands over, its readers take, and by the same name.
func TestWAFSettingsFixture(t *testing.T) {
	const path = "../../scripts/tests/fixtures/waf_settings.txt"
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Split(l, "\t")
		if len(f) != 3 {
			t.Fatalf("not three columns: %q", l)
		}
		own, refused := ReadWAFSettings(map[string]string{f[0]: f[1]})
		got := "-"
		if len(own) == 1 && len(refused) == 0 {
			got = own[0].Name + " " + own[0].Value
			seen[f[0]] = true
		} else if len(own) != 0 || len(refused) != 1 {
			t.Errorf("%q: %v %v", l, own, refused)
		}
		if got != f[2] {
			t.Errorf("%s = %s: %q, want %q", f[0], f[1], got, f[2])
		}
	}
	for k := range wafSetting {
		if !seen[k] {
			t.Errorf("%s has no good value in %s", k, path)
		}
	}
}

func TestReadWAFSettings(t *testing.T) {
	own, refused := ReadWAFSettings(map[string]string{"RULE_402": `"Block" ; note`, "ENABLED": "1", "WAF": "on", "BLOCK_TTL_SEC": "", "RULE_9999": "block", "NO_SUCH": "1", "XMLRPC_JETPACK_NETS": "None"})
	if got := fmt.Sprint(own); got != "[{402 block} {enabled 1} {xmlrpc_jetpack_nets ,}]" {
		t.Error(got)
	}
	var keys []string
	for _, r := range refused {
		keys = append(keys, r.Key)
	}
	sort.Strings(keys)
	if got := strings.Join(keys, " "); got != "NO_SUCH RULE_9999" {
		t.Error(got)
	}
	// the section's own switch is no switch of the WAF's
	for _, off := range []string{"0", "no", `"off" ; for now`} {
		if own, refused := ReadWAFSettings(map[string]string{"ENABLED": off, "WAF": "off", "RULE_402": "block"}); own != nil || refused != nil {
			t.Error(off, own, refused)
		}
	}
	if own, refused := ReadWAFSettings(map[string]string{"ENABLED": "maybe", "RULE_402": "block"}); len(own) != 1 || len(refused) != 1 {
		t.Error(own, refused)
	}
	if own, refused := ReadWAFSettings(nil); own != nil || refused != nil {
		t.Error("no section is not nothing", own, refused)
	}
}

// The daemon speaks for the WAF's settings even where the node has none of its own.
func TestEdgeNodeWAFRows(t *testing.T) {
	if got := string(edgeNodeRows(EdgeNodeSwitches{})); !strings.HasSuffix(got, "\nw on\nend 7\n") {
		t.Error(got)
	}
	if got := string(edgeNodeRows(EdgeNodeSwitches{WAF: []WAFSetting{{"402", "logonly"}, {"block_ttl_sec", "60"}}})); !strings.HasSuffix(got, "\nw on\nw 402 logonly\nw block_ttl_sec 60\nend 9\n") {
		t.Error(got)
	}
}

// A name that somebody means for [waf] and that nothing reads is said, and is no setting.
func TestReadWAFSectionMisnamed(t *testing.T) {
	own, refused := ReadWAFSection(map[string]map[string]string{"waf": {"RULE_402": "block"}, "WAF": {"RULE_301": "logonly"}, "waf:x": {}, "waf.leniency": {}, "waf_2": {}, "waf_security": {}, "waf_security.leniency": {}, "waffle": {}, "webdetector": {}})
	if got := fmt.Sprint(own); got != "[{402 block}]" {
		t.Error(got)
	}
	var keys []string
	for _, r := range refused {
		keys = append(keys, r.Key)
	}
	if got := strings.Join(keys, " "); got != "[WAF] [waf.leniency] [waf:x] [waf_2]" {
		t.Error(got)
	}
}
