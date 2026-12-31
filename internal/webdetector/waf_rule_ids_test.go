package webdetector

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestWAFRuleIDs_AreTheRulesFiles: the registry (waf_rule_ids.go) and configs/cfm-waf.rules have the same rules
// under the same names. A drift would break the panel's and the CLI's glossary and the check of a vhost's
// excludes. 311 is reserved: no rule has it.
func TestWAFRuleIDs_AreTheRulesFiles(t *testing.T) {
	inFile := map[string]int{"rule_cmd_payload": 311}
	for _, r := range readWAFModes(t) {
		inFile[r.Name] = r.ID
	}
	inGo := map[string]int{}
	for _, r := range wafRuleIDs {
		if _, dup := inGo[r.Name]; dup {
			t.Errorf("duplicate wafRuleIDs entry: %s", r.Name)
		}
		inGo[r.Name] = r.ID
	}
	for name, id := range inFile {
		if inGo[name] != id {
			t.Errorf("%s: configs/cfm-waf.rules=%d, waf_rule_ids.go=%d", name, id, inGo[name])
		}
	}
	for name, id := range inGo {
		if inFile[name] != id {
			t.Errorf("%s: waf_rule_ids.go=%d, configs/cfm-waf.rules=%d", name, id, inFile[name])
		}
	}
}

// TestWAFRuleIDs_NoRenumber pins a few load-bearing IDs so an accidental
// renumber during refactor is caught by the test, not by an operator
// whose --rule 320 exclusion silently starts skipping the wrong rule.
func TestWAFRuleIDs_NoRenumber(t *testing.T) {
	pinned := map[string]int{
		"rule_traversal":         101,
		"rule_bad_ua":            201,
		"rule_sqli":              301,
		"rule_xss":               302,
		"rule_rce":               320,
		"rule_proxy_header_sqli": 321,
		"rule_upload_filename":   401,
		"rule_auth_burst":        501,
		"rule_xmlrpc_pingback":   511,
		"rule_ssrf":              701,
		"rule_debug_toggles":     801,
	}
	for name, want := range pinned {
		r, ok := WAFRuleByName(name)
		if !ok {
			t.Errorf("missing rule %s", name)
			continue
		}
		if r.ID != want {
			t.Errorf("renumber detected: %s ID=%d, expected pinned %d", name, r.ID, want)
		}
	}
}

// TestWAFRuleIDs_GroupingDigits sanity-checks that every rule's first digit
// matches its semantic group (catches "I added a rule but used the wrong
// 100-block" mistakes).
func TestWAFRuleIDs_GroupingDigits(t *testing.T) {
	for _, r := range wafRuleIDs {
		// Legacy families live in 100-999 (grouped by leading digit); named-
		// vulnerability (CVE) detectors use the 10000+ band (WAF_CVE.md).
		inLegacy := r.ID >= 100 && r.ID <= 999
		inCVE := r.ID >= 10000 && r.ID <= 99999
		if !inLegacy && !inCVE {
			t.Errorf("rule %s has out-of-range ID %d (must be 100-999 or 10000-99999)", r.Name, r.ID)
		}
		group := r.ID / 100
		if _, ok := wafRuleGroupNames[group]; !ok {
			t.Errorf("rule %s ID=%d uses unknown group digit %d", r.Name, r.ID, group)
		}
	}
}

// TestHandleWAFRules_Smoke hits the endpoint and asserts the JSON shape the
// panel + CLI rely on (rules array sorted, groups map populated).
func TestHandleWAFRules_Smoke(t *testing.T) {
	e := &Engine{}

	req := httptest.NewRequest("GET", "/api/v1/waf/rules", nil)
	ctx := context.WithValue(req.Context(), CtxAuthnKey{}, true)
	ctx = context.WithValue(ctx, CtxRoleKey{}, CtxRoleAdmin)
	req = req.WithContext(ctx)
	rr := httptest.NewRecorder()
	e.handleWAFRules(rr, req)

	if rr.Code != 200 {
		t.Fatalf("status=%d, want 200; body=%s", rr.Code, rr.Body.String())
	}

	var out struct {
		Rules  []WAFRule         `json:"rules"`
		Groups map[string]string `json:"groups"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v; body=%s", err, rr.Body.String())
	}
	if len(out.Rules) < 30 {
		t.Errorf("expected ~39 rules, got %d", len(out.Rules))
	}
	for i := 1; i < len(out.Rules); i++ {
		if out.Rules[i].ID < out.Rules[i-1].ID {
			t.Errorf("rules not sorted by ID at index %d", i)
			break
		}
	}
	if out.Groups["1"] != "path" || out.Groups["3"] != "injection" {
		t.Errorf("unexpected groups map: %+v", out.Groups)
	}
	// What each rule looks for is the operator's; every rule of the file says it (311 is
	// not in the file).
	for _, r := range out.Rules {
		if (r.Description == "") != (r.ID == 311) {
			t.Errorf("rule %d: description %q", r.ID, r.Description)
		}
	}
	scoped := httptest.NewRequest("GET", "/api/v1/waf/rules", nil)
	ctx = context.WithValue(scoped.Context(), CtxAuthnKey{}, true)
	ctx = context.WithValue(ctx, CtxRoleKey{}, CtxRoleScoped)
	rs := httptest.NewRecorder()
	e.handleWAFRules(rs, scoped.WithContext(ctx))
	if rs.Code != 200 || strings.Contains(rs.Body.String(), "description") || !strings.Contains(rs.Body.String(), "rule_ssrf") {
		t.Errorf("a site owner gets the names alone: %d %.200s", rs.Code, rs.Body.String())
	}
	// Spot-check one rule is fully populated.
	r, ok := WAFRuleByName("rule_rce")
	if !ok || r.ID != 320 || r.GroupName != "injection" {
		t.Errorf("rule_rce lookup wrong: %+v ok=%v", r, ok)
	}
}

// findCFMRoot walks up from this test file until it finds a directory
// containing both go.mod and configs/lua/cfm_waf.lua. Lets the test run
// regardless of the working directory `go test` was invoked from.
func findCFMRoot(t *testing.T) string {
	t.Helper()
	_, here, _, _ := runtime.Caller(0)
	dir := filepath.Dir(here)
	for i := 0; i < 8; i++ {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			if _, err := os.Stat(filepath.Join(dir, "configs", "lua", "cfm_waf.lua")); err == nil {
				return dir
			}
		}
		dir = filepath.Dir(dir)
	}
	t.Fatalf("could not locate cfm repo root from %s", here)
	return ""
}
