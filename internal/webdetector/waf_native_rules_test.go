package webdetector

import (
	"encoding/json"
	"os"
	"regexp"
	"strconv"
	"testing"
)

// configs/cfm-waf.rules is the native WAF engine's rules file (cfm-edge's
// cfm_waf_rules, NATIVE-WAF.md): data the edge's Rust engine runs, decided
// on by cfm_waf.lua. These tests keep it in step with the registry and the
// Lua: every rule is a registered id of its family, its fields are the
// engine's schema, and the Lua's source switch names only rules the file
// carries. The engine itself refuses (leaves out) a rule it cannot run;
// cfm-edge's tests/cfm-conf.sh loads this file with the real engine.

const nativeRulesPath = "../../configs/cfm-waf.rules"

// The engine's schema (cfm-edge modules/cfm_waf/src/rules.rs RULE_FIELDS
// and the top level). A field outside it would be left out by the engine.
var nativeTopFields = map[string]bool{"version": true, "engine_min": true, "window": true, "rules": true}
var nativeRuleFields = map[string]bool{
	"id": true, "name": true, "description": true, "rev": true, "tag": true, "tags": true, "engine_min": true, "phase": true,
	"where": true, "tf": true, "multi": true, "match": true, "all_of": true, "when": true,
	"head": true, "budget": true, "weight": true,
}

var nativeTagRE = regexp.MustCompile(`^[A-Z0-9_]{1,64}$`)

func readNativeRules(t *testing.T) (map[string]json.RawMessage, []map[string]json.RawMessage) {
	t.Helper()
	b, err := os.ReadFile(nativeRulesPath)
	if err != nil {
		t.Fatalf("read %s: %v", nativeRulesPath, err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(b, &top); err != nil {
		t.Fatalf("%s is not a JSON object: %v", nativeRulesPath, err)
	}
	var rules []map[string]json.RawMessage
	if err := json.Unmarshal(top["rules"], &rules); err != nil {
		t.Fatalf("rules: %v", err)
	}
	return top, rules
}

func TestNativeWAFRules_Schema(t *testing.T) {
	top, rules := readNativeRules(t)
	for k := range top {
		if !nativeTopFields[k] {
			t.Errorf("top level: unknown field %q (the engine would load nothing)", k)
		}
	}
	var version int
	if err := json.Unmarshal(top["version"], &version); err != nil || version != 1 {
		t.Errorf("version = %s, want 1", top["version"])
	}
	if len(rules) == 0 {
		t.Fatal("no rules")
	}
	seen := map[int]bool{}
	for i, r := range rules {
		for k := range r {
			if !nativeRuleFields[k] {
				t.Errorf("rule #%d: unknown field %q (the engine would leave it out)", i, k)
			}
		}
		var id int
		if err := json.Unmarshal(r["id"], &id); err != nil {
			t.Errorf("rule #%d: no integer id", i)
			continue
		}
		if seen[id] {
			t.Errorf("rule %d: repeated (the engine would load neither)", id)
		}
		seen[id] = true
		reg, ok := WAFRuleByID(id)
		if !ok {
			t.Errorf("rule %d: not in the registry (waf_rule_ids.go)", id)
			continue
		}
		// name: the registry's Name (the CFG key), so excludes, searches,
		// the CLI and cfm-admin can use it; description: for people
		var name, desc string
		if err := json.Unmarshal(r["name"], &name); err != nil || name != reg.Name {
			t.Errorf("rule %d: name %s, want the registry's %q", id, r["name"], reg.Name)
		}
		if err := json.Unmarshal(r["description"], &desc); err != nil || desc == "" || len(desc) > 512 {
			t.Errorf("rule %d: description %s: 1 to 512 bytes", id, r["description"])
		}
		var tag string
		if err := json.Unmarshal(r["tag"], &tag); err != nil || !nativeTagRE.MatchString(tag) {
			t.Errorf("rule %d: tag %s: 1 to 64 of A-Z 0-9 _", id, r["tag"])
		}
		var tags []string
		if err := json.Unmarshal(r["tags"], &tags); err != nil || len(tags) == 0 || tags[0] != reg.ReasonFamily {
			t.Errorf("rule %d: tags %s: the first must be its family %s", id, r["tags"], reg.ReasonFamily)
		}
		if _, ok := r["where"]; !ok {
			t.Errorf("rule %d: no where", id)
		}
		if _, ok := r["match"]; !ok {
			t.Errorf("rule %d: no match", id)
		}
	}
}

// cfm_waf.lua's CFG.native_source: { [<id>] = "lua" | "shadow" | "native" }.
var nativeSourceRE = regexp.MustCompile(`(?m)^\s*native_source\s*=\s*\{([^}]*)\}`)
var nativeSourceEntryRE = regexp.MustCompile(`\[(\d+)\]\s*=\s*"([a-z]+)"`)

func TestNativeWAFRules_LuaSourceSwitch(t *testing.T) {
	_, rules := readNativeRules(t)
	inFile := map[int]bool{}
	for _, r := range rules {
		var id int
		_ = json.Unmarshal(r["id"], &id)
		inFile[id] = true
	}
	lua, err := os.ReadFile("../../configs/lua/cfm_waf.lua")
	if err != nil {
		t.Fatal(err)
	}
	m := nativeSourceRE.FindSubmatch(lua)
	if m == nil {
		t.Fatal("cfm_waf.lua: no CFG native_source table")
	}
	entries := nativeSourceEntryRE.FindAllSubmatch(m[1], -1)
	if len(entries) == 0 {
		t.Fatal("cfm_waf.lua native_source: no entry")
	}
	for _, e := range entries {
		id, _ := strconv.Atoi(string(e[1]))
		src := string(e[2])
		switch src {
		case "lua", "shadow", "native":
		default:
			t.Errorf("native_source[%d] = %q: lua, shadow or native", id, src)
		}
		if src != "lua" && !inFile[id] {
			t.Errorf("native_source[%d] = %q, but configs/cfm-waf.rules has no rule %d", id, src, id)
		}
		// Stage 3 (native decides) is a reviewed change of its own, after a
		// canary's parity log (NATIVE-WAF.md "How a rule moves").
		if src == "native" {
			t.Errorf("native_source[%d] = native: phase 1 ships shadow only", id)
		}
	}
}
