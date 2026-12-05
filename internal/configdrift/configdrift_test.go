package configdrift

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"cfm/internal/detconf"
)

func TestDiffDetectorsSections(t *testing.T) {
	stock := detconf.Sections{
		Global: detconf.KV{"DETECT_RATE": "30"},
		ByName: map[string]detconf.KV{
			"global":           {"DETECT_RATE": "30"},
			"postfix_security": {"ENABLED": "1", "EVERY": "2m", "NEW_KEY": "1"},
			"waf_security":     {"ENABLED": "1", "DRY_RUN": "1", "CVE": "1"},
		},
	}
	live := detconf.Sections{
		Global: detconf.KV{"DETECT_RATE": "45"}, // value drift, deliberate
		ByName: map[string]detconf.KV{
			"global":           {"DETECT_RATE": "45"},
			"postfix_security": {"ENABLED": "1", "EVERY": "2m", "OPERATOR_EXTRA": "x"},
			"cpanel":           {"ENABLED": "1"},
		},
	}

	rep := DiffDetectorsSections(stock, live)

	if !reflect.DeepEqual(rep.MissingSections, []string{"waf_security"}) {
		t.Errorf("MissingSections=%v want [waf_security]", rep.MissingSections)
	}
	wantKey := KeyRef{Section: "postfix_security", Key: "NEW_KEY"}
	found := false
	for _, k := range rep.MissingKeys {
		if k == wantKey {
			found = true
		}
	}
	if !found || len(rep.MissingKeys) != 1 {
		t.Errorf("MissingKeys=%v want exactly %v", rep.MissingKeys, wantKey)
	}
	if rep.ValueDiffs != 1 { // global DETECT_RATE only
		t.Errorf("ValueDiffs=%d want 1 (samples=%+v)", rep.ValueDiffs, rep.ValueSamples)
	}
	if len(rep.ExtraSections) != 1 || rep.ExtraSections[0] != "cpanel" {
		t.Errorf("ExtraSections=%v", rep.ExtraSections)
	}
	found = false
	for _, k := range rep.ExtraKeys {
		if k.Section == "postfix_security" && k.Key == "OPERATOR_EXTRA" {
			found = true
		}
	}
	if !found {
		t.Errorf("ExtraKeys missing OPERATOR_EXTRA: %+v", rep.ExtraKeys)
	}
}

func TestDiffDetectorsSectionsIdentical(t *testing.T) {
	s := detconf.Sections{
		ByName: map[string]detconf.KV{
			"global":   {"A": "1"},
			"ssh_auth": {"ENABLED": "1"},
		},
	}
	rep := DiffDetectorsSections(s, s)
	if len(rep.MissingSections)+len(rep.MissingKeys)+len(rep.ExtraSections)+len(rep.ExtraKeys)+rep.ValueDiffs != 0 {
		t.Fatalf("identical inputs produced drift: %+v", rep)
	}
}

func TestDiffDetectorsSectionsIgnoringOptionalFamily(t *testing.T) {
	stock := detconf.Sections{ByName: map[string]detconf.KV{
		"global":            {},
		"builtin":           {"NEW_KEY": "1"},
		"builtin.leniency":  {"BLOCK": "5m"},
		"required_detector": {"ENABLED": "1"},
	}}
	live := detconf.Sections{ByName: map[string]detconf.KV{
		"global":         {},
		"legacy_builtin": {"OLD_KEY": "1"},
		"operator_extra": {"ENABLED": "1"},
	}}
	rep := DiffDetectorsSectionsIgnoring(stock, live, func(name string) bool {
		return strings.HasPrefix(name, "builtin") || strings.HasPrefix(name, "legacy_builtin")
	})
	if !reflect.DeepEqual(rep.MissingSections, []string{"required_detector"}) {
		t.Fatalf("MissingSections=%v, want required_detector only", rep.MissingSections)
	}
	if !reflect.DeepEqual(rep.ExtraSections, []string{"operator_extra"}) {
		t.Fatalf("ExtraSections=%v, want operator_extra only", rep.ExtraSections)
	}
}

func TestDiffFlat(t *testing.T) {
	isKnown := func(k string) bool {
		switch k {
		case "AUTH_TOKEN", "MCP", "CHALLENGE_MODE", "NOT_A_CFM_KEY":
			return k != "NOT_A_CFM_KEY"
		}
		return false
	}
	stock := `
# AUTH_TOKEN = keep secret prose here
CHALLENGE_MODE = auto
# MCP = on   (new in this release)
NOT_A_CFM_KEY = whatever prose with = sign
`
	live := `
AUTH_TOKEN = abc123
CHALLENGE_MODE = strict
`
	rep := DiffFlat(stock, live, isKnown, nil)
	if !reflect.DeepEqual(rep.MissingKeys, []string{"MCP"}) {
		t.Errorf("MissingKeys=%v want [MCP]", rep.MissingKeys)
	}
	if rep.StockKeys != 3 || rep.LiveKeys != 2 {
		t.Errorf("StockKeys=%d LiveKeys=%d want 3/2", rep.StockKeys, rep.LiveKeys)
	}
}

func TestDiffFlatCommentedLiveCountsAsSeen(t *testing.T) {
	isKnown := func(k string) bool { return k == "FOO" }
	stock := "# FOO = 1\n"
	live := "# FOO = 0   ; deliberately off\n"
	rep := DiffFlat(stock, live, isKnown, nil)
	if len(rep.MissingKeys) != 0 || rep.LiveKeys != 1 {
		t.Fatalf("deliberately-commented live key flagged missing: %+v", rep)
	}
}

func TestFlatActiveValues(t *testing.T) {
	got := FlatActiveValues("# WAF_LOG_FILE = /x\nWAF_LOG_FILE = /a\n  waf_log_file=/b # note\n// MCP = on\nnot a line\n")
	if len(got) != 1 || got["WAF_LOG_FILE"] != "/b # note" {
		t.Fatalf("got %v, want only WAF_LOG_FILE=/b # note (the last active line, raw)", got)
	}
}

func TestMoveToOverlay(t *testing.T) {
	r := FlatReport{MissingKeys: []string{"API_URL", "AUTH_TOKEN", "MCP", "WAF_LOG_FILE"}}
	r.MoveToOverlay("API_URL = https://x\n# AUTH_TOKEN = t\nMCP = on\n", []string{"API_URL", "AUTH_TOKEN"}, nil)
	if !reflect.DeepEqual(r.InOverlay, []string{"API_URL"}) {
		t.Errorf("InOverlay = %v, want [API_URL] (a commented line or a key the overlay does not apply stays missing)", r.InOverlay)
	}
	if !reflect.DeepEqual(r.MissingKeys, []string{"AUTH_TOKEN", "MCP", "WAF_LOG_FILE"}) {
		t.Errorf("MissingKeys = %v", r.MissingKeys)
	}
}

// A second spelling the parser accepts is the same key, in the live file and
// in the overlay: a node that sets TOKEN is not missing AUTH_TOKEN.
func TestDiffFlatAndOverlayFoldAliases(t *testing.T) {
	isKnown := func(k string) bool { return k == "AUTH_TOKEN" || k == "TOKEN" || k == "MCP" || k == "MCP_ENABLED" }
	canon := func(k string) string {
		switch k {
		case "TOKEN":
			return "AUTH_TOKEN"
		case "MCP_ENABLED":
			return "MCP"
		}
		return k
	}
	stock := "AUTH_TOKEN = x\nMCP = on\n"
	rep := DiffFlat(stock, "MCP_ENABLED = on\n", isKnown, canon)
	if !reflect.DeepEqual(rep.MissingKeys, []string{"AUTH_TOKEN"}) || rep.LiveKeys != 1 || rep.StockKeys != 2 {
		t.Fatalf("live alias: %+v, want only AUTH_TOKEN missing", rep)
	}
	rep.MoveToOverlay("TOKEN = abc\n", []string{"AUTH_TOKEN", "TOKEN"}, canon)
	if len(rep.MissingKeys) != 0 || !reflect.DeepEqual(rep.InOverlay, []string{"AUTH_TOKEN"}) {
		t.Fatalf("overlay alias: missing=%v in_overlay=%v, want AUTH_TOKEN in the overlay", rep.MissingKeys, rep.InOverlay)
	}
}

func TestClassifyFlatMissing(t *testing.T) {
	stock := "A = 1\nB = 2\n# C = 3\nD = 4\n"
	r := FlatReport{MissingKeys: []string{"A", "B", "C", "D"}}
	r.ClassifyFlatMissing(stock, func(key, raw string) (bool, error) {
		switch key {
		case "A":
			return true, nil
		case "D":
			return true, errors.New("parse failed")
		}
		return false, nil
	})
	if !r.Classified {
		t.Fatal("Classified not set")
	}
	if !reflect.DeepEqual(r.DefaultSame, []string{"A"}) || !reflect.DeepEqual(r.Differs, []string{"B", "D"}) || !reflect.DeepEqual(r.Optional, []string{"C"}) {
		t.Errorf("same=%v differs=%v optional=%v; an error must count as differs", r.DefaultSame, r.Differs, r.Optional)
	}
}
