package webdetector

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/format"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

// What a rule does with a hit stands once, in configs/cfm-waf.rules: `mode`, `modes` (by the
// tag of the hit) and `hold`. The edge's Lua and the daemon read it from the two files this
// test writes:
//
//	make waf-modes   (go test ./internal/webdetector -run TestWAFModesAreTheRulesFiles -update-waf-modes)
var updateWAFModes = flag.Bool("update-waf-modes", false, "rewrite cfm_waf_modes.lua and waf_modes_gen.go from configs/cfm-waf.rules")

const (
	wafModesLua = "../../configs/lua/cfm_waf_modes.lua"
	wafModesGo  = "waf_modes_gen.go"
)

type wafModeOf struct {
	ID    int               `json:"id"`
	Name  string            `json:"name"`
	Mode  string            `json:"mode"`
	Modes map[string]string `json:"modes"`
	Hold  bool              `json:"hold"`
	Tags  []string          `json:"tags"`
}

func readWAFModes(t *testing.T) []wafModeOf {
	t.Helper()
	b, err := os.ReadFile(nativeRulesPath)
	if err != nil {
		t.Fatal(err)
	}
	var f struct{ Rules []wafModeOf }
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	sort.Slice(f.Rules, func(i, j int) bool { return f.Rules[i].ID < f.Rules[j].ID })
	return f.Rules
}

func TestWAFModesAreTheRulesFiles(t *testing.T) {
	rules := readWAFModes(t)
	var lua, src bytes.Buffer
	lua.WriteString("-- Written from configs/cfm-waf.rules by `make waf-modes`: change a mode there, not here.\n" +
		"-- By rule id: its CFG key, its reason's family, its mode, the modes of some tags of its\n" +
		"-- hits, and whether a block's ban is held.\nreturn {\n")
	src.WriteString("// Code generated from configs/cfm-waf.rules by `make waf-modes`. DO NOT EDIT.\n\npackage webdetector\n\n" +
		"var wafModes = map[int]wafMode{\n")
	for _, r := range rules {
		fmt.Fprintf(&lua, "  [%d] = { name = %q, family = %q, mode = %q", r.ID, r.Name, slices.Concat(r.Tags, []string{""})[0], r.Mode)
		if r.Hold {
			lua.WriteString(", hold = true")
		}
		if len(r.Modes) > 0 {
			var tags []string
			for tag, mode := range r.Modes {
				tags = append(tags, fmt.Sprintf("[%q] = %q", tag, mode))
			}
			sort.Strings(tags)
			fmt.Fprintf(&lua, ", modes = { %s }", strings.Join(tags, ", "))
		}
		lua.WriteString(" },\n")
		fmt.Fprintf(&src, "\t%d: {mode: %q", r.ID, r.Mode)
		if r.Hold {
			src.WriteString(", hold: true")
		}
		if r.Mode != "block" && slices.Contains(mapValues(r.Modes), "block") {
			src.WriteString(", tagBlocks: true")
		}
		src.WriteString("},\n")
	}
	lua.WriteString("}\n")
	src.WriteString("}\n")
	gen, err := format.Source(src.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string][]byte{wafModesLua: lua.Bytes(), wafModesGo: gen} {
		if *updateWAFModes {
			if err := os.WriteFile(path, want, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s does not say what %s says: run `make waf-modes`, and review its diff (a mode is what visitors meet)", path, nativeRulesPath)
		}
	}
}

// wafModeProblems: one rule's `mode`, `modes` and `hold`. A tag at the rule's own mode is a
// cap: it stays there where an operator raises the rule (cfm_waf.lua tag_mode). The reader
// looks a tag up whole first, so one behind a `+` or a `:` is written out only where it
// differs from the tag without it.
func wafModeProblems(r wafModeOf) []string {
	var bad []string
	add := func(f string, a ...any) { bad = append(bad, fmt.Sprintf(f, a...)) }
	modes := []string{"logonly", "challenge_v2", "challenge_click", "block"}
	if !slices.Contains(modes, r.Mode) && r.Mode != "disabled" {
		add("mode %q: disabled, logonly, challenge_v2, challenge_click or block", r.Mode)
	}
	for tag, mode := range r.Modes {
		if !regexp.MustCompile(`^[A-Z0-9_]+([+:][A-Z0-9_]+)*$`).MatchString(tag) || len(tag) > 64 {
			add("modes: %q is no tag", tag)
		}
		base, _, _ := strings.Cut(tag, ":")
		base, _, _ = strings.Cut(base, "+")
		switch own, ok := r.Modes[base]; {
		case !slices.Contains(modes, mode):
			add("modes: %s: %q: logonly, challenge_v2, challenge_click or block", tag, mode)
		case base != tag && ok && mode == own:
			add("modes: %s: %s is its mode already", tag, mode)
		}
	}
	if r.Hold && r.Mode == "logonly" && !slices.Contains(mapValues(r.Modes), "block") {
		add("hold: the rule never blocks")
	}
	return bad
}

func mapValues(m map[string]string) []string {
	var v []string
	for _, x := range m {
		v = append(v, x)
	}
	return v
}

func TestWAFModes(t *testing.T) {
	rules := readWAFModes(t)
	have := map[int]bool{}
	var lua []byte
	for _, f := range []string{"cfm_waf_detectors.lua", "cfm_waf.lua"} {
		b, err := os.ReadFile("../../configs/lua/" + f)
		if err != nil {
			t.Fatal(err)
		}
		lua = append(lua, b...)
	}
	// a rule without a Lua has its tags in the rules file, where `modes` names them too
	b, err := os.ReadFile(nativeRulesPath)
	if err != nil {
		t.Fatal(err)
	}
	lua = append(lua, regexp.MustCompile(`"modes": *\{[^}]*\}`).ReplaceAll(b, nil)...)
	// or gets them from a check of the engine's (304, 307, 328): what cfm-edge's own tests
	// recorded that it answers
	b, err = os.ReadFile("../../scripts/tests/fixtures/waf_native_body.tsv")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`\d=(WAF_[A-Z0-9_:]+)`).FindAllSubmatch(b, -1) {
		lua = append(lua, `"`+string(m[1])+`"`...)
	}
	// (the CVE rules': `<id>=<tag>`)
	b, err = os.ReadFile("../../scripts/tests/fixtures/waf_native_requests.tsv")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`[\t ]10\d{3}=([A-Z0-9_]+)`).FindAllSubmatch(b, -1) {
		lua = append(lua, `"`+string(m[1])+`"`...)
	}
	for _, r := range rules {
		have[r.ID] = true
		for _, p := range wafModeProblems(r) {
			t.Errorf("rule %d: %s", r.ID, p)
		}
		// a typing error would leave the tag at the rule's mode: every part of it is a
		// string of the Lua (its detector's, or what cfm_waf.lua adds) or a tag of the engine's
		for tag := range r.Modes {
			for _, part := range strings.FieldsFunc(tag, func(c rune) bool { return c == '+' || c == ':' }) {
				if !regexp.MustCompile(`["+:_]` + part + `["+:_]`).Match(lua) {
					t.Errorf("rule %d: modes: neither the Lua nor the file has a tag %s", r.ID, part)
				}
			}
		}
	}
	for _, r := range wafRuleIDs {
		if !have[r.ID] && r.ID != 311 {
			t.Errorf("rule %d has no mode: it is not in %s", r.ID, nativeRulesPath)
		}
		if r.DefaultMode == "" {
			t.Errorf("rule %d has no DefaultMode", r.ID)
		}
	}
	for _, c := range []struct {
		r    wafModeOf
		want string
	}{
		{wafModeOf{Mode: "block", Hold: true}, ""},
		{wafModeOf{Mode: "disabled"}, ""},
		{wafModeOf{Mode: "challenge_v2", Modes: map[string]string{"A": "block"}, Hold: true}, ""},
		{wafModeOf{Mode: "challenge_v2", Modes: map[string]string{"A": "logonly", "A+B": "challenge_v2"}}, ""},
		{wafModeOf{Mode: ""}, "mode"},
		{wafModeOf{Mode: "challenge"}, "mode"},
		{wafModeOf{Mode: "block", Modes: map[string]string{"A": "disabled"}}, "modes"},
		{wafModeOf{Mode: "block", Modes: map[string]string{"a": "logonly"}}, "modes"},
		{wafModeOf{Mode: "logonly", Modes: map[string]string{"A": "logonly", "B+C": "logonly"}}, ""},
		{wafModeOf{Mode: "block", Modes: map[string]string{"A": "logonly", "A+B": "logonly"}}, "modes"},
		{wafModeOf{Mode: "logonly", Hold: true}, "hold"},
	} {
		got := wafModeProblems(c.r)
		if (c.want == "") != (len(got) == 0) || (c.want != "" && !strings.HasPrefix(got[0], c.want)) {
			t.Errorf("%+v: %q, want %q", c.r, got, c.want)
		}
	}
}
