// Package edgewaf reads the native WAF engine's rules file
// (configs/cfm-waf.rules, cfm-edge's cfm_waf_rules, NATIVE-WAF.md) and says
// which of its rules an engine must have loaded.
//
// CFM decides that from its own file, never from the engine's text: an
// engine leaves out a rule written for a newer one, and an engine 1 names the
// wrong reason for it (it checks for unknown fields before engine_min), in a
// line nginx may cut. A rule with engine_min above the engine's is left out as
// expected, and its Lua twin decides, if it has one; any other rule left out is a problem.
//
// Two readers: `cfm edge waf on` (internal/edgecli), against the load line
// `cfm-edge -t` prints, and edge_health's waf-native-rules
// (internal/apiserver), against a running worker's own answer.
package edgewaf

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// DropIn is the drop-in cfm-edge.conf includes (a glob: absent = off).
const DropIn = "/etc/cfm-edge/cfm-waf.conf"

// RulesFile is the rules file the package ships.
const RulesFile = "/usr/share/cfm/configs/cfm-waf.rules"

// maxFile is the engine's own limit for a rules file (cfm-edge
// modules/ngx_cfm/src/waf.rs MAX_FILE): a larger one loads no rule.
const maxFile = 8 << 20

// Rule is what this package reads of one rule.
type Rule struct {
	ID        int
	EngineMin int // 1 when the rule names none
}

// Rules is a rules file as CFM reads it.
type Rules struct {
	SHA256    string // of the file's bytes
	EngineMin int    // the file's own engine_min (1 when it names none)
	Rules     []Rule
}

// Read reads and parses the rules file at path.
func Read(path string) (Rules, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return Rules{}, err
	}
	if fi.Size() > maxFile {
		return Rules{}, fmt.Errorf("%s: larger than %d bytes", path, maxFile)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return Rules{}, err
	}
	r, err := Parse(b)
	if err != nil {
		return r, fmt.Errorf("%s: %w", path, err)
	}
	return r, nil
}

// Parse reads a rules file's bytes. The schema is checked in CI
// (internal/webdetector TestNativeWAFRules_*); here only the ids and the
// engine versions matter.
func Parse(b []byte) (Rules, error) {
	sum := sha256.Sum256(b)
	r := Rules{SHA256: hex.EncodeToString(sum[:]), EngineMin: 1}
	var f struct {
		EngineMin *int `json:"engine_min"`
		Rules     []struct {
			ID        int  `json:"id"`
			EngineMin *int `json:"engine_min"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return r, fmt.Errorf("not a rules file: %w", err)
	}
	if f.EngineMin != nil {
		r.EngineMin = *f.EngineMin
	}
	seen := map[int]bool{}
	for i, x := range f.Rules {
		if x.ID <= 0 {
			return r, fmt.Errorf("not a rules file: rule #%d has no id", i)
		}
		// the engine loads neither of two rules with one id
		if seen[x.ID] {
			return r, fmt.Errorf("not a rules file: rule %d stands twice", x.ID)
		}
		seen[x.ID] = true
		rule := Rule{ID: x.ID, EngineMin: 1}
		if x.EngineMin != nil {
			rule.EngineMin = *x.EngineMin
		}
		r.Rules = append(r.Rules, rule)
	}
	return r, nil
}

// Set is the set= the engine names the file by: its sha256, first 12 hex.
func (r Rules) Set() string { return r.SHA256[:12] }

// For splits the file for an engine: the ids it must have loaded, and those
// that need a newer one.
func (r Rules) For(engine int) (must, newer []int) {
	for _, x := range r.Rules {
		if r.EngineMin > engine || x.EngineMin > engine {
			newer = append(newer, x.ID)
		} else {
			must = append(must, x.ID)
		}
	}
	return must, newer
}

// loadLineRE finds the engine's load line in `cfm-edge -t`'s output.
var loadLineRE = regexp.MustCompile(`ngx_cfm: cfm_waf_rules \S+: engine=(\d+) ([^\r\n]*)`)

// LoadProblem: what in `cfm-edge -t`'s output keeps `cfm edge waf on` from
// going through, or "" when the engine loaded every rule of this file that is
// for it. newer: the rules left out as expected. loaded= is compared with the
// file's own count, so the answer holds when nginx cut a long line. No load
// line, or one of another file, is a problem too: the test did not read r.
func (r Rules) LoadProblem(out []byte) (problem string, newer []int) {
	all := loadLineRE.FindAllSubmatch(out, -1)
	if len(all) == 0 {
		return "the config test printed no cfm_waf_rules load line", nil
	}
	m := all[len(all)-1]
	engine, err := strconv.Atoi(string(m[1]))
	if err != nil {
		return "the load line's engine= is not a number", nil
	}
	kv := map[string]string{}
	for _, tok := range strings.Fields(string(m[2])) {
		if k, v, ok := strings.Cut(tok, "="); ok {
			if _, dup := kv[k]; !dup {
				kv[k] = v
			}
		}
	}
	if e, ok := kv["error"]; ok {
		return "the engine loaded no rule: error=" + e, nil
	}
	if kv["sha256"] != r.SHA256 {
		return "the config test read another rules file (sha256=" + kv["sha256"] + ", this one is " + r.SHA256 + ")", nil
	}
	loaded, err := strconv.Atoi(kv["loaded"])
	if err != nil {
		return "the load line has no loaded= count", nil
	}
	must, newer := r.For(engine)
	want := map[string]bool{}
	for _, id := range must {
		want[strconv.Itoa(id)] = true
	}
	var bad []string
	for _, e := range strings.Split(kv["not_loaded"], ",") {
		// without its colon the entry was cut, and its id may be too (4160
		// reads as 416): the count below still sees it
		id, _, whole := strings.Cut(e, ":")
		if whole && (want[id] || strings.HasPrefix(id, "#")) {
			bad = append(bad, e)
		}
	}
	switch {
	case len(bad) > 0:
		return "the engine left rules out: not_loaded=" + strings.Join(bad, ","), newer
	case loaded != len(must):
		return fmt.Sprintf("engine %d loaded %d rules, and %d of the file's are for it", engine, loaded, len(must)), newer
	case len(must) == 0 && len(newer) > 0:
		return fmt.Sprintf("no rule of the file is for this cfm-edge (engine %d): upgrade cfm-edge", engine), newer
	case loaded == 0:
		return "the engine loaded no rule", newer
	}
	return "", newer
}

var directiveRE = regexp.MustCompile(`(?:^|[\s;{}])cfm_waf_rules(?:\s+(?:"([^"]+)"|'([^']+)'|([^\s;"']+))\s*;)?`)

var includeRE = regexp.MustCompile(`(?:^|[\s;{}])include\s`)

// DirectivePath is the rules file a drop-in's cfm_waf_rules names; on says
// there is such a directive outside a comment. On with an empty path is not
// "off": a directive this reader cannot read, or an include, which may hold it.
func DirectivePath(conf []byte) (path string, on bool) {
	var b strings.Builder
	for _, l := range strings.Split(string(conf), "\n") {
		// nginx's comment: a '#' that begins a token
		for i := 0; i < len(l); i++ {
			if l[i] == '#' && (i == 0 || strings.ContainsRune(" \t;{}", rune(l[i-1]))) {
				l = l[:i]
				break
			}
		}
		b.WriteString(l)
		b.WriteByte('\n')
	}
	m := directiveRE.FindStringSubmatch(b.String())
	if m == nil {
		return "", includeRE.MatchString(b.String())
	}
	return m[1] + m[2] + m[3], true
}

// IDs joins rule ids for a message or a query: 402,416.
func IDs(ids []int) string {
	s := make([]string, len(ids))
	for i, id := range ids {
		s[i] = strconv.Itoa(id)
	}
	return strings.Join(s, ",")
}
