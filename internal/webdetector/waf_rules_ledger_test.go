package webdetector

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// ledgerVerdicts is the closed vocabulary of docs/waf-rules-ledger.md.
var ledgerVerdicts = []string{"promote", "fix", "delete", "review", "wait", "measure", "keep"}

type ledgerRow struct {
	id                  int
	name, tier, verdict string
}

// parseWAFLedger reads the rule rows of the ledger's "## Rules" section, and
// the "To decide" table's rule lists by verdict ("the rest" stays empty).
func parseWAFLedger(doc string) (rows []ledgerRow, lists map[string][]int, err error) {
	_, rules, ok := strings.Cut(doc, "\n## Rules\n")
	if !ok {
		return nil, nil, fmt.Errorf("no \"## Rules\" section")
	}
	head, _, _ := strings.Cut(doc, "\n## Rules\n")
	rules, _, ok = strings.Cut(rules, "\n## Retired\n")
	if !ok {
		return nil, nil, fmt.Errorf("no \"## Retired\" section after the rules")
	}
	rowRe := regexp.MustCompile(`^\| \d+ \|`)
	for _, line := range strings.Split(rules, "\n") {
		if !rowRe.MatchString(line) {
			continue
		}
		cells := strings.Split(strings.TrimSuffix(strings.TrimPrefix(line, "| "), " |"), " | ")
		// scripts/waf_rule_ledger.py render skips a row of any other width.
		if len(cells) != 11 {
			return nil, nil, fmt.Errorf("%d columns, want 11: %s", len(cells), line)
		}
		id, _ := strconv.Atoi(cells[0])
		rows = append(rows, ledgerRow{id, "rule_" + strings.Trim(cells[1], "`"), cells[2], cells[10]})
	}
	lists = map[string][]int{}
	listRe := regexp.MustCompile("^\\| `([a-z]+)` \\((\\d+)\\) \\| [^|]* \\| ([^|]*) \\|$")
	for _, line := range strings.Split(head, "\n") {
		m := listRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ids := []int{}
		for _, f := range strings.Split(m[3], ", ") {
			if id, e := strconv.Atoi(f); e == nil {
				ids = append(ids, id)
			}
		}
		if n, _ := strconv.Atoi(m[2]); m[1] != "keep" && n != len(ids) {
			return nil, nil, fmt.Errorf("verdict %s says %d rules and lists %d", m[1], n, len(ids))
		}
		lists[m[1]] = ids
	}
	return rows, lists, nil
}

// TestWAFRulesLedger keeps docs/waf-rules-ledger.md whole: one row per
// registered rule, with the registry's name and tier, a known verdict, and a
// "To decide" table that lists what the rows say. A rule added, removed or
// moved a tier without its row fails here: that is the point of the ledger.
func TestWAFRulesLedger(t *testing.T) {
	src, err := os.ReadFile(findCFMRoot(t) + "/docs/waf-rules-ledger.md")
	if err != nil {
		t.Fatal(err)
	}
	rows, lists, err := parseWAFLedger(string(src))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int]ledgerRow{}
	byVerdict := map[string][]int{}
	for _, r := range rows {
		if _, dup := seen[r.id]; dup {
			t.Errorf("rule %d has two rows", r.id)
		}
		seen[r.id] = r
		if !slices.Contains(ledgerVerdicts, r.verdict) {
			t.Errorf("rule %d: verdict %q is not one of %v", r.id, r.verdict, ledgerVerdicts)
		}
		byVerdict[r.verdict] = append(byVerdict[r.verdict], r.id)
	}
	for _, rule := range wafRuleIDs {
		r, ok := seen[rule.ID]
		if !ok {
			t.Errorf("rule %d (%s) has no row in docs/waf-rules-ledger.md", rule.ID, rule.Name)
			continue
		}
		delete(seen, rule.ID)
		tier := rule.DefaultMode
		if rule.HoldAutoblock {
			tier += ", ban held"
		}
		if r.name != rule.Name || r.tier != tier {
			t.Errorf("rule %d: the ledger says %s %q, the registry %s %q", rule.ID, r.name, r.tier, rule.Name, tier)
		}
	}
	for id := range seen {
		t.Errorf("rule %d has a row but is not registered: move it to \"Retired\"", id)
	}
	for _, v := range ledgerVerdicts {
		ids, ok := lists[v]
		if !ok {
			t.Errorf("verdict %s is missing from the \"To decide\" table", v)
			continue
		}
		if v == "keep" {
			continue
		}
		slices.Sort(byVerdict[v])
		if !slices.Equal(ids, byVerdict[v]) {
			t.Errorf("\"To decide\" lists %v under %s, the rows say %v", ids, v, byVerdict[v])
		}
	}
}
