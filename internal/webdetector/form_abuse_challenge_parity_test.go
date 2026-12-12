package webdetector

import (
	"bufio"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestFormAbuseChallengeRecipeParity runs scripts/tests/fixtures/form_abuse_challenge.txt
// through the daemon's matcher. The fixture's pattern lines are what the
// cfm-admin "form_abuse_challenge" recipe builds (rules-model.test.js pins
// that), so this is the check that the page's mirror (pathPatternMatches) and
// the enforcement path agree on every signup / reset / contact URL the recipe promises
// to challenge, and on every page it promises to leave alone.
func TestFormAbuseChallengeRecipeParity(t *testing.T) {
	f, err := os.Open(filepath.Join("..", "..", "scripts", "tests", "fixtures", "form_abuse_challenge.txt"))
	if err != nil {
		t.Fatalf("open fixture: %v", err)
	}
	defer f.Close()

	type regCase struct {
		line           int
		path, qs, want string
	}
	var patterns []string
	var cases []regCase
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, "\t")
		switch {
		case parts[0] == "pattern" && len(parts) == 2:
			patterns = append(patterns, parts[1])
		case parts[0] == "case" && len(parts) == 4:
			qs := parts[2]
			if qs == "<empty>" {
				qs = ""
			}
			cases = append(cases, regCase{line: n, path: parts[1], qs: qs, want: parts[3]})
		default:
			t.Fatalf("fixture line %d: bad line %q", n, line)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	if len(patterns) == 0 || len(cases) == 0 {
		t.Fatalf("fixture holds %d patterns and %d cases", len(patterns), len(cases))
	}

	// The recipe sends at most maxPatternsPerField per rule; normalise each
	// chunk the way the API does on save, so a pattern the daemon rewrote or
	// refused fails here, not on an operator's first click.
	var matches []TrafficRuleMatch
	for start := 0; start < len(patterns); start += maxPatternsPerField {
		end := min(start+maxPatternsPerField, len(patterns))
		m, err := normalizeMatch(TrafficRuleMatch{PathAny: append([]string(nil), patterns[start:end]...)})
		if err != nil {
			t.Fatalf("normalizeMatch(patterns %d-%d): %v", start, end-1, err)
		}
		if got, want := m.PathAny, patterns[start:end]; strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Fatalf("normalizeMatch rewrote the patterns:\n got %q\nwant %q", got, want)
		}
		matches = append(matches, m)
	}

	for _, c := range cases {
		got := "nomatch"
		for _, m := range matches {
			if ruleMatchFilters(m, netip.Addr{}, false, "", "Mozilla/5.0", c.path, "GET", c.qs, "") {
				got = "match"
				break
			}
		}
		if got != c.want {
			t.Errorf("line %d: %s?%s = %s, want %s", c.line, c.path, c.qs, got, c.want)
		}
	}
}
