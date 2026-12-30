package webdetector

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The one reading of a value: the rows cfm-edge runs too.
func TestWAFExcludeValue(t *testing.T) {
	b, err := os.ReadFile("../../scripts/tests/fixtures/waf_exclude_value.txt")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, line := range strings.Split(string(b), "\n") {
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.Split(line, "\t")
		req, err := url.PathUnescape(f[2])
		if err != nil || len(f) < 4 {
			t.Fatalf("%q: %v", line, err)
		}
		n++
		s := newWAFExcludeStore("")
		if !s.Add(f[0], f[1], nil) {
			t.Fatalf("not taken: %q", line)
		}
		host, path := req, "/"
		if f[0] == "path" {
			host, path = "h.example", req
		}
		if got, _ := s.MatchWAFRules(host, path); got != (f[3] == "1") {
			t.Errorf("%q: %v", line, got)
		}
	}
	if n < 70 {
		t.Fatalf("%d rows", n)
	}
}

// What the pattern matcher says is what trying every way says.
func TestWAFExcludeWildMatch(t *testing.T) {
	var slow func(p, s []rune) bool
	slow = func(p, s []rune) bool {
		switch {
		case len(p) == 0:
			return len(s) == 0
		case p[0] == '*':
			return slow(p[1:], s) || (len(s) > 0 && s[0] != '/' && slow(p, s[1:]))
		case len(s) == 0:
			return false
		}
		return (p[0] == s[0] || (p[0] == '?' && s[0] != '/')) && slow(p[1:], s[1:])
	}
	letters, texts := []rune("a*?/α"), []rune("aα/")
	var words func(of []rune, n int) []string
	words = func(of []rune, n int) []string {
		if n == 0 {
			return []string{""}
		}
		out := words(of, n-1)
		for _, w := range slices.Clone(out) {
			for _, c := range of {
				out = append(out, w+string(c))
			}
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	for _, p := range words(letters, 5) {
		if !strings.ContainsAny(p, "*?") {
			continue
		}
		for _, s := range words(texts, 5) {
			if got, want := newWAFPattern(p).match(s), slow([]rune(p), []rune(s)); got != want {
				t.Fatalf("%q on %q: %v", p, s, got)
			}
		}
	}
}

func TestWAFExcludeLimits(t *testing.T) {
	s := newWAFExcludeStore("")
	account := map[string]struct{}{}
	for i := range 1000 {
		account[fmt.Sprintf("s%d.gr", i)] = struct{}{}
	}
	if !s.Add("host", "s7.gr", account) {
		t.Error("a site owner's entry on one of a thousand sites")
	}
	if got := scopeThatCounts(s.List()[0]); !slices.Equal(got, []string{"s7.gr"}) {
		t.Errorf("its scope: %v", got)
	}
	for _, c := range []struct {
		value string
		scope []string
		want  []string
	}{
		{"www.a.gr", []string{"a.gr", "b.gr"}, []string{"a.gr"}}, // by its alias
		{"a.gr", []string{"*.b.gr", "x.a.gr", "xa.gr"}, []string{"*.b.gr", "x.a.gr"}},
		{"a.gr", []string{"b.gr", "c.gr"}, []string{"b.gr"}}, // for no host, and not for all
	} {
		if got := scopeThatCounts(excludeEntry{Type: "host", Value: c.value, ScopeHosts: c.scope}); !slices.Equal(got, c.want) {
			t.Errorf("%s in %v: %v", c.value, c.scope, got)
		}
	}
	for name, e := range map[string]excludeEntry{
		"a path on a thousand sites": {Type: "path", Value: "/x", ScopeHosts: scopeMapToHosts(account)},
		"a long value":               {Type: "path", Value: "/" + strings.Repeat("x", wafExcludeValueMax)},
		"no UTF-8":                   {Type: "path", Value: "/caf\xe9"},
		"a scope of two lines":       {Type: "path", Value: "/x", ScopeHosts: []string{"a.gr\nend 0"}},
		"a set in the scope":         {Type: "path", Value: "/x", ScopeHosts: []string{"a[bc].gr"}},
	} {
		if wafExcludeProblem(e) == nil || s.Add(e.Type, e.Value, map[string]struct{}{strings.Join(e.ScopeHosts, "\x00"): {}}) && len(e.ScopeHosts) == 1 {
			t.Errorf("%s: taken", name)
		}
	}
	for i := len(s.List()); i < wafExcludeMax; i++ {
		s.entries[fmt.Sprint(i)] = excludeEntry{Type: "path", Value: fmt.Sprint("/", i)}
	}
	if s.Add("path", "/one-more", nil) {
		t.Error("one more than a server takes")
	}
}

// A list that cannot be read is not an empty one, and is not written over.
func TestWAFExcludeStore_Unread(t *testing.T) {
	path := filepath.Join(t.TempDir(), "waf.json")
	for _, damaged := range []string{"", `[{"type":"host","val`} {
		if err := os.WriteFile(path, []byte(damaged), 0o600); err != nil {
			t.Fatal(err)
		}
		s := newWAFExcludeStore(path)
		if !s.Unread() || s.Trouble() == nil || s.Add("host", "a.gr", nil) {
			t.Errorf("%q: unread %v, trouble %v", damaged, s.Unread(), s.Trouble())
		}
		if b, _ := os.ReadFile(path); string(b) != damaged {
			t.Errorf("written over: %q", b)
		}
	}
	// and one that cannot be saved is in force, and says so
	s := newWAFExcludeStore(filepath.Join(path, "below-a-file", "waf.json"))
	if s.Unread() { // ENOTDIR: there is something, and it is not a list
		return
	}
	if !s.Add("host", "a.gr", nil) || s.Trouble() == nil {
		t.Errorf("not saved: %v", s.Trouble())
	}
}

// An entry that loses every rule it named must not become one for the whole WAF.
func TestWAFExcludeStore_NoRuleLeft(t *testing.T) {
	path := filepath.Join(t.TempDir(), "waf.json")
	if err := os.WriteFile(path, []byte(`[{"type":"host","value":"a.gr","rule_ids":[50]},{"type":"host","value":"b.gr","rule_ids":[50,402]},{"type":"host","value":"c.gr"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newWAFExcludeStore(path)
	for host, want := range map[string]bool{"a.gr": false, "b.gr": false, "c.gr": true} {
		if all, _ := s.MatchWAFRules(host, "/"); all != want {
			t.Errorf("%s: %v", host, all)
		}
	}
	if len(s.List()) != 2 {
		t.Errorf("%v", s.List())
	}
}
